package dnsd

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

// A request that never ends must not hold its connection open, on any of the
// HTTP listeners.
func TestHTTPListenersCloseStalledRequests(t *testing.T) {
	old := httpExchangeTimeout
	httpExchangeTimeout = 200 * time.Millisecond
	t.Cleanup(func() { httpExchangeTimeout = old })

	allow := []string{"127.0.0.1"}
	for name, start := range map[string]func(port uint16, errCh chan<- error) error{
		"acme": func(port uint16, errCh chan<- error) error {
			return startACMEServer(acmeTestRuntime(), &ACMEConfig{Addr: "127.0.0.1", Port: port, Allow: allow, Deny: []string{}}, errCh)
		},
		"health": func(port uint16, errCh chan<- error) error {
			return startHealthServer(acmeTestRuntime(), &HealthConfig{Addr: "127.0.0.1", Port: port, Allow: allow, Deny: []string{}}, errCh)
		},
		"metrics": func(port uint16, errCh chan<- error) error {
			return startMetricsServer(&MetricsConfig{Addr: "127.0.0.1", Port: port, Allow: allow, Deny: []string{}}, errCh)
		},
	} {
		t.Run(name, func(t *testing.T) {
			port := reserveHealthTCPPort(t)
			errCh := make(chan error, 1)
			if err := start(port, errCh); err != nil {
				t.Fatal(err)
			}
			conn := dialListener(t, port, errCh)
			defer conn.Close()
			if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: localhost\r\n"); err != nil {
				t.Fatal(err)
			}
			if err := conn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadAll(conn); err != nil {
				t.Fatalf("the server did not close the connection: %v", err)
			}
		})
	}
}

// dialListener connects to a listener that is still starting.
func dialListener(t *testing.T, port uint16, errCh <-chan error) net.Conn {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			return conn
		}
		select {
		case err := <-errCh:
			t.Fatalf("the server stopped: %v", err)
		case <-time.After(20 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatalf("the server did not start: %v", err)
		}
	}
}

// The ACME listener answers only the addresses its access list allows, and the
// log tells a refused address from one it could not read.
func TestACMEListenerAccessList(t *testing.T) {
	servers := make(chan *http.Server, 1)
	oldServe := listenAndServe
	listenAndServe = func(s *http.Server) error {
		servers <- s
		return http.ErrServerClosed
	}
	var logs bytes.Buffer
	oldLog := log.Logger
	log.Logger = zerolog.New(&logs)
	t.Cleanup(func() { listenAndServe, log.Logger = oldServe, oldLog })

	cfg := &ACMEConfig{Addr: "127.0.0.1", Port: 8053, Allow: []string{"127.0.0.1"}, Deny: []string{}}
	if err := startACMEServer(acmeTestRuntime(), cfg, make(chan error, 1)); err != nil {
		t.Fatal(err)
	}
	handler := (<-servers).Handler

	for _, tc := range []struct {
		remote string
		code   int
		log    string
	}{
		{"127.0.0.1:4000", http.StatusOK, ""},
		{"192.0.2.1:4000", http.StatusForbidden, "acme request refused by acl"},
		{"not-an-address", http.StatusForbidden, "acme acl evaluation failed"},
	} {
		t.Run(tc.remote, func(t *testing.T) {
			logs.Reset()
			r := httptest.NewRequest(http.MethodGet, "/healthz", nil)
			r.RemoteAddr = tc.remote
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != tc.code {
				t.Errorf("status = %d, want %d", w.Code, tc.code)
			}
			if got := logs.String(); !strings.Contains(got, tc.log) || (tc.log == "" && got != "") {
				t.Errorf("log = %q, want %q", got, tc.log)
			}
		})
	}
}

func TestNewHTTPServerLimits(t *testing.T) {
	srv := newHTTPServer("127.0.0.1:0", http.NotFoundHandler())
	if srv.ReadTimeout != httpExchangeTimeout || srv.WriteTimeout != httpExchangeTimeout {
		t.Errorf("read and write timeouts = %v, %v; want %v", srv.ReadTimeout, srv.WriteTimeout, httpExchangeTimeout)
	}
	if srv.IdleTimeout != httpIdleTimeout {
		t.Errorf("idle timeout = %v, want %v", srv.IdleTimeout, httpIdleTimeout)
	}
	if srv.MaxHeaderBytes != maxHTTPHeaderBytes {
		t.Errorf("header limit = %d, want %d", srv.MaxHeaderBytes, maxHTTPHeaderBytes)
	}
}

// The body is valid, and so is the token: only its size can refuse it.
func TestACMEHandlerRefusesOversizedBody(t *testing.T) {
	for _, path := range []string{"/present", "/cleanup"} {
		t.Run(path, func(t *testing.T) {
			rt := acmeTestRuntime()
			rt.ACMETokens[testToken] = "_acme-challenge.example.com."
			h := newACMEHTTPHandler(rt)
			body := presentBody("_acme-challenge.example.com.", "myvalue")

			fits := strings.Repeat(" ", maxACMEBodyBytes-len(body)) + body
			if rr := doACMERequest(t, h, http.MethodPost, path, "Bearer "+testToken, fits); rr.Code != http.StatusOK {
				t.Fatalf("a body of %d bytes: got %d, want 200: %s", len(fits), rr.Code, rr.Body.String())
			}
			rr := doACMERequest(t, h, http.MethodPost, path, "Bearer "+testToken, " "+fits)
			if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "invalid_json") {
				t.Fatalf("a body of %d bytes: got %d %s, want 400 invalid_json", len(fits)+1, rr.Code, rr.Body.String())
			}
		})
	}
}
