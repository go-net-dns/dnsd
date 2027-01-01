package dnsd

import (
	"net/http"
	"time"
)

const (
	// maxHTTPHeaderBytes bounds the request line and headers; net/http would
	// otherwise accept 1 MiB.
	maxHTTPHeaderBytes = 16 << 10
	// httpIdleTimeout is how long a kept-alive connection may wait for its next
	// request. It leaves room for a monitoring system that asks every minute.
	httpIdleTimeout = 2 * time.Minute
)

// httpExchangeTimeout bounds the time to read a whole request, and the time from
// the end of its headers to the end of the answer. A variable for the tests.
var httpExchangeTimeout = 10 * time.Second

// listenAndServe runs a server. A variable so that tests can call its handler
// with a remote address that no TCP connection would give.
var listenAndServe = (*http.Server).ListenAndServe

// newHTTPServer returns a server that does not let a client hold a connection
// open by sending, or reading, slowly. net/http sets no time limit by itself.
func newHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:           addr,
		Handler:        handler,
		ReadTimeout:    httpExchangeTimeout,
		WriteTimeout:   httpExchangeTimeout,
		IdleTimeout:    httpIdleTimeout,
		MaxHeaderBytes: maxHTTPHeaderBytes,
	}
}
