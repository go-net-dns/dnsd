package dnsd

import (
	"net"
	"testing"

	"github.com/miekg/dns"
)

// authorityConfig serves example.com., with a delegation to sub.example.com.
// and its glue, and served.example.com., a child zone this server holds too.
func authorityConfig(t *testing.T) *RuntimeConfig {
	t.Helper()
	cfg := newTestRuntimeConfig()
	cfg.Zones = []string{"example.com.", "served.example.com."}
	for _, text := range []string{
		"example.com. 60 IN NS ns1.example.com.",
		"www.example.com. 60 IN A 192.0.2.10",
		"alias.example.com. 60 IN CNAME www.example.com.",
		"sub.example.com. 60 IN NS ns.sub.example.com.",
		"ns.sub.example.com. 60 IN A 192.0.2.20",
		"served.example.com. 60 IN NS ns1.example.com.",
		"www.served.example.com. 60 IN A 192.0.2.30",
		"www.example.org. 60 IN A 192.0.2.40",
		`a\.example.com. 60 IN A 192.0.2.50`,
	} {
		rr := mustRR(t, text)
		appendAnswer(cfg, rr.Header().Rrtype, rr.Header().Name, rr)
	}
	cfg.ACMETXT = map[string]map[string]struct{}{}
	cfg.presentACMETXT("_acme-challenge.www.example.com.", "token")
	return cfg
}

// ask sends the questions through the query handler, from an allowed address.
func ask(t *testing.T, cfg *RuntimeConfig, questions ...dns.Question) *dns.Msg {
	t.Helper()
	handler := handleQueries(cfg, ListenBind{
		Addr:   "127.0.0.1:53",
		Net:    "udp",
		Policy: bindPolicyRuntime{query: bindACLRuntime{allow: mustPrefixes(t, "192.0.2.0/24")}},
	})
	msg := new(dns.Msg)
	msg.Id = dns.Id()
	msg.Question = questions
	writer := &testResponseWriter{
		local:  &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 53},
		remote: &net.UDPAddr{IP: net.ParseIP("192.0.2.44"), Port: 50000},
	}
	// A question must never stop the server.
	defer func() {
		if reason := recover(); reason != nil {
			t.Fatalf("the query handler panicked: %v", reason)
		}
	}()
	handler(writer, msg)
	if writer.msg == nil {
		t.Fatal("expected a DNS response")
	}
	return writer.msg
}

func TestAnswersCarryTheAuthoritativeBit(t *testing.T) {
	in := func(name string, qtype uint16) dns.Question {
		return dns.Question{Name: name, Qtype: qtype, Qclass: dns.ClassINET}
	}
	tests := []struct {
		name      string
		questions []dns.Question
		answers   int
		want      bool
	}{
		{"record of a zone", []dns.Question{in("www.example.com.", dns.TypeA)}, 1, true},
		{"upper case", []dns.Question{in("WWW.Example.COM.", dns.TypeA)}, 1, true},
		{"NS at the top of a zone", []dns.Question{in("example.com.", dns.TypeNS)}, 1, true},
		{"the alias itself", []dns.Question{in("alias.example.com.", dns.TypeCNAME)}, 1, true},
		{"ACME challenge", []dns.Question{in("_acme-challenge.www.example.com.", dns.TypeTXT)}, 1, true},
		{"NS at the top of a served child", []dns.Question{in("served.example.com.", dns.TypeNS)}, 1, true},
		{"record of a served child", []dns.Question{in("www.served.example.com.", dns.TypeA)}, 1, true},
		{"two records of a zone", []dns.Question{in("www.example.com.", dns.TypeA), in("example.com.", dns.TypeNS)}, 2, true},

		{"address of an alias", []dns.Question{in("alias.example.com.", dns.TypeA)}, 2, true},
		{"missing type", []dns.Question{in("www.example.com.", dns.TypeAAAA)}, 0, true},
		{"missing name", []dns.Question{in("missing.example.com.", dns.TypeA)}, 0, true},

		{"NS at a delegation", []dns.Question{in("sub.example.com.", dns.TypeNS)}, 0, false},
		{"glue under a delegation", []dns.Question{in("ns.sub.example.com.", dns.TypeA)}, 0, false},
		{"record outside every zone", []dns.Question{in("www.example.org.", dns.TypeA)}, 1, false},
		{"escaped dot is not a boundary", []dns.Question{in(`a\.example.com.`, dns.TypeA)}, 1, false},
		{"any class", []dns.Question{{Name: "www.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassANY}}, 1, false},
		{"unknown name second", []dns.Question{in("www.example.com.", dns.TypeA), in("www.example.org.", dns.TypeA)}, 2, false},
		{"unknown name first", []dns.Question{in("www.example.org.", dns.TypeA), in("www.example.com.", dns.TypeA)}, 2, false},
		{"no question", nil, 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ask(t, authorityConfig(t), tt.questions...)
			if len(got.Answer) != tt.answers {
				t.Fatalf("got %d answers, want %d", len(got.Answer), tt.answers)
			}
			if got.Authoritative != tt.want {
				t.Fatalf("authoritative = %v, want %v", got.Authoritative, tt.want)
			}
		})
	}
}

func TestRootZoneIsAuthoritative(t *testing.T) {
	cfg := newTestRuntimeConfig()
	cfg.Zones = []string{"."}
	for _, name := range []string{".", "www.example.com."} {
		if !cfg.isAuthoritativeForLocked(name) {
			t.Errorf("isAuthoritativeForLocked(%q) = false, want true under the root zone", name)
		}
	}
}
