package dnsd

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// zoneConfig serves zones with the given records.
func zoneConfig(t testing.TB, zones []string, records ...string) *RuntimeConfig {
	t.Helper()
	cfg := newTestRuntimeConfig()
	for _, zone := range zones {
		cfg.Zones = append(cfg.Zones, zone)
		cfg.updateZones = append(cfg.updateZones, zone)
		cfg.addNameLocked(zone)
	}
	for _, text := range records {
		rr, err := dns.NewRR(text)
		if err != nil {
			t.Fatalf("%q: %v", text, err)
		}
		appendAnswer(cfg, rr.Header().Rrtype, rr.Header().Name, rr)
	}
	return cfg
}

// section writes records as sorted text, to compare them whatever their order.
func section(records []dns.RR) []string {
	lines := []string{}
	for _, rr := range records {
		want, err := dns.NewRR(rr.String())
		if err != nil {
			lines = append(lines, err.Error())
			continue
		}
		lines = append(lines, want.String())
	}
	slices.Sort(lines)
	return lines
}

// parsed writes expected records the way section does.
func parsed(t *testing.T, texts []string) []string {
	t.Helper()
	records := []dns.RR{}
	for _, text := range texts {
		records = append(records, mustRR(t, text))
	}
	return section(records)
}

type lookupCase struct {
	name       string
	qname      string
	qtype      uint16
	rcode      int
	aa         bool
	answer     []string
	authority  []string
	additional []string
}

func checkLookups(t *testing.T, cfg *RuntimeConfig, tests []lookupCase) {
	t.Helper()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ask(t, cfg, dns.Question{Name: tt.qname, Qtype: tt.qtype, Qclass: dns.ClassINET})
			if got.Rcode != tt.rcode {
				t.Errorf("code = %s, want %s", dns.RcodeToString[got.Rcode], dns.RcodeToString[tt.rcode])
			}
			if got.Authoritative != tt.aa {
				t.Errorf("authoritative = %v, want %v", got.Authoritative, tt.aa)
			}
			for _, part := range []struct {
				name string
				got  []dns.RR
				want []string
			}{{"answer", got.Answer, tt.answer}, {"authority", got.Ns, tt.authority}, {"additional", got.Extra, tt.additional}} {
				if have, want := section(part.got), parsed(t, part.want); !slices.Equal(have, want) {
					t.Errorf("%s = %q, want %q", part.name, have, want)
				}
			}
		})
	}
}

// The zone and the questions of RFC 4592, section 2.2.1.
func TestWildcardsFollowRFC4592(t *testing.T) {
	const soa = "example. 300 IN SOA ns.example.com. admin.example. 1 2 3 4 300"
	cfg := zoneConfig(t, []string{"example."},
		"example. 3600 IN SOA ns.example.com. admin.example. 1 2 3 4 300",
		"example. 3600 IN NS ns.example.com.",
		"example. 3600 IN NS ns.example.net.",
		`*.example. 3600 IN TXT "this is a wildcard"`,
		"*.example. 3600 IN MX 10 host1.example.",
		`sub.*.example. 3600 IN TXT "this is not a wildcard"`,
		"host1.example. 3600 IN A 192.0.2.1",
		"_ssh._tcp.host1.example. 3600 IN SRV 0 0 22 host1.example.",
		"_ssh._tcp.host2.example. 3600 IN SRV 0 0 22 host2.example.",
		"subdel.example. 3600 IN NS ns.example.com.",
		"subdel.example. 3600 IN NS ns.example.net.",
	)
	checkLookups(t, cfg, []lookupCase{
		{name: "synthesized", qname: "host3.example.", qtype: dns.TypeMX, aa: true,
			answer: []string{"host3.example. 3600 IN MX 10 host1.example."}},
		{name: "synthesized without the type", qname: "host3.example.", qtype: dns.TypeA, aa: true, authority: []string{soa}},
		{name: "synthesized two labels down", qname: "foo.bar.example.", qtype: dns.TypeTXT, aa: true,
			answer: []string{`foo.bar.example. 3600 IN TXT "this is a wildcard"`}},
		{name: "existing name", qname: "host1.example.", qtype: dns.TypeMX, aa: true, authority: []string{soa}},
		{name: "existing name under the asterisk", qname: "sub.*.example.", qtype: dns.TypeMX, aa: true, authority: []string{soa}},
		{name: "closest ancestor has no wildcard", qname: "_telnet._tcp.host1.example.", qtype: dns.TypeSRV,
			rcode: dns.RcodeNameError, aa: true, authority: []string{soa}},
		{name: "below a delegation", qname: "host.subdel.example.", qtype: dns.TypeA,
			authority: []string{"subdel.example. 3600 IN NS ns.example.com.", "subdel.example. 3600 IN NS ns.example.net."}},
		{name: "below the asterisk", qname: "ghost.*.example.", qtype: dns.TypeMX,
			rcode: dns.RcodeNameError, aa: true, authority: []string{soa}},
		{name: "the asterisk itself", qname: "*.example.", qtype: dns.TypeMX, aa: true,
			answer: []string{"*.example. 3600 IN MX 10 host1.example."}},
		{name: "empty non-terminal", qname: "_tcp.host1.example.", qtype: dns.TypeA, aa: true, authority: []string{soa}},
		{name: "empty non-terminal is no wildcard match", qname: "host2.example.", qtype: dns.TypeMX, aa: true, authority: []string{soa}},
	})
	if got := cfg.Answers[dns.TypeSOA]["example."][0].Header().Ttl; got != 3600 {
		t.Errorf("the stored SOA record has TTL %d after the replies, want 3600", got)
	}
	if got := cfg.Answers[dns.TypeMX]["*.example."][0].Header().Name; got != "*.example." {
		t.Errorf("the stored wildcard is named %q after the replies", got)
	}
}

func TestNegativeAnswerTTLIsTheLowest(t *testing.T) {
	for _, tt := range []struct {
		name         string
		ttl, minimum uint32
		want         uint32
	}{{"minimum is lower", 3600, 60, 60}, {"TTL is lower", 30, 900, 30}} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := zoneConfig(t, []string{"example.com."},
				fmt.Sprintf("example.com. %d IN SOA ns.example.com. admin.example.com. 1 2 3 4 %d", tt.ttl, tt.minimum))
			checkLookups(t, cfg, []lookupCase{{name: "missing", qname: "missing.example.com.", qtype: dns.TypeA,
				rcode: dns.RcodeNameError, aa: true,
				authority: []string{fmt.Sprintf("example.com. %d IN SOA ns.example.com. admin.example.com. 1 2 3 4 %d", tt.want, tt.minimum)}}})
		})
	}
}

func TestAliasesAreFollowed(t *testing.T) {
	records := []string{
		"example.com. 60 IN SOA ns.example.com. admin.example.com. 1 2 3 4 60",
		"example.net. 60 IN SOA ns.example.net. admin.example.net. 1 2 3 4 60",
		"www.example.com. 60 IN A 192.0.2.10",
		"one.example.com. 60 IN CNAME WWW.example.com.",
		"two.example.com. 60 IN CNAME one.example.com.",
		"other.example.com. 60 IN CNAME www.example.net.",
		"www.example.net. 60 IN A 192.0.2.11",
		"out.example.com. 60 IN CNAME www.example.org.",
		"www.example.org. 60 IN A 192.0.2.12",
		"broken.example.com. 60 IN CNAME missing.example.net.",
		"self.example.com. 60 IN CNAME self.example.com.",
		"ping.example.com. 60 IN CNAME pong.example.com.",
		"pong.example.com. 60 IN CNAME ping.example.com.",
		"*.wild.example.com. 60 IN CNAME www.example.com.",
		"down.example.com. 60 IN CNAME host.sub.example.com.",
		"sub.example.com. 60 IN NS ns.sub.example.com.",
		"ns.sub.example.com. 60 IN A 192.0.2.20",
		"ns.sub.example.com. 60 IN AAAA 2001:db8::20",
	}
	var chain []string
	for i := range maxAliases + 2 {
		record := fmt.Sprintf("c%d.example.com. 60 IN CNAME c%d.example.com.", i, i+1)
		records = append(records, record)
		if i < maxAliases {
			chain = append(chain, record)
		}
	}
	cfg := zoneConfig(t, []string{"example.com.", "example.net."}, records...)
	checkLookups(t, cfg, []lookupCase{
		{name: "chain too long", qname: "c0.example.com.", qtype: dns.TypeA, aa: true, answer: chain}})
	if t.Failed() {
		t.Fatal("aliases are followed without a limit: the loops below would never end")
	}
	checkLookups(t, cfg, []lookupCase{
		{name: "one alias", qname: "one.example.com.", qtype: dns.TypeA, aa: true,
			answer: []string{records[3], records[2]}},
		{name: "two aliases", qname: "two.example.com.", qtype: dns.TypeA, aa: true,
			answer: []string{records[4], records[3], records[2]}},
		{name: "the alias is asked for", qname: "two.example.com.", qtype: dns.TypeCNAME, aa: true,
			answer: []string{records[4]}},
		{name: "another served zone", qname: "other.example.com.", qtype: dns.TypeA, aa: true,
			answer: []string{records[5], records[6]}},
		{name: "target without the type", qname: "one.example.com.", qtype: dns.TypeMX, aa: true,
			answer: []string{records[3]}, authority: []string{records[0]}},
		{name: "missing target", qname: "broken.example.com.", qtype: dns.TypeA, rcode: dns.RcodeNameError, aa: true,
			answer: []string{records[9]}, authority: []string{records[1]}},
		{name: "target outside the served zones", qname: "out.example.com.", qtype: dns.TypeA, aa: true,
			answer: []string{records[7]}},
		{name: "alias to itself", qname: "self.example.com.", qtype: dns.TypeA, aa: true,
			answer: []string{records[10]}},
		{name: "loop of two", qname: "ping.example.com.", qtype: dns.TypeA, aa: true,
			answer: []string{records[11], records[12]}},
		{name: "wildcard alias", qname: "any.wild.example.com.", qtype: dns.TypeA, aa: true,
			answer: []string{"any.wild.example.com. 60 IN CNAME www.example.com.", records[2]}},
		{name: "target below a delegation", qname: "down.example.com.", qtype: dns.TypeA, aa: true,
			answer: []string{records[14]}, authority: []string{records[15]}, additional: []string{records[16], records[17]}},
		{name: "every type at once", qname: "www.example.com.", qtype: dns.TypeANY},
	})
}

// A record of another type filed as an alias is not followed, nor given as one.
func TestMisfiledAliasIsNotFollowed(t *testing.T) {
	cfg := zoneConfig(t, []string{"example.com."},
		"example.com. 60 IN SOA ns.example.com. admin.example.com. 1 2 3 4 60")
	const name = "misfiled.example.com."
	appendAnswer(cfg, dns.TypeCNAME, name, &dns.TXT{
		Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60}, Txt: []string{"www.example.com."}})
	checkLookups(t, cfg, []lookupCase{{name: "misfiled", qname: name, qtype: dns.TypeA, aa: true}})
}

// A record of another type filed as a delegation does not stop the addresses of
// the real servers from being given.
func TestMisfiledDelegationIsSkipped(t *testing.T) {
	cfg := zoneConfig(t, []string{"example.com."})
	const name = "sub.example.com."
	appendAnswer(cfg, dns.TypeNS, name, &dns.TXT{
		Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60}, Txt: []string{"misfiled"}})
	appendAnswer(cfg, dns.TypeNS, name, mustRR(t, "sub.example.com. 60 IN NS ns.example.com."))
	appendAnswer(cfg, dns.TypeA, "ns.example.com.", mustRR(t, "ns.example.com. 60 IN A 192.0.2.20"))
	checkLookups(t, cfg, []lookupCase{{name: "misfiled", qname: "www.sub.example.com.", qtype: dns.TypeA,
		authority:  []string{`sub.example.com. 60 IN TXT "misfiled"`, "sub.example.com. 60 IN NS ns.example.com."},
		additional: []string{"ns.example.com. 60 IN A 192.0.2.20"}}})
}

// The delegation nearest to the top of the zone answers for all that is below.
func TestReferralNamesTheHighestDelegation(t *testing.T) {
	cfg := zoneConfig(t, []string{"example.com."},
		"sub.example.com. 60 IN NS ns.example.com.",
		"sub.example.com. 60 IN NS NS.example.com.",
		"ns.example.com. 60 IN A 192.0.2.20",
		"deep.sub.example.com. 60 IN NS ns.deep.sub.example.com.",
	)
	checkLookups(t, cfg, []lookupCase{{name: "two delegations", qname: "www.deep.sub.example.com.", qtype: dns.TypeA,
		authority:  []string{"sub.example.com. 60 IN NS ns.example.com.", "sub.example.com. 60 IN NS NS.example.com."},
		additional: []string{"ns.example.com. 60 IN A 192.0.2.20"}}})
}

func TestRootZoneAnswers(t *testing.T) {
	cfg := zoneConfig(t, []string{"."},
		". 60 IN SOA ns.example. admin.example. 1 2 3 4 60",
		"www.example. 60 IN A 192.0.2.10",
	)
	checkLookups(t, cfg, []lookupCase{
		{name: "missing", qname: "missing.", qtype: dns.TypeA, rcode: dns.RcodeNameError, aa: true,
			authority: []string{". 60 IN SOA ns.example. admin.example. 1 2 3 4 60"}},
		{name: "missing type at the root", qname: ".", qtype: dns.TypeA, aa: true,
			authority: []string{". 60 IN SOA ns.example. admin.example. 1 2 3 4 60"}},
	})
	appendAnswer(cfg, dns.TypeA, "*.", mustRR(t, "*. 60 IN A 192.0.2.99"))
	checkLookups(t, cfg, []lookupCase{{name: "wildcard under the root", qname: "missing.", qtype: dns.TypeA, aa: true,
		answer: []string{"missing. 60 IN A 192.0.2.99"}}})
}

// A challenge makes its name, and the names above it, exist while it is there.
func TestACMEChallengeNamesComeAndGo(t *testing.T) {
	cfg := zoneConfig(t, []string{"example.com."})
	cfg.ACMETXT = map[string]map[string]struct{}{}
	const owner = "_acme-challenge.new.example.com."
	code := func(name string) int {
		return ask(t, cfg, dns.Question{Name: name, Qtype: dns.TypeA, Qclass: dns.ClassINET}).Rcode
	}
	check := func(step string, want int) {
		t.Helper()
		for _, name := range []string{owner, "new.example.com."} {
			if got := code(name); got != want {
				t.Errorf("%s: %s gives %s, want %s", step, name, dns.RcodeToString[got], dns.RcodeToString[want])
			}
		}
	}
	check("before", dns.RcodeNameError)
	before := maps.Clone(cfg.names)
	cfg.presentACMETXT(owner, "one")
	cfg.presentACMETXT(owner, "two")
	check("two values", dns.RcodeSuccess)
	cfg.cleanupACMETXT(owner, "one")
	check("one value", dns.RcodeSuccess)
	cfg.cleanupACMETXT(owner, "two")
	check("after", dns.RcodeNameError)
	// Each renewal may use new names: what is left behind would pile up.
	if !maps.Equal(cfg.names, before) {
		t.Errorf("the index holds %v after the clean-up, want %v", cfg.names, before)
	}
	if got := code("example.com."); got != dns.RcodeSuccess {
		t.Errorf("the top of the zone gives %s after the clean-up", dns.RcodeToString[got])
	}
}

// A dynamic update is served at once as it will be after a restart.
func TestDynamicUpdateAddsNamesAndZones(t *testing.T) {
	cfg := zoneConfig(t, []string{"example.com."})
	cfg.ConfigDir = t.TempDir()
	payload := `
record "web" {
  type = "A"
  ip   = "192.0.2.10"
}
record "@" {
  type = "NS"
  ns   = "ns1.example.com."
}
zone "child.example.com." {
  records = ["web", "@"]
}
`
	if _, _, err := submitDynamicPayload(cfg, payload); err != nil {
		t.Fatal(err)
	}
	checkLookups(t, cfg, []lookupCase{
		{name: "added record", qname: "web.child.example.com.", qtype: dns.TypeA, aa: true,
			answer: []string{cfg.Answers[dns.TypeA]["web.child.example.com."][0].String()}},
		{name: "added name without the type", qname: "web.child.example.com.", qtype: dns.TypeMX, aa: true},
		{name: "missing name of the added zone", qname: "none.child.example.com.", qtype: dns.TypeA, rcode: dns.RcodeNameError, aa: true},
	})
	if _, _, err := submitDynamicPayload(cfg, payload); err != nil {
		t.Fatal(err)
	}
	if want := []string{"example.com.", "child.example.com."}; !slices.Equal(cfg.Zones, want) {
		t.Errorf("zones = %q after the same update twice, want %q", cfg.Zones, want)
	}
}

// A delegated name that is also served here is answered from its own zone.
func TestServedChildZoneWinsOverItsDelegation(t *testing.T) {
	cfg := zoneConfig(t, []string{"example.com.", "sub.example.com."},
		"sub.example.com. 300 IN NS ns1.sub.example.com.",
		"www.sub.example.com. 300 IN A 192.0.2.7",
	)
	checkLookups(t, cfg, []lookupCase{{name: "child record", qname: "www.sub.example.com.", qtype: dns.TypeA, aa: true,
		answer: []string{cfg.Answers[dns.TypeA]["www.sub.example.com."][0].String()}}})
}

func TestDynamicUpdateRefusesBadZoneNames(t *testing.T) {
	for _, zone := range []string{"", " ", "bad..name"} {
		cfg := zoneConfig(t, []string{"example.com."})
		cfg.ConfigDir = t.TempDir()
		payload := fmt.Sprintf(`
record "web" {
  type = "A"
  ip   = "192.0.2.10"
}
zone %q {
  records = ["web"]
}
`, zone)
		_, _, err := submitDynamicPayload(cfg, payload)
		if err == nil || !strings.Contains(err.Error(), "zone name is not valid") {
			t.Errorf("zone %q: error = %v, want the zone name refused", zone, err)
		}
		if want := []string{"example.com."}; !slices.Equal(cfg.Zones, want) {
			t.Errorf("zone %q: zones = %q, want %q", zone, cfg.Zones, want)
		}
		if stored, err := loadDynamicConfigs(cfg.ConfigDir); err != nil || len(stored) != 0 {
			t.Errorf("zone %q: %d stored updates, error %v, want none", zone, len(stored), err)
		}
	}
}

// A loaded zone exists even when it holds no record, and so do the names
// between it and the zone above.
func TestLoadedZoneWithoutRecordsExists(t *testing.T) {
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS("testdata/config_full")); err != nil {
		t.Fatal(err)
	}
	zones := []byte("zone \"empty.test.\" {\n  records = []\n}\nzone \"child.between.empty.test.\" {\n  records = []\n}\n")
	if err := os.WriteFile(filepath.Join(dir, "empty.hcl"), zones, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	checkLookups(t, cfg, []lookupCase{
		{name: "top", qname: "empty.test.", qtype: dns.TypeA, aa: true},
		{name: "above the child zone", qname: "between.empty.test.", qtype: dns.TypeA, aa: true},
		{name: "below", qname: "www.empty.test.", qtype: dns.TypeA, rcode: dns.RcodeNameError, aa: true},
	})
}

func BenchmarkLookup(b *testing.B) {
	for _, size := range []int{100, 100_000} {
		cfg := zoneConfig(b, []string{"example.com."},
			"example.com. 60 IN SOA ns.example.com. admin.example.com. 1 2 3 4 60",
			"www.example.com. 60 IN A 192.0.2.10",
			"alias.example.com. 60 IN CNAME www.example.com.")
		for i := range size {
			name := fmt.Sprintf("h%d.example.com.", i)
			appendAnswer(cfg, dns.TypeA, name, &dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}})
		}
		for _, name := range []string{"www", "alias", "missing"} {
			b.Run(fmt.Sprintf("%s/%d", name, size), func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					cfg.lookupLocked(name+".example.com.", dns.TypeA)
				}
			})
		}
	}
}
