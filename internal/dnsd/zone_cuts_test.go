package dnsd

import (
	"slices"
	"testing"

	"github.com/miekg/dns"
)

// transferConfig serves zones with the given records.
func transferConfig(t *testing.T, zones []string, records ...string) *RuntimeConfig {
	t.Helper()
	cfg := newTestRuntimeConfig()
	cfg.Zones = zones
	for _, text := range records {
		rr := mustRR(t, text)
		header := rr.Header()
		if cfg.Answers[header.Rrtype] == nil {
			cfg.Answers[header.Rrtype] = map[string][]dns.RR{}
		}
		cfg.Answers[header.Rrtype][header.Name] = append(cfg.Answers[header.Rrtype][header.Name], rr)
	}
	return cfg
}

// checkTransfer compares a full transfer of zone with the expected records: the
// SOA first and last, and the others in any order.
func checkTransfer(t *testing.T, cfg *RuntimeConfig, zone string, soa string, others ...string) {
	t.Helper()
	envelope, err := cfg.zoneTransferEnvelope(zone, dns.TypeAXFR, 0)
	if err != nil {
		t.Fatalf("transfer of %s: %v", zone, err)
	}
	var got []string
	for _, rr := range envelope.RR {
		got = append(got, rr.String())
	}
	want := mustRR(t, soa).String()
	if len(got) < 2 || got[0] != want || got[len(got)-1] != want {
		t.Fatalf("transfer of %s does not start and end with its SOA: %q", zone, got)
	}
	got = got[1 : len(got)-1]
	var expected []string
	for _, text := range others {
		expected = append(expected, mustRR(t, text).String())
	}
	slices.Sort(got)
	slices.Sort(expected)
	if !slices.Equal(got, expected) {
		t.Errorf("transfer of %s:\n got %q\nwant %q", zone, got, expected)
	}
}

const (
	parentSOA = "example.com. 60 IN SOA ns1.example.com. host.example.com. 10 3600 600 86400 60"
	childSOA  = "lab.example.com. 60 IN SOA ns.lab.example.com. host.example.com. 20 3600 600 86400 60"
	deepSOA   = "deep.lab.example.com. 60 IN SOA ns.deep.lab.example.com. host.example.com. 30 3600 600 86400 60"
)

func TestTransferStopsAtServedChildZones(t *testing.T) {
	parent := []string{
		"example.com. 60 IN NS ns1.example.com.",
		"ns1.example.com. 60 IN A 192.0.2.1",
		"xlab.example.com. 60 IN A 192.0.2.2",
	}
	cut := []string{
		"lab.example.com. 60 IN NS ns.lab.example.com.",
		"ns.lab.example.com. 60 IN A 192.0.2.3",
		"ns.lab.example.com. 60 IN AAAA 2001:db8::3",
	}
	child := []string{
		"ns.lab.example.com. 60 IN TXT \"not an address\"",
		"lab.example.com. 60 IN A 192.0.2.4",
		"www.lab.example.com. 60 IN A 192.0.2.5",
	}
	deepCut := []string{
		"deep.lab.example.com. 60 IN NS ns.deep.lab.example.com.",
		"ns.deep.lab.example.com. 60 IN A 192.0.2.6",
	}
	deep := []string{"www.deep.lab.example.com. 60 IN A 192.0.2.7"}

	records := slices.Concat([]string{parentSOA, childSOA, deepSOA}, parent, cut, child, deepCut, deep)
	cfg := transferConfig(t, []string{"deep.lab.example.com.", "example.com.", "lab.example.com."}, records...)

	checkTransfer(t, cfg, "example.com.", parentSOA, slices.Concat(parent, cut)...)
	checkTransfer(t, cfg, "lab.example.com.", childSOA, slices.Concat(cut, child, deepCut)...)
	checkTransfer(t, cfg, "deep.lab.example.com.", deepSOA, slices.Concat(deepCut, deep)...)
}

func TestTransferKeepsGlueInAnotherChildZone(t *testing.T) {
	apex := "example.com. 60 IN NS ns.lab.example.com."
	cut := "other.example.com. 60 IN NS ns2.lab.example.com."
	glue := []string{"ns.lab.example.com. 60 IN A 192.0.2.1", "ns2.lab.example.com. 60 IN A 192.0.2.2"}
	cfg := transferConfig(t, []string{"example.com.", "lab.example.com.", "other.example.com."},
		parentSOA, childSOA, apex, cut, glue[0], glue[1], "www.lab.example.com. 60 IN A 192.0.2.3")

	checkTransfer(t, cfg, "example.com.", parentSOA, apex, cut, glue[0], glue[1])
}

func TestTransferLeavesOutAChildZoneWithoutNS(t *testing.T) {
	cfg := transferConfig(t, []string{"example.com.", "lab.example.com."},
		parentSOA, childSOA, "www.lab.example.com. 60 IN A 192.0.2.3")

	checkTransfer(t, cfg, "example.com.", parentSOA)
}

// Names below a delegation to another server are not served, but a transfer
// must carry them (RFC 5936, section 3.5).
func TestTransferKeepsNamesBelowADelegation(t *testing.T) {
	records := []string{
		"away.example.com. 60 IN NS ns.example.net.",
		"www.away.example.com. 60 IN A 192.0.2.3",
	}
	cfg := transferConfig(t, []string{"example.com.", "lab.example.com."}, append(records, parentSOA)...)

	checkTransfer(t, cfg, "example.com.", parentSOA, records...)
}

func TestTransferOfTheRootStopsAtServedZones(t *testing.T) {
	rootSOA := ". 60 IN SOA ns.example.net. host.example.net. 1 3600 600 86400 60"
	cut := "example.com. 60 IN NS ns1.example.net."
	cfg := transferConfig(t, []string{".", "example.com."},
		rootSOA, parentSOA, cut, "www.example.com. 60 IN A 192.0.2.3", "host.test. 60 IN A 192.0.2.4")

	checkTransfer(t, cfg, ".", rootSOA, cut, "host.test. 60 IN A 192.0.2.4")
}

func TestTransferLeavesOutTheChallengesOfAChildZone(t *testing.T) {
	cfg := transferConfig(t, []string{"example.com.", "lab.example.com."}, parentSOA, childSOA)
	cfg.ACMETTL = 60
	cfg.ACMETXT = map[string]map[string]struct{}{
		"_acme-challenge.example.com.":     {"parent": {}},
		"_acme-challenge.lab.example.com.": {"child": {}},
	}

	checkTransfer(t, cfg, "example.com.", parentSOA, "_acme-challenge.example.com. 60 IN TXT \"parent\"")
	checkTransfer(t, cfg, "lab.example.com.", childSOA, "_acme-challenge.lab.example.com. 60 IN TXT \"child\"")
}
