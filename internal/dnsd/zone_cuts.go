package dnsd

import "github.com/miekg/dns"

// zoneCuts tells the records of one zone from those of the served zones below
// it, which the configuration keeps in the same maps.
type zoneCuts struct {
	zone     string
	children map[string]bool // served zones strictly below zone
	glue     map[string]bool // name servers the zone's NS records point to
}

// zoneCutsLocked finds the cuts below zone, a normalized name. cfg.mu must be
// held.
func (cfg *RuntimeConfig) zoneCutsLocked(zone string) zoneCuts {
	cuts := zoneCuts{zone: zone, children: map[string]bool{}, glue: map[string]bool{}}
	for _, served := range cfg.Zones {
		if served != zone && dns.IsSubDomain(zone, served) {
			cuts.children[served] = true
		}
	}
	if len(cuts.children) == 0 {
		return cuts
	}
	for owner, rrs := range cfg.Answers[dns.TypeNS] {
		if !dns.IsSubDomain(zone, owner) || !cuts.includes(dns.TypeNS, owner) {
			continue
		}
		for _, rr := range rrs {
			if ns, ok := rr.(*dns.NS); ok {
				cuts.glue[normalizeName(ns.Ns)] = true
			}
		}
	}
	return cuts
}

// child returns the highest served zone below the zone that holds name, or ""
// when name belongs to the zone itself.
func (cuts zoneCuts) child(name string) string {
	highest := ""
	if len(cuts.children) == 0 {
		return highest
	}
	for suffix := range suffixes(name) {
		if suffix == cuts.zone {
			break
		}
		if cuts.children[suffix] {
			highest = suffix
		}
	}
	return highest
}

// includes reports whether a transfer of the zone carries the records of type
// rrtype at owner, a name at or below the zone. Of a zone below, it carries the
// NS records at the cut (RFC 5936, section 3.2) and the addresses of the name
// servers (section 3.3), nothing else.
func (cuts zoneCuts) includes(rrtype uint16, owner string) bool {
	child := cuts.child(owner)
	switch {
	case child == "":
		return true
	case rrtype == dns.TypeNS:
		return owner == child
	case rrtype == dns.TypeA, rrtype == dns.TypeAAAA:
		return cuts.glue[owner]
	}
	return false
}
