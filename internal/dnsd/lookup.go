package dnsd

import (
	"iter"
	"slices"

	"github.com/miekg/dns"
)

// maxAliases bounds how many CNAME records one reply follows. A longer chain is
// answered with its beginning, which a resolver can carry on from.
const maxAliases = 8

// lookupReply is what the served zones say about one question. Its records are
// copies that the caller may change.
type lookupReply struct {
	rcode         int
	authoritative bool
	answer        []dns.RR
	authority     []dns.RR
	additional    []dns.RR
}

// suffixes yields name, then each of its ancestors, down to the root.
func suffixes(name string) iter.Seq[string] {
	return func(yield func(string) bool) {
		for off, end := 0, name == "."; !end; off, end = dns.NextLabel(name, off) {
			if !yield(name[off:]) {
				return
			}
		}
		yield(".")
	}
}

// addNameLocked records that name holds data, which makes each of its ancestors
// exist too: a name with nothing but descendants is an empty non-terminal
// (RFC 4592, section 2.2.2). cfg.mu must be held for writing.
func (cfg *RuntimeConfig) addNameLocked(name string) {
	if cfg.names == nil {
		cfg.names = map[string]int{}
	}
	for suffix := range suffixes(name) {
		cfg.names[suffix]++
	}
}

// removeNameLocked undoes one addNameLocked. cfg.mu must be held for writing.
func (cfg *RuntimeConfig) removeNameLocked(name string) {
	for suffix := range suffixes(name) {
		if cfg.names[suffix]--; cfg.names[suffix] <= 0 {
			delete(cfg.names, suffix)
		}
	}
}

// zoneOfLocked returns the closest served zone at or above name.
func (cfg *RuntimeConfig) zoneOfLocked(name string) (string, bool) {
	for suffix := range suffixes(name) {
		if slices.Contains(cfg.Zones, suffix) {
			return suffix, true
		}
	}
	return "", false
}

// recordsLocked copies the records of one type held at owner, naming them name.
func (cfg *RuntimeConfig) recordsLocked(owner string, name string, qtype uint16) []dns.RR {
	var found []dns.RR
	for _, rr := range cfg.Answers[qtype][owner] {
		copied := dns.Copy(rr)
		if owner != name {
			copied.Header().Name = name
		}
		found = append(found, copied)
	}
	if qtype == dns.TypeTXT {
		for value := range cfg.ACMETXT[owner] {
			found = append(found, &dns.TXT{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: cfg.ACMETTL}, Txt: []string{value}})
		}
	}
	return found
}

// ownerLocked returns the name whose records answer for name inside zone: name
// itself when it exists, else the wildcard right under its closest existing
// ancestor (RFC 4592, section 3.3.1). No other wildcard is searched.
func (cfg *RuntimeConfig) ownerLocked(name string, zone string) (string, bool) {
	for suffix := range suffixes(name) {
		if cfg.names[suffix] == 0 && suffix != zone {
			continue
		}
		if suffix == name {
			return name, true
		}
		wildcard := "*." + suffix
		if suffix == "." {
			wildcard = "*."
		}
		return wildcard, cfg.names[wildcard] > 0
	}
	return "", false
}

// negativeSOALocked returns the SOA record that lets a resolver cache a missing
// name or type, or nothing when the zone has none. Its TTL is the lower of its
// own and of its MINIMUM field (RFC 2308, section 3).
func (cfg *RuntimeConfig) negativeSOALocked(zone string) []dns.RR {
	for _, rr := range cfg.recordsLocked(zone, zone, dns.TypeSOA) {
		if soa, ok := rr.(*dns.SOA); ok {
			soa.Hdr.Ttl = min(soa.Hdr.Ttl, soa.Minttl)
			return []dns.RR{soa}
		}
	}
	return nil
}

// referralLocked returns the NS records of the delegation that name, which is
// inside zone, falls under, with the addresses held for these servers
// (RFC 1034, section 4.3.2, step 3b). The delegation nearest to the top of the
// zone wins: what is below it belongs to somebody else.
func (cfg *RuntimeConfig) referralLocked(name string, zone string) (servers []dns.RR, addresses []dns.RR) {
	cut := ""
	for suffix := range suffixes(name) {
		if suffix == zone {
			break
		}
		if len(cfg.Answers[dns.TypeNS][suffix]) > 0 {
			cut = suffix
		}
	}
	servers = cfg.recordsLocked(cut, cut, dns.TypeNS)
	seen := map[string]bool{}
	for _, rr := range servers {
		ns, ok := rr.(*dns.NS)
		if !ok {
			continue
		}
		host := normalizeName(ns.Ns)
		if seen[host] {
			continue
		}
		seen[host] = true
		addresses = append(addresses, cfg.recordsLocked(host, host, dns.TypeA)...)
		addresses = append(addresses, cfg.recordsLocked(host, host, dns.TypeAAAA)...)
	}
	return servers, addresses
}

// lookupLocked answers one question of class IN from the served zones, after
// the algorithm of RFC 1034, section 4.3.2, as RFC 4592 corrects it.
//
// The authoritative bit speaks of the first name only, the code of the last one
// reached through aliases (RFC 2308, section 2.1).
//
// name must be normalised, and cfg.mu must be held.
func (cfg *RuntimeConfig) lookupLocked(name string, qtype uint16) lookupReply {
	var reply lookupReply
	var visited []string
	for {
		zone, served := cfg.zoneOfLocked(name)
		first := len(visited) == 0
		if !served {
			// Data listed under a name outside every zone is given as is; an
			// alias that leaves the served zones is left to the resolver.
			if first {
				reply.answer = cfg.recordsLocked(name, name, qtype)
			}
			return reply
		}
		if !cfg.isAuthoritativeForLocked(name) {
			reply.authority, reply.additional = cfg.referralLocked(name, zone)
			return reply
		}
		if first {
			reply.authoritative = true
		}

		owner, exists := cfg.ownerLocked(name, zone)
		if !exists {
			reply.rcode = dns.RcodeNameError
			reply.authority = cfg.negativeSOALocked(zone)
			return reply
		}
		if records := cfg.recordsLocked(owner, name, qtype); len(records) > 0 {
			reply.answer = append(reply.answer, records...)
			return reply
		}
		if qtype == dns.TypeANY {
			// This server does not answer QTYPE=*. Saying that the name has
			// no data would be false.
			reply.authoritative = false
			return reply
		}
		aliases := cfg.recordsLocked(owner, name, dns.TypeCNAME)
		if len(aliases) == 0 {
			reply.authority = cfg.negativeSOALocked(zone)
			return reply
		}
		alias, ok := aliases[0].(*dns.CNAME)
		if !ok {
			return reply
		}
		reply.answer = append(reply.answer, alias)
		visited = append(visited, name)
		name = normalizeName(alias.Target)
		if len(visited) == maxAliases || slices.Contains(visited, name) {
			return reply
		}
	}
}
