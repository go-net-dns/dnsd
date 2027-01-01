package dnsd

import (
	"slices"

	"github.com/miekg/dns"
)

// isAuthoritativeForLocked reports whether the records the server holds at name
// are authoritative data of one of its zones (RFC 1034, section 4.2.1).
//
// It climbs from name towards the root and stops at the first zone boundary:
// the top of a served zone means the data is authoritative; NS records below
// that top mark a cut, and neither they nor the glue under them are. A name
// under no served zone is not authoritative either: a record may be written
// with an absolute name outside the zone that lists it.
//
// name must be normalised, and cfg.mu must be held.
func (cfg *RuntimeConfig) isAuthoritativeForLocked(name string) bool {
	for off, end := 0, false; !end; off, end = dns.NextLabel(name, off) {
		if slices.Contains(cfg.Zones, name[off:]) {
			return true
		}
		if len(cfg.Answers[dns.TypeNS][name[off:]]) > 0 {
			return false
		}
	}
	return slices.Contains(cfg.Zones, ".")
}
