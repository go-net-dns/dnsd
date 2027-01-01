package dnsd

import (
	"fmt"

	"github.com/miekg/dns"
)

// zoneNames returns the normalised names of zones.
func zoneNames(zones []ZoneConfig) []string {
	names := make([]string, 0, len(zones))
	for _, zone := range zones {
		names = append(names, normalizeName(zone.Name))
	}
	return names
}

// checkUpdateZones refuses an update that holds a zone, or a record of a zone,
// outside the configured zones. Only owner names count: a CNAME or an MX may
// point anywhere. A label that names no record is left to the caller.
func checkUpdateZones(configured []string, update *PartialConfig) error {
	records := make(map[string]struct{}, len(update.Records))
	for _, rec := range update.Records {
		records[rec.ID] = struct{}{}
	}
	for _, zone := range update.Zones {
		zoneName := normalizeName(zone.Name)
		if !insideZones(configured, zoneName) {
			return fmt.Errorf("zone %s is outside the zones of the configuration files", zoneName)
		}
		for _, ref := range zone.Records {
			if _, known := records[ref]; !known {
				continue
			}
			// A label ending with a dot is a full name, which the zone does not bound.
			if owner := fqdnInZone(ref, zoneName); !insideZones(configured, owner) {
				return fmt.Errorf("record %s is outside the zones of the configuration files", owner)
			}
		}
	}
	return nil
}

// insideZones tells whether name is one of zones or below one of them.
func insideZones(zones []string, name string) bool {
	for _, zone := range zones {
		if dns.IsSubDomain(zone, name) {
			return true
		}
	}
	return false
}
