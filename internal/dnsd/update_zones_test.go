package dnsd

import (
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// labelUpdate is an update of one address, under label in zone.
func labelUpdate(label, zone string) string {
	return "record \"" + label + "\" {\n  type = \"A\"\n  ip   = \"192.0.2.1\"\n}\n" +
		"zone \"" + zone + "\" {\n  records = [\"" + label + "\"]\n}\n"
}

// outsideUpdates are updates outside example.com, and what their refusal names.
var outsideUpdates = []struct{ name, payload, want string }{
	{"another zone", labelUpdate("api", "example.net."), "zone example.net. is outside"},
	{"the root", labelUpdate("api", "."), "zone . is outside"},
	{"a parent", labelUpdate("api", "com."), "zone com. is outside"},
	{"a name with the same ending", labelUpdate("api", "badexample.com."), "zone badexample.com. is outside"},
	{"a full name elsewhere", labelUpdate("api.example.net.", "example.com."), "record api.example.net. is outside"},
	{"a second zone", labelUpdate("api", "example.com.") + "zone \"example.net.\" {\n  records = []\n}\n", "zone example.net. is outside"},
}

// An update outside the configured zones is neither stored nor applied.
func TestUpdateOutsideTheZones(t *testing.T) {
	for _, test := range outsideUpdates {
		t.Run(test.name, func(t *testing.T) {
			dir := fullConfigDir(t)
			cfg, err := loadConfig(dir)
			if err != nil {
				t.Fatal(err)
			}
			answers, zones := answerTexts(cfg), slices.Clone(cfg.Zones)

			_, _, err = submitDynamicPayload(cfg, test.payload)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Errorf("error = %v, want %q", err, test.want)
			}
			if got := answerTexts(cfg); !reflect.DeepEqual(got, answers) {
				t.Errorf("answers = %q, want %q", got, answers)
			}
			if !slices.Equal(cfg.Zones, zones) {
				t.Errorf("zones = %q, want %q", cfg.Zones, zones)
			}
			files, err := os.ReadDir(dyndnsDir(dir))
			if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			for _, file := range files {
				if strings.HasSuffix(file.Name(), ".hcl.b64") {
					t.Errorf("%s was stored", file.Name())
				}
			}
		})
	}
}

func TestUpdateInsideTheZones(t *testing.T) {
	for _, test := range []struct{ name, label, zone, owner string }{
		{"a configured zone", "api", "example.com.", "api.example.com."},
		{"no final dot, other case", "api", "Example.COM", "api.example.com."},
		{"a zone below", "api", "dev.example.com.", "api.dev.example.com."},
		{"a full name inside", "api.example.com.", "example.com.", "api.example.com."},
		{"a full name in another configured zone", "1.0.168.192.in-addr.arpa.", "example.com.", "1.0.168.192.in-addr.arpa."},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := fullConfigDir(t)
			cfg, err := loadConfig(dir)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := submitDynamicPayload(cfg, labelUpdate(test.label, test.zone)); err != nil {
				t.Fatal(err)
			}
			if got := answerTexts(cfg)["A "+test.owner]; len(got) != 1 {
				t.Errorf("answers for %s = %q, want one", test.owner, got)
			}
			if _, err := loadConfig(dir); err != nil {
				t.Errorf("the accepted update does not load: %v", err)
			}
		})
	}
}

// With the root among the configured zones, every name is inside.
func TestUpdateBelowAConfiguredRoot(t *testing.T) {
	cfg := zoneConfig(t, []string{"."})
	cfg.ConfigDir = t.TempDir()
	for _, zone := range []string{".", "example.net."} {
		if _, _, err := submitDynamicPayload(cfg, labelUpdate("api", zone)); err != nil {
			t.Errorf("zone %s: %v", zone, err)
		}
	}
}

// A stored update outside the zones stops the loading, and the error names it.
func TestStoredUpdateOutsideTheZones(t *testing.T) {
	for _, test := range outsideUpdates {
		t.Run(test.name, func(t *testing.T) {
			dir := fullConfigDir(t)
			storeUpdate(t, dir, "1.hcl.b64", addressUpdate("192.0.2.9"))
			path := storeUpdate(t, dir, "2.hcl.b64", test.payload)
			_, err := loadConfig(dir)
			if err == nil || !strings.HasPrefix(err.Error(), path+": ") || !strings.Contains(err.Error(), test.want) {
				t.Errorf("error = %v, want %q after %q", err, test.want, path+": ")
			}
		})
	}
}

// The zones an update can change are those of the configuration files only.
func TestUpdateZonesComeFromTheConfigurationFiles(t *testing.T) {
	dir := fullConfigDir(t)
	storeUpdate(t, dir, "1.hcl.b64", labelUpdate("api", "dev.example.com."))
	cfg, err := loadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"example.com.", "0.168.192.in-addr.arpa."}
	if !slices.Equal(cfg.updateZones, want) {
		t.Errorf("zones an update can change = %q, want %q", cfg.updateZones, want)
	}
	if !slices.Contains(cfg.Zones, "dev.example.com.") {
		t.Errorf("zones = %q, want dev.example.com. among them", cfg.Zones)
	}
}
