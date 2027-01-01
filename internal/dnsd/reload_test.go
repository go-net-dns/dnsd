package dnsd

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// fullConfigDir is a writable copy of testdata/config_full.
func fullConfigDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS("testdata/config_full")); err != nil {
		t.Fatal(err)
	}
	return dir
}

func answerTexts(cfg *RuntimeConfig) map[string][]string {
	texts := map[string][]string{}
	for qtype, byName := range cfg.Answers {
		for owner, rrs := range byName {
			key := dns.TypeToString[qtype] + " " + owner
			for _, rr := range rrs {
				texts[key] = append(texts[key], rr.String())
			}
		}
	}
	return texts
}

// Every accepted update loads again, and the server then answers as it did.
func TestAcceptedUpdatesLoadAgain(t *testing.T) {
	dir := fullConfigDir(t)
	live, err := loadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, update := range []struct{ label, ip, zone string }{
		{"api", "192.0.2.1", "one.example.com."},
		{"api", "192.0.2.2", "two.example.com."},
		{"api", "192.0.2.3", "one.example.com."},
		// A label and a zone of the configuration files.
		{"registry", "192.0.2.4", "example.com."},
	} {
		payload := "record \"" + update.label + "\" {\n  type = \"A\"\n  ip   = \"" + update.ip + "\"\n}\n" +
			"zone \"" + update.zone + "\" {\n  records = [\"" + update.label + "\"]\n}\n"
		if _, _, err := submitDynamicPayload(live, payload); err != nil {
			t.Fatal(err)
		}
	}

	loaded, err := loadConfig(dir)
	if err != nil {
		t.Fatalf("the accepted updates do not load: %v", err)
	}
	if got, want := answerTexts(loaded), answerTexts(live); !reflect.DeepEqual(got, want) {
		t.Errorf("answers after loading = %q, want %q", got, want)
	}
	for name, want := range map[string]int{"api.one.example.com.": 2, "api.two.example.com.": 1, "registry.example.com.": 2} {
		if got := len(loaded.Answers[dns.TypeA][name]); got != want {
			t.Errorf("%s has %d addresses, want %d", name, got, want)
		}
	}
	if !slices.Equal(loaded.Zones, live.Zones) {
		t.Errorf("zones after loading = %q, want %q", loaded.Zones, live.Zones)
	}
}

// Within the configuration files, a label still names one record.
func TestConfigurationRecordLabels(t *testing.T) {
	for _, test := range []struct{ name, extra, want string }{
		{"label used in two files", "record \"registry\" {\n  type = \"A\"\n  ip   = \"192.0.2.1\"\n}\n", "duplicate record id: registry"},
		{"empty label", "record \"\" {\n  type = \"A\"\n  ip   = \"192.0.2.1\"\n}\n", "record id cannot be empty"},
		{"unknown label", "zone \"other.test.\" {\n  records = [\"nowhere\"]\n}\n", "references unknown record id: nowhere"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := fullConfigDir(t)
			if err := os.WriteFile(filepath.Join(dir, "extra.hcl"), []byte(test.extra), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := loadConfig(dir); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Errorf("error = %v, want %q", err, test.want)
			}
		})
	}
}
