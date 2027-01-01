package dnsd

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"
)

func addressUpdate(ip string) string {
	return "record \"api\" {\n  type = \"A\"\n  ip   = \"" + ip + "\"\n}\n" +
		"zone \"example.com.\" {\n  records = [\"api\"]\n}\n"
}

// storeUpdate writes an update file by hand.
func storeUpdate(t *testing.T, configDir, name, payload string) string {
	t.Helper()
	if err := os.MkdirAll(dyndnsDir(configDir), 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dyndnsDir(configDir), name)
	if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString([]byte(payload))), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// Updates accepted at the same time load again in the order they were applied.
func TestConcurrentUpdatesKeepTheirOrder(t *testing.T) {
	dir := fullConfigDir(t)
	live, err := loadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	const updates = 200
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range updates {
		wg.Go(func() {
			<-start
			if _, _, err := submitDynamicPayload(live, addressUpdate(fmt.Sprintf("192.0.2.%d", i))); err != nil {
				t.Errorf("update %d: %v", i, err)
			}
		})
	}
	close(start)
	wg.Wait()

	loaded, err := loadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(loaded.Answers[dns.TypeA]["api.example.com."]); got != updates {
		t.Errorf("%d addresses after loading, want %d", got, updates)
	}
	if !reflect.DeepEqual(answerTexts(loaded), answerTexts(live)) {
		t.Error("the answers after loading are not in the order they were applied")
	}
}

// A clock set back does not put a new update before the stored ones.
func TestUpdateFollowsTheStoredOnes(t *testing.T) {
	dir := t.TempDir()
	storeUpdate(t, dir, "9000000000000000000.hcl.b64", addressUpdate("192.0.2.1"))
	cfg := &RuntimeConfig{ConfigDir: dir, Answers: map[uint16]map[string][]dns.RR{}, updateZones: []string{"example.com."}}
	for _, want := range []string{"9000000000000000001", "9000000000000000002"} {
		id, path, err := submitDynamicPayload(cfg, addressUpdate("192.0.2.2"))
		if err != nil {
			t.Fatal(err)
		}
		if id != want || filepath.Base(path) != want+".hcl.b64" {
			t.Errorf("id = %s, file = %s, want %s", id, path, want)
		}
	}
}

// A reader never sees a part of an update.
func TestUpdateFileAppearsWhole(t *testing.T) {
	dir := t.TempDir()
	cfg := &RuntimeConfig{ConfigDir: dir, Answers: map[uint16]map[string][]dns.RR{}, updateZones: []string{"example.com."}}
	payload := addressUpdate("192.0.2.1") + "# " + strings.Repeat("x", 1<<20) + "\n"
	want := base64.StdEncoding.EncodedLen(len(payload))

	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 30 {
			if _, _, err := submitDynamicPayload(cfg, payload); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	for running := true; running; {
		select {
		case <-done:
			running = false
		default:
		}
		files, err := filepath.Glob(filepath.Join(dyndnsDir(dir), "*.hcl.b64"))
		if err != nil {
			t.Fatal(err)
		}
		if len(files) == 0 {
			continue
		}
		data, err := os.ReadFile(files[len(files)-1])
		if err != nil {
			t.Fatal(err)
		}
		if len(data) != want {
			t.Errorf("read %d bytes of an update of %d", len(data), want)
			break
		}
	}
	<-done
}

// An update that does not load is named in the error.
func TestLoadErrorNamesTheUpdate(t *testing.T) {
	const record = "record \"api\" {\n  type = \"A\"\n  ip   = \"192.0.2.1\"\n}\n"
	server, err := os.ReadFile("testdata/config_full/server.hcl")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ name, payload, want string }{
		{"server block", string(server), "must not contain server blocks"},
		{"empty label", strings.Replace(record, "api", "", 1), "record id cannot be empty"},
		{"label used twice", record + record, "duplicate record id: api"},
		{"unknown label", "zone \"example.com.\" {\n  records = [\"nowhere\"]\n}\n", "references unknown record id: nowhere"},
		{"bad address", strings.Replace(addressUpdate("192.0.2.1"), "192.0.2.1", "nowhere", 1), "nowhere"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := fullConfigDir(t)
			storeUpdate(t, dir, "1.hcl.b64", addressUpdate("192.0.2.9"))
			path := storeUpdate(t, dir, "2.hcl.b64", test.payload)
			_, err := loadConfig(dir)
			if err == nil || !strings.Contains(err.Error(), test.want) || !strings.HasPrefix(err.Error(), path+": ") {
				t.Errorf("error = %v, want %q after %q", err, test.want, path+": ")
			}
		})
	}
}
