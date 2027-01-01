package dnsd

import (
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
)

var errSync = errors.New("sync refused")

// failSync makes the sync of dir fail, and returns the directories synced
// before and after it.
func failSync(t *testing.T, dir string) *[]string {
	t.Helper()
	synced := &[]string{}
	syncDir = func(d string) error {
		*synced = append(*synced, d)
		if d == dir {
			return errSync
		}
		return syncDirectory(d)
	}
	t.Cleanup(func() { syncDir = syncDirectory })
	return synced
}

func fileNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func TestWriteFile(t *testing.T) {
	dir := t.TempDir()
	synced := failSync(t, "")
	path := filepath.Join(dir, "a.json")
	if err := writeFile(path, []byte("content")); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "content" {
		t.Errorf("content = %q, %v", data, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, want 0600", info.Mode().Perm())
	}
	if names := fileNames(t, dir); !slices.Equal(names, []string{"a.json"}) {
		t.Errorf("files = %v", names)
	}
	if !slices.Equal(*synced, []string{dir}) {
		t.Errorf("synced = %v, want the directory", *synced)
	}
}

func TestWriteFileLeavesNothingAfterAnError(t *testing.T) {
	t.Run("no directory", func(t *testing.T) {
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("panic: %v", r)
			}
		}()
		err := writeFile(filepath.Join(t.TempDir(), "absent", "a.json"), nil)
		if !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("error = %v, want %v", err, fs.ErrNotExist)
		}
	})
	t.Run("write", func(t *testing.T) {
		dir := t.TempDir()
		// A file open for reading only refuses the write.
		createTemp = func(dir, _ string) (*os.File, error) {
			return os.OpenFile(filepath.Join(dir, ".new-1"), os.O_CREATE|os.O_RDONLY, 0o600)
		}
		t.Cleanup(func() { createTemp = os.CreateTemp })
		var pathErr *fs.PathError
		if err := writeFile(filepath.Join(dir, "a.json"), []byte("x")); !errors.As(err, &pathErr) || pathErr.Op != "write" {
			t.Errorf("error = %v, want the error of the write", err)
		}
		if names := fileNames(t, dir); len(names) != 0 {
			t.Errorf("files = %v, want none", names)
		}
	})
	t.Run("rename", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "a.json")
		if err := os.Mkdir(path, 0o755); err != nil {
			t.Fatal(err)
		}
		var linkErr *os.LinkError
		if err := writeFile(path, nil); !errors.As(err, &linkErr) {
			t.Errorf("error = %v, want the error of the rename", err)
		}
		if names := fileNames(t, dir); !slices.Equal(names, []string{"a.json"}) {
			t.Errorf("files = %v", names)
		}
	})
	t.Run("sync of the directory", func(t *testing.T) {
		dir := t.TempDir()
		failSync(t, dir)
		if err := writeFile(filepath.Join(dir, "a.json"), nil); !errors.Is(err, errSync) {
			t.Errorf("error = %v, want %v", err, errSync)
		}
		if names := fileNames(t, dir); len(names) != 0 {
			t.Errorf("files = %v, want none", names)
		}
	})
}

func TestWriteAndCloseErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	readOnly, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeAndClose(readOnly, []byte("x")); err == nil {
		t.Error("no error from a file that cannot be written")
	}
	if err := readOnly.Close(); !errors.Is(err, os.ErrClosed) {
		t.Errorf("second close = %v, want %v", err, os.ErrClosed)
	}

	// A pipe takes the bytes but cannot be synced.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if err := writeAndClose(w, []byte("x")); err == nil {
		t.Error("no error from a file that cannot be synced")
	}
}

func TestSyncDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := syncDirectory(dir); err != nil {
		t.Error(err)
	}
	if err := syncDirectory(filepath.Join(dir, "absent")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("error = %v, want %v", err, fs.ErrNotExist)
	}
}

func TestSyncUnsupported(t *testing.T) {
	for _, test := range []struct {
		err  error
		want bool
	}{
		{nil, false},
		{syscall.EIO, false},
		{&fs.PathError{Op: "sync", Path: "d", Err: syscall.EINVAL}, true},
		{&fs.PathError{Op: "sync", Path: "d", Err: syscall.ENOTSUP}, true},
	} {
		if got := syncUnsupported(test.err); got != test.want {
			t.Errorf("syncUnsupported(%v) = %v", test.err, got)
		}
	}
}

func TestNextUpdateID(t *testing.T) {
	const now = 1_800_000_000_000_000_000
	for _, test := range []struct {
		name  string
		files []string
		now   int64
		want  string
	}{
		{"no file", nil, now, "1800000000000000000"},
		{"older file", []string{"1799999999999999999.hcl.b64"}, now, "1800000000000000000"},
		{"same time", []string{"1800000000000000000.hcl.b64"}, now, "1800000000000000001"},
		{"later files", []string{"1800000000000000007.hcl.b64", "1800000000000000005.HCL.B64"}, now, "1800000000000000008"},
		{"clock near 1970", []string{"2.hcl.b64"}, 5, "1000000000000000000"},
		{"other names", []string{"first.hcl.b64", "1900000000000000000.txt", ".new-1900000000000000000"}, now, "1800000000000000000"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := nextUpdateID(entriesNamed(t, test.files), test.now)
			if err != nil || got != test.want {
				t.Errorf("id = %s, %v, want %s", got, err, test.want)
			}
		})
	}

	last := fmt.Sprintf("%d.hcl.b64", int64(math.MaxInt64))
	if id, err := nextUpdateID(entriesNamed(t, []string{last}), now); err == nil || !strings.Contains(err.Error(), last) {
		t.Errorf("id = %q, error = %v, want an error naming %s", id, err, last)
	}
}

func entriesNamed(t *testing.T, names []string) []os.DirEntry {
	t.Helper()
	dir := t.TempDir()
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

// An update that is not stored is not applied.
func TestUpdateNotStored(t *testing.T) {
	submit := func(t *testing.T, dir string) error {
		t.Helper()
		cfg := &RuntimeConfig{ConfigDir: dir, Answers: map[uint16]map[string][]dns.RR{}, updateZones: []string{"example.com."}}
		_, _, err := submitDynamicPayload(cfg, addressUpdate("192.0.2.1"))
		if len(cfg.Answers[dns.TypeA]) != 0 {
			t.Errorf("answers = %v, want none", cfg.Answers)
		}
		return err
	}
	t.Run("sync of the configuration directory", func(t *testing.T) {
		dir := t.TempDir()
		failSync(t, dir)
		if err := submit(t, dir); !errors.Is(err, errSync) {
			t.Errorf("error = %v, want %v", err, errSync)
		}
		if names := fileNames(t, dir); len(names) != 0 {
			t.Errorf("files = %v, want none", names)
		}
	})
	t.Run("sync of the updates", func(t *testing.T) {
		dir := t.TempDir()
		failSync(t, dyndnsDir(dir))
		if err := submit(t, dir); !errors.Is(err, errSync) {
			t.Errorf("error = %v, want %v", err, errSync)
		}
		if names := fileNames(t, dyndnsDir(dir)); len(names) != 0 {
			t.Errorf("files = %v, want none", names)
		}
	})
	t.Run("updates that cannot be listed", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root can read every directory")
		}
		dir := t.TempDir()
		// Files can be added to the directory, but not listed.
		if err := os.Mkdir(dyndnsDir(dir), 0o300); err != nil {
			t.Fatal(err)
		}
		// syncDirectory could not open it either, which would hide the cause.
		syncDir = func(string) error { return nil }
		t.Cleanup(func() {
			syncDir = syncDirectory
			if err := os.Chmod(dyndnsDir(dir), 0o700); err != nil {
				t.Error(err)
			}
		})
		if err := submit(t, dir); !errors.Is(err, fs.ErrPermission) {
			t.Errorf("error = %v, want %v", err, fs.ErrPermission)
		}
	})
	t.Run("no id left", func(t *testing.T) {
		dir := t.TempDir()
		storeUpdate(t, dir, fmt.Sprintf("%d.hcl.b64", int64(math.MaxInt64)), addressUpdate("192.0.2.9"))
		if err := submit(t, dir); err == nil || !strings.Contains(err.Error(), "no update id left") {
			t.Errorf("error = %v, want no id left", err)
		}
	})
}

func TestTokenStorageSyncs(t *testing.T) {
	newConfig := func(dir string) *RuntimeConfig {
		return &RuntimeConfig{ConfigDir: dir, ACMETokens: map[string]string{}}
	}
	t.Run("new directory", func(t *testing.T) {
		dir := t.TempDir()
		cfg := newConfig(dir)
		failSync(t, dir)
		if _, err := cfg.createACMEToken("example.com."); !errors.Is(err, errSync) {
			t.Errorf("error = %v, want %v", err, errSync)
		}
		if names := fileNames(t, dir); len(names) != 0 || len(cfg.ACMETokens) != 0 {
			t.Errorf("files = %v, tokens = %d, want none", names, len(cfg.ACMETokens))
		}
	})
	t.Run("new token", func(t *testing.T) {
		dir := t.TempDir()
		cfg := newConfig(dir)
		failSync(t, acmeTokensDir(dir))
		if _, err := cfg.createACMEToken("example.com."); !errors.Is(err, errSync) {
			t.Errorf("error = %v, want %v", err, errSync)
		}
		if names := fileNames(t, acmeTokensDir(dir)); len(names) != 0 || len(cfg.ACMETokens) != 0 {
			t.Errorf("files = %v, tokens = %d, want none", names, len(cfg.ACMETokens))
		}
	})
	t.Run("revoked token", func(t *testing.T) {
		dir := t.TempDir()
		cfg := newConfig(dir)
		entry, err := cfg.createACMEToken("example.com.")
		if err != nil {
			t.Fatal(err)
		}
		failSync(t, acmeTokensDir(dir))
		if err := revoke(t, cfg, entry.Token); !errors.Is(err, errSync) {
			t.Errorf("error = %v, want %v", err, errSync)
		}
		if len(cfg.ACMETokens) != 0 {
			t.Error("the token is still accepted")
		}
	})
	t.Run("revoked token without a directory", func(t *testing.T) {
		cfg := newConfig(t.TempDir())
		cfg.ACMETokens["token"] = "_acme-challenge.example.com."
		if err := revoke(t, cfg, "token"); err != nil {
			t.Error(err)
		}
	})
}

// revoke revokes a token and reports a panic as a failure of the test. It stops
// the test then, because cfg.mu may still be locked.
func revoke(t *testing.T, cfg *RuntimeConfig, token string) error {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("revocation panicked: %v", r)
		}
	}()
	return cfg.revokeACMEToken(token)
}

// A revocation that failed can be tried again until the token is off the disk.
func TestRevokeTokenAgain(t *testing.T) {
	create := func(t *testing.T) (*RuntimeConfig, string, string) {
		t.Helper()
		dir := t.TempDir()
		cfg := &RuntimeConfig{ConfigDir: dir, ACMETokens: map[string]string{}}
		entry, err := cfg.createACMEToken("example.com.")
		if err != nil {
			t.Fatal(err)
		}
		return cfg, entry.Token, filepath.Join(acmeTokensDir(dir), entry.Token+".json")
	}
	finish := func(t *testing.T, cfg *RuntimeConfig, token string) {
		t.Helper()
		if err := revoke(t, cfg, token); err != nil {
			t.Errorf("second revocation: %v", err)
		}
		if names := fileNames(t, acmeTokensDir(cfg.ConfigDir)); len(names) != 0 {
			t.Errorf("files = %v, want none", names)
		}
		if err := revoke(t, cfg, token); err == nil || err.Error() != "token not found" {
			t.Errorf("third revocation: %v, want token not found", err)
		}
	}
	t.Run("file not deleted", func(t *testing.T) {
		cfg, token, path := create(t)
		// A directory that holds a file cannot be removed, even by root.
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(path, "held"), 0o700); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			var pathErr *fs.PathError
			if err := revoke(t, cfg, token); !errors.As(err, &pathErr) || pathErr.Path != path {
				t.Errorf("error = %v, want the error of the removal", err)
			}
			if len(cfg.ACMETokens) != 0 {
				t.Error("the token is still accepted")
			}
		}
		if err := os.Remove(filepath.Join(path, "held")); err != nil {
			t.Fatal(err)
		}
		finish(t, cfg, token)
	})
	t.Run("directory not synced", func(t *testing.T) {
		cfg, token, _ := create(t)
		failSync(t, acmeTokensDir(cfg.ConfigDir))
		if err := revoke(t, cfg, token); !errors.Is(err, errSync) {
			t.Errorf("error = %v, want %v", err, errSync)
		}
		synced := failSync(t, "")
		finish(t, cfg, token)
		if !slices.Equal(*synced, []string{acmeTokensDir(cfg.ConfigDir)}) {
			t.Errorf("synced = %v, want the directory of the tokens once", *synced)
		}
	})
	t.Run("while another token is being stored", func(t *testing.T) {
		cfg, token, path := create(t)
		syncing, release := make(chan struct{}, 2), make(chan struct{})
		syncDir = func(string) error {
			syncing <- struct{}{}
			<-release
			return nil
		}
		t.Cleanup(func() { syncDir = syncDirectory })
		created, revoked := make(chan error, 1), make(chan error, 1)
		go func() {
			_, err := cfg.createACMEToken("example.org.")
			created <- err
		}()
		<-syncing
		go func() { revoked <- cfg.revokeACMEToken(token) }()
		deadline := time.Now().Add(10 * time.Second)
		for cfg.isACMETokenAllowed(token, "_acme-challenge.example.com.") {
			if time.Now().After(deadline) {
				t.Error("the token is accepted until the other one is stored")
				break
			}
			time.Sleep(time.Millisecond)
		}
		close(release)
		if err := <-created; err != nil {
			t.Errorf("creation: %v", err)
		}
		if err := <-revoked; err != nil {
			t.Errorf("revocation: %v", err)
		}
		if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("file of the token: %v, want none", err)
		}
	})
}

// An error of the configuration files does not blame a stored update.
func TestLoadErrorWithoutTheUpdate(t *testing.T) {
	for _, test := range []struct{ name, old, replacement, want string }{
		{"no server", "", "", "no server block found"},
		{"upstream", "port        = 53\n", "port = 53\nsystem_resolver = true\n", "cannot set both addr and system_resolver"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := fullConfigDir(t)
			path := filepath.Join(dir, "server.hcl")
			server, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			text := ""
			if test.old != "" {
				text = strings.Replace(string(server), test.old, test.replacement, 1)
			}
			if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
			stored := storeUpdate(t, dir, "1800000000000000000.hcl.b64", addressUpdate("192.0.2.1"))
			_, err = loadConfig(dir)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error = %v, want %q", err, test.want)
			}
			if strings.Contains(err.Error(), stored) {
				t.Errorf("error = %v, want no name of an update", err)
			}
		})
	}
}

// A crash can leave a file half written under its temporary name.
func TestTemporaryFilesAreNotLoaded(t *testing.T) {
	dir := fullConfigDir(t)
	storeUpdate(t, dir, ".new-123", "record \"cut")
	if err := os.MkdirAll(acmeTokensDir(dir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(acmeTokensDir(dir), ".new-123"), []byte("{\"tok"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(dir); err != nil {
		t.Error(err)
	}
	if _, err := loadACMETokens(dir); err != nil {
		t.Error(err)
	}
}
