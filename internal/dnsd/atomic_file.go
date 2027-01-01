package dnsd

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// Variables so that a test can make them fail.
var (
	createTemp = os.CreateTemp
	syncDir    = syncDirectory
)

// writeFile writes a new file that only its owner can read. The file appears
// under its name whole, and is on disk when writeFile returns. After an error,
// no file is left.
//
// A crash can leave a file named ".new-*", which nothing reads.
func writeFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	// CreateTemp gives the file the mode 0600.
	f, err := createTemp(dir, ".new-*")
	if err != nil {
		return err
	}
	if err := writeAndClose(f, data); err != nil {
		_ = os.Remove(f.Name())
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		_ = os.Remove(f.Name())
		return err
	}
	// The name is on disk only once the directory is.
	if err := syncDir(dir); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

func writeAndClose(f *os.File, data []byte) error {
	_, err := f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

// syncDirectory puts on disk the names that a directory holds.
func syncDirectory(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = f.Sync()
	if syncUnsupported(err) {
		err = nil
	}
	return errors.Join(err, f.Close())
}

// syncUnsupported reports whether the file system cannot sync a directory.
func syncUnsupported(err error) bool {
	return errors.Is(err, syscall.EINVAL) || errors.Is(err, errors.ErrUnsupported)
}
