package hub

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"

	"keisi.dev/keisi-nix/go/hub/safe"
)

// The hub's state is files under Config.StateDir (mode 0700, every file
// 0600), written atomically: a temporary file in the same directory,
// fsync, rename, fsync of the directory. Everything read back is decoded
// strictly (unknown fields and trailing data are errors) and checked.

var (
	b64          = base64.RawURLEncoding.Strict()
	errNotExist  = os.ErrNotExist
	keyNameRe    = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
	targetNameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// ParseAppName checks an app name (package approve's syntax: what the
// servers accept).
func ParseAppName(s string) (string, error) {
	if _, err := safe.ParseApp(s); err != nil {
		return "", errors.New("bad app name")
	}
	return s, nil
}

// idRe is an id the hub makes (newID): the only path component taken from
// a request, and only after it matches.
var idRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// newID is 16 random bytes as 32 lowercase hex.
func newID() string { return randomHex(16) }

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand does not fail on Linux
	}
	return hex.EncodeToString(b)
}

// mkdirs makes a directory (and its parents) mode 0700.
func mkdirs(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

// writeAtomic replaces path with data, mode 0600.
func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// writeJSONFile writes v as JSON, atomically.
func writeJSONFile(path string, v any) error {
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	return writeAtomic(path, append(b, '\n'))
}

// errCorrupt marks a state file that exists but does not read back.
var errCorrupt = errors.New("damaged state file")

// readJSONFile reads path (at most max bytes) strictly into v. A missing
// file is os.ErrNotExist (test with errors.Is); anything else that goes
// wrong is errCorrupt, naming the file.
func readJSONFile(path string, max int64, v any) error {
	data, err := readCapped(path, max)
	if err != nil {
		return err
	}
	if err := decodeStrict(data, v); err != nil {
		return fmt.Errorf("%w: %s: %v", errCorrupt, path, err)
	}
	return nil
}

func readCapped(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, os.ErrNotExist
		}
		return nil, fmt.Errorf("%w: %s: %v", errCorrupt, path, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", errCorrupt, path, err)
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%w: %s: larger than %d bytes", errCorrupt, path, max)
	}
	return data, nil
}

// appendLine appends one line to path (created 0600) and fsyncs it.
func appendLine(path string, line []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
