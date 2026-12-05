package sshcheck

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/afsharid/pqcheck/internal/finding"
)

// The private copies in verify.go: a caught SIGINT or SIGTERM must not
// leave a copy of the user's known_hosts (host names and keys) in the
// temporary directory, an error must name the file it came from and not
// the copy, and no copy's name may be a prefix of another's (the error
// writer replaces names by substring, so ".../1" would corrupt ".../10").

// khCopyFiles makes n temporary file paths and fills data with line, or
// per index.
func khCopyFiles(t *testing.T, n int, data func(i int) []byte) (files []string, blobs [][]byte) {
	t.Helper()
	for i := 0; i < n; i++ {
		files = append(files, filepath.Join(t.TempDir(), fmt.Sprintf("kh%d", i)))
		blobs = append(blobs, data(i))
	}
	return files, blobs
}

// The error an unreadable copy produces must name the known_hosts file
// the copy was made from: at 11 or more files ".../1" is a prefix of
// ".../10", so a substring replacement can write another file's name.
// Repeated because map order decides whether the corruption shows.
func TestKnownHostsCopyErrorNamesRealFile(t *testing.T) {
	good := []byte("x.example " + authorizedKey(newEd25519(t).PublicKey()) + "\n")
	for try := 0; try < 20; try++ {
		files, data := khCopyFiles(t, 12, func(i int) []byte {
			if i == 10 {
				return []byte("not a known_hosts line\n")
			}
			return good
		})
		_, _, err := knownHostsCopy(files, data)
		if err == nil {
			t.Fatal("no error for the unparsable copy")
		}
		if !strings.Contains(err.Error(), files[10]) {
			t.Fatalf("error %q does not name the file the bad copy came from (%s)", err, files[10])
		}
		if strings.Contains(err.Error(), "pqcheck-known_hosts-") {
			t.Fatalf("error %q names a copy, not the file", err)
		}
	}
}

// A failure writing a copy must name the known_hosts file, not the copy
// under the temporary directory.
func TestKnownHostsCopyWriteErrorNamesFile(t *testing.T) {
	good := []byte("x.example " + authorizedKey(newEd25519(t).PublicKey()) + "\n")
	files, data := khCopyFiles(t, 4, func(int) []byte { return good })
	old := khCopyWriteFile
	n := 0
	khCopyWriteFile = func(name string, b []byte, m os.FileMode) error {
		if n++; n == 3 {
			return &os.PathError{Op: "open", Path: name, Err: errors.New("no space left on device")}
		}
		return os.WriteFile(name, b, m)
	}
	t.Cleanup(func() { khCopyWriteFile = old })
	_, _, err := knownHostsCopy(files, data)
	if err == nil || !strings.Contains(err.Error(), files[2]) {
		t.Fatalf("write error %v does not name the file (%s)", err, files[2])
	}
	if strings.Contains(err.Error(), "pqcheck-known_hosts-") {
		t.Fatalf("write error %v names the copy under the temporary directory", err)
	}
}

// An interrupt caught while the copies are being made aborts the read
// and leaves no copy behind.
func TestKnownHostsCopyInterruptLeavesNone(t *testing.T) {
	good := []byte("x.example " + authorizedKey(newEd25519(t).PublicKey()) + "\n")
	files, data := khCopyFiles(t, 4, func(int) []byte { return good })
	var c chan<- os.Signal
	old := notifyInterrupt
	notifyInterrupt = func(ch chan<- os.Signal) func() {
		c = ch
		return func() {}
	}
	t.Cleanup(func() { notifyInterrupt = old })
	oldWrite := khCopyWriteFile
	var dir string
	khCopyWriteFile = func(name string, b []byte, m os.FileMode) error {
		dir = filepath.Dir(name)
		if c == nil {
			t.Error("no interrupt channel while a copy is written")
		} else {
			c <- os.Interrupt
		}
		return os.WriteFile(name, b, m)
	}
	t.Cleanup(func() { khCopyWriteFile = oldWrite })
	_, _, err := knownHostsCopy(files, data)
	if !errors.Is(err, errInterrupt) {
		t.Fatalf("error %v, want an interrupt", err)
	}
	if dir == "" {
		t.Fatal("no copy was written; the test saw no interrupt channel")
	}
	if _, serr := os.Stat(dir); !errors.Is(serr, os.ErrNotExist) {
		t.Errorf("the copy directory %s was left behind", dir)
	}
}

// End to end: the interrupt makes the result unknown and nothing is
// contacted.
func TestVerifyKnownHostsCopyInterruptConnectsNowhere(t *testing.T) {
	s := startServer(t, hybrid)
	var c chan<- os.Signal
	old := notifyInterrupt
	notifyInterrupt = func(ch chan<- os.Signal) func() {
		c = ch
		return func() {}
	}
	t.Cleanup(func() { notifyInterrupt = old })
	oldWrite := khCopyWriteFile
	khCopyWriteFile = func(name string, b []byte, m os.FileMode) error {
		if c == nil {
			t.Error("no interrupt channel while a copy is written")
		} else {
			c <- os.Interrupt
		}
		return os.WriteFile(name, b, m)
	}
	t.Cleanup(func() { khCopyWriteFile = oldWrite })
	_, port, _ := net.SplitHostPort(s.addr)
	kh := writeCase(t, khCase{content: "[*]:" + port + " " + authorizedKey(s.hostKey) + "\n"})
	cl := Client{Hostname: "localhost", Port: port, Kex: []string{hybrid}, UserKnownHosts: []string{kh}}
	r := caseRun(t, s, cl)
	if r.f.Status != finding.Unknown || r.dials != 0 || !strings.HasSuffix(r.f.Detail, "; it connected nowhere") {
		t.Errorf("status %s, dials %d, detail %q; want unknown, no connection", r.f.Status, r.dials, r.f.Detail)
	}
}

// Unused-signal sanity: with no interrupt the copies parse and are
// removed; the map points a copy name at its file.
func TestKnownHostsCopyGuard(t *testing.T) {
	good := []byte("x.example " + authorizedKey(newEd25519(t).PublicKey()) + "\n")
	files, data := khCopyFiles(t, 12, func(int) []byte { return good })
	cb, names, err := knownHostsCopy(files, data)
	if err != nil {
		t.Fatal(err)
	}
	if cb == nil {
		t.Fatal("no callback")
	}
	if len(names) != 12 {
		t.Fatalf("%d names for %d files", len(names), len(files))
	}
	for c, p := range names {
		if _, err := os.Stat(c); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("copy %s remains after the parse", c)
		}
		if !slices.Contains(files, p) {
			t.Errorf("name %s maps to %q, not a known_hosts file", c, p)
		}
	}
}
