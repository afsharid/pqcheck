//go:build unix

package regfile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Open refuses a FIFO and a directory without opening them, and passes a
// missing file's error through.
func TestOpen(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("no FIFO: %v", err)
	}
	if _, _, err := Open(fifo); !errors.Is(err, ErrNotRegular) {
		t.Fatalf("FIFO: %v", err)
	}
	if _, _, err := Open(filepath.Join(dir, "gone")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing: %v", err)
	}
	if _, _, err := Open(dir); !errors.Is(err, ErrNotRegular) {
		t.Fatalf("directory: %v", err)
	}
	if _, err := ReadFile(fifo, 10); !errors.Is(err, ErrNotRegular) || !strings.Contains(err.Error(), fifo) {
		t.Fatalf("ReadFile FIFO: %v", err)
	}
}

// A regular file swapped for a FIFO between the stat and the open must
// not block the read: openReadOnly opens without waiting for a writer,
// and the stat on the handle refuses what it got.
func TestSwappedToFIFO(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := afterStat
	afterStat = func(path string) {
		if path == p {
			os.Remove(p)
			if err := syscall.Mkfifo(p, 0o600); err != nil {
				t.Errorf("no FIFO: %v", err)
			}
		}
	}
	t.Cleanup(func() { afterStat = old })
	done := make(chan error, 1)
	go func() {
		_, err := ReadFile(p, 10)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrNotRegular) {
			t.Fatalf("ReadFile after the swap: %v, want ErrNotRegular", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ReadFile blocked on a FIFO swapped in after the stat")
	}
}
