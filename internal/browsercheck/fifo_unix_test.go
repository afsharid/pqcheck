//go:build unix

package browsercheck

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/afsharid/pqcheck/internal/finding"
)

// Phase 4, L1. An Info.plist, application.ini or snap.yaml that is a FIFO
// is not opened: the audit returns, and the browser's version is unread.
func TestVersionFileFIFO(t *testing.T) {
	for _, c := range []struct{ goos, file string }{
		{"darwin", "/Applications/Google Chrome.app/Contents/Info.plist"},
		{"linux", "/usr/lib/firefox/application.ini"},
		{"linux", "/snap/chromium/current/meta/snap.yaml"},
	} {
		root := t.TempDir()
		s := System{GOOS: c.goos, Root: root, Home: "/h", Getenv: env(nil), Run: (&recorder{}).run}
		fifo := s.path(c.file)
		if err := os.MkdirAll(filepath.Dir(fifo), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(fifo, 0o600); err != nil {
			t.Skipf("no FIFO: %v", err)
		}
		fs := auditNoHang(t, s, fifo)
		if len(fs) != 1 || fs[0].Status != finding.Unknown || fs[0].Version != "" {
			t.Errorf("%s: %+v", c.file, fs)
		}
	}
}

// auditNoHang runs Audit in a goroutine. If it has not returned after a
// few seconds it is taken to be blocked opening fifo: the write end is
// opened and closed until it returns, so a broken build fails the test
// instead of hanging the run.
func auditNoHang(t *testing.T, s System, fifo string) []finding.Finding {
	t.Helper()
	done := make(chan []finding.Finding, 1)
	go func() { done <- Audit(context.Background(), s) }()
	select {
	case fs := <-done:
		return fs
	case <-time.After(5 * time.Second):
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if w, err := os.OpenFile(fifo, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			w.Close()
		}
		select {
		case <-done:
			t.Fatalf("audit blocked opening the FIFO %s", fifo)
		case <-time.After(50 * time.Millisecond):
		}
	}
	t.Fatalf("audit blocked opening the FIFO %s and did not return", fifo)
	return nil
}
