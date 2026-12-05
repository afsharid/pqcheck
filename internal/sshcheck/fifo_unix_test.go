//go:build unix

package sshcheck

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/afsharid/pqcheck/internal/finding"
)

// mkfifo makes a FIFO in a new temporary directory.
func mkfifo(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skipf("no FIFO: %v", err)
	}
	return p
}

// auditNoHang runs Audit with one client in a goroutine. If it has not returned after a
// few seconds it is taken to be blocked opening fifo: the write end is
// opened and closed until the audit returns, so a broken build fails the
// test instead of hanging the run.
func auditNoHang(t *testing.T, fifo string, opts Options) finding.Finding {
	t.Helper()
	if opts.Clients == nil {
		opts.Clients = []string{"/fake/bin/ssh"}
	}
	// Audit, not auditOne: t.Fatal must not run on this goroutine.
	done := make(chan []finding.Finding, 1)
	go func() { done <- Audit(context.Background(), opts) }()
	select {
	case fs := <-done:
		if len(fs) != 1 {
			t.Fatalf("%d findings", len(fs))
		}
		t.Logf("detail: %s", fs[0].Detail)
		return fs[0]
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
	return finding.Finding{}
}

// Round 5, C. A config file ssh reports reading is a FIFO: the audit
// does not open it, gives unknown and names the file.
func TestAuditReportedFIFO(t *testing.T) {
	fakeAccountHome(t, t.TempDir())
	cfg := writeFile(t, filepath.Join(t.TempDir(), "user"), "Host *\n    KexAlgorithms mlkem768x25519-sha256\n")
	fifo := mkfifo(t)
	reportingSSH(t, mlkemG, cfg, fifo)
	f := auditNoHang(t, fifo, Options{ConfigFile: cfg})
	if f.Status != finding.Unknown || !strings.Contains(f.Detail, fifo) || !strings.Contains(f.Detail, "not a regular file") {
		t.Fatalf("got %+v", f)
	}
}

// Round 5, C. A file an Include line names is a FIFO: the prescan does
// not open it, gives unknown and names the file.
func TestAuditIncludedFIFO(t *testing.T) {
	fakeAccountHome(t, t.TempDir())
	fifo := mkfifo(t)
	cfg := writeFile(t, filepath.Join(t.TempDir(), "user"), "Include "+fifo+"\nHost *\n    KexAlgorithms mlkem768x25519-sha256\n")
	reportingSSH(t, mlkemG, cfg, fifo)
	f := auditNoHang(t, fifo, Options{ConfigFile: cfg})
	if f.Status != finding.Unknown || !strings.Contains(f.Detail, fifo) || !strings.Contains(f.Detail, "not a regular file") {
		t.Fatalf("got %+v", f)
	}
}

// Round B-06: unchanged() re-reads each scanned file to prove ssh saw
// the same bytes the scan did. A FIFO swapped in for a scanned file must
// be refused like any non-regular file, not block on ReadFile.
func TestUnchangedRefusesFIFO(t *testing.T) {
	fifo := mkfifo(t)
	fi, err := os.Stat(fifo)
	if err != nil {
		t.Fatal(err)
	}
	sc := &scanner{scanned: []scannedFile{{path: fifo, info: fi}}}
	done := make(chan error, 1)
	go func() { done <- sc.unchanged() }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("unchanged() returned nil for a FIFO in place of a scanned file")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("unchanged() blocked reading the FIFO")
	}
}
