//go:build unix

package machine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const sh = "/bin/sh"

func TestRunKeepsOutputOnExitStatus(t *testing.T) {
	out, err := Real().Run(context.Background(), sh, "-c", "echo out; echo err >&2; exit 3")
	if string(out) != "out\n" {
		t.Fatalf("output %q (standard error must not be in it)", out)
	}
	if c, ok := ExitCode(err); !ok || c != 3 {
		t.Fatalf("exit code %d, %v (%v)", c, ok, err)
	}
}

func TestRunMinimalEnvironment(t *testing.T) {
	t.Setenv("PQCHECK_TEST_SECRET", "x")
	t.Setenv("LD_PRELOAD", "/nonexistent.so")
	t.Setenv("WG_HIDE_KEYS", "never")
	out, err := Real().Run(context.Background(), sh, "-c", "env")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "PQCHECK_TEST_SECRET") || strings.Contains(string(out), "LD_PRELOAD") || !strings.Contains(string(out), "LC_ALL=C") ||
		!strings.Contains(string(out), "WG_HIDE_KEYS=always") {
		t.Fatalf("environment:\n%s", out)
	}
}

func TestRunClosedStdin(t *testing.T) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		out, err := Real().Run(context.Background(), sh, "-c", "cat")
		if err != nil || len(out) != 0 {
			t.Errorf("cat: %q, %v", out, err)
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("cat waited for input")
	}
}

func TestRunOutputCap(t *testing.T) {
	out, err := Real().Run(context.Background(), sh, "-c", "head -c 3000000 /dev/zero")
	if !errors.Is(err, ErrOutputTooLarge) || len(out) != MaxOutput {
		t.Fatalf("%d bytes, %v", len(out), err)
	}
}

// A child that keeps the output pipe open after its parent is killed does
// not hold Run past WaitDelay.
func TestRunTimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := Real().Run(ctx, sh, "-c", "sleep 30 & sleep 30")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("returned after %v", d)
	}
}

// A stat that fails for want of permission is no observation of absence.
func TestMissingNeedsNotExist(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads any directory")
	}
	dir := t.TempDir()
	locked := filepath.Join(dir, "locked")
	if err := os.Mkdir(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o700) })
	if Missing(filepath.Join(locked, "x")) {
		t.Fatal("Missing under a directory that cannot be searched")
	}
	if !Missing(filepath.Join(dir, "x")) {
		t.Fatal("not Missing for a name that does not exist")
	}
	if Missing(dir) {
		t.Fatal("Missing for a directory that exists")
	}
}
