//go:build !windows

package sshcheck

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Item 14 of review 1: runSSH bounds what it keeps of an ssh client's
// output and how long it waits for the pipes once the client is gone.
// These tests run a sh script as the "ssh" client.

// The bounds client.go names: 1 MiB per stream and a 2 s WaitDelay.
const (
	wantMaxSSHOutput = 1 << 20
	wantSSHWaitDelay = 2 * time.Second
)

// The constants are the values the tests above assume.
var _ = [1]struct{}{}[maxSSHOutput-wantMaxSSHOutput]
var _ = [1]struct{}{}[sshWaitDelay-wantSSHWaitDelay]

func shClient(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ssh")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// capBackstop ends a client the limit did not stop, and capStay is how
// long the client would otherwise stay. A client that is slow to start
// (a new script's first run on macOS took up to 3 s) still returns well
// before the backstop; only a client the limit did not stop reaches it.
const (
	capBackstop = 15 * time.Second
	capStay     = "600"
)

func TestRunSSHOutputCap(t *testing.T) {
	for name, redirect := range map[string]string{"stdout": "", "stderr": " >&2"} {
		t.Run(name, func(t *testing.T) {
			// 2 MiB, then the client stays: runSSH must stop it, not wait.
			p := shClient(t, "head -c 2097152 /dev/zero"+redirect+"\nexec sleep "+capStay)
			ctx, cancel := context.WithTimeout(context.Background(), capBackstop)
			defer cancel()
			start := time.Now()
			o, e, err := runSSH(ctx, p, "-G", "x")
			took := time.Since(start)
			t.Logf("returned after %v", took)
			if !errors.Is(err, errSSHOutputTooLarge) {
				t.Errorf("err %v after %d+%d bytes, want %v past %d bytes", err, len(o), len(e), errSSHOutputTooLarge, wantMaxSSHOutput)
			}
			if len(o) > wantMaxSSHOutput || len(e) > wantMaxSSHOutput {
				t.Errorf("kept %d stdout and %d stderr bytes, over %d", len(o), len(e), wantMaxSSHOutput)
			}
			if ctx.Err() != nil {
				t.Errorf("returned after %v, at the %v backstop; the client was not stopped at the limit", took, capBackstop)
			}
		})
	}
}

func TestRunSSHWaitDelay(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "pid")
	// A grandchild keeps stdout open after the client itself is killed.
	p := shClient(t, "sleep 30 &\necho $! > '"+pidFile+"'\nwait")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, _, err := runSSH(ctx, p, "-G", "x")
		done <- err
	}()
	// The client is stopped only once the grandchild runs, however late
	// the script starts; stopped earlier there is no grandchild and the
	// test would prove nothing.
	pid := 0
	for end := time.Now().Add(capBackstop); pid == 0 && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if b, err := os.ReadFile(pidFile); err == nil && strings.HasSuffix(string(b), "\n") {
			pid, _ = strconv.Atoi(strings.TrimSpace(string(b)))
		}
	}
	if pid <= 1 {
		cancel()
		<-done
		t.Fatalf("the client started no grandchild within %v", capBackstop)
	}
	defer syscall.Kill(pid, syscall.SIGKILL)
	stop := time.Now()
	cancel()
	limit := wantSSHWaitDelay + 3*time.Second
	select {
	case err := <-done:
		if err == nil {
			t.Error("err nil for a client stopped by its context")
		}
	case <-time.After(limit):
		t.Errorf("runSSH still waiting %v after the client was stopped, past WaitDelay %v and a margin; a grandchild holding stdout blocks it", limit, wantSSHWaitDelay)
		syscall.Kill(pid, syscall.SIGKILL)
		<-done
		return
	}
	t.Logf("returned %v after the client was stopped", time.Since(stop))
	// pqcheck stops ssh, not what ssh started (README): the grandchild
	// is still there.
	if err := syscall.Kill(pid, 0); err != nil {
		t.Errorf("the grandchild %d is gone after runSSH returned (%v); README says it can keep running", pid, err)
	}
}
