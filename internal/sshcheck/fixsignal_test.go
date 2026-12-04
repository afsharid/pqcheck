package sshcheck

import (
	"context"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

// signalHome is oneFake with the interrupt routed to a channel the test
// writes to, and a count of the ssh runs. send delivers one interrupt.
func signalHome(t *testing.T) (home string, fx Fixer, out *strings.Builder, send func(), runs *atomic.Int32) {
	t.Helper()
	home, fx, out = oneFake(t)
	runs = &atomic.Int32{}
	inner := runSSH
	runSSH = func(ctx context.Context, path string, args ...string) ([]byte, []byte, error) {
		runs.Add(1)
		return inner(ctx, path, args...)
	}
	t.Cleanup(func() { runSSH = inner })
	var c chan<- os.Signal
	oldNotify := notifyInterrupt
	notifyInterrupt = func(ch chan<- os.Signal) func() {
		c = ch
		return func() {}
	}
	t.Cleanup(func() { notifyInterrupt = oldNotify })
	send = func() {
		if c == nil {
			t.Fatal("no interrupt channel yet")
		}
		c <- os.Interrupt
	}
	return home, fx, out, send, runs
}

// FAKE ssh. S9 of round S: an interrupt during the write. pqcheck starts
// no ssh to confirm it, rolls the write back and exits 1.
func TestFixFakeSignalDuringWrite(t *testing.T) {
	home, fx, out, send, runs := signalHome(t)
	before := tree(t, home)
	var at int32 = -1
	onReplace(t, func(string) {
		if at < 0 {
			send()
			at = runs.Load()
		}
	})
	code := fx.Apply(context.Background())
	if at < 0 {
		t.Fatalf("the write never reached its replacement\n%s", out)
	}
	if n := runs.Load() - at; n != 0 {
		t.Errorf("%d ssh runs after the interrupt, want none", n)
	}
	if code != FixExitNotDone {
		t.Errorf("exit %d, want %d\n%s", code, FixExitNotDone, out)
	}
	if got := tree(t, home); got != before {
		t.Errorf("home differs\nbefore:\n%s\nafter:\n%s\n%s", before, got, out)
	}
	if !strings.Contains(out.String(), "interrupted") {
		t.Errorf("output does not say interrupted:\n%s", out)
	}
}

// FAKE ssh. S9 of round S: a second interrupt during the rollback does
// not stop it: the file is as it was and the exit code is 1.
func TestFixFakeSecondSignalDuringRollback(t *testing.T) {
	home, fx, out, send, _ := signalHome(t)
	const orig = "Host example\n    User me\n"
	cfg := writeCfg(t, home, orig)
	n := 0
	onReplace(t, func(string) {
		n++
		send()
	})
	code := fx.Apply(context.Background())
	if n != 2 {
		t.Fatalf("%d replacements, want the write and the rollback\n%s", n, out)
	}
	if code != FixExitNotDone {
		t.Errorf("exit %d, want %d\n%s", code, FixExitNotDone, out)
	}
	if got := readStr(t, cfg); got != orig {
		t.Errorf("config not restored: %q\n%s", got, out)
	}
	if left := backupEntries(t, home); len(left) != 0 {
		t.Errorf("backup or record left: %q", left)
	}
}
