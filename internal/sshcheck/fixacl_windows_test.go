//go:build windows

package sshcheck

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func icacls(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("icacls", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("icacls %q: %v\n%s", args, err, out)
	}
	return string(out)
}

// B7. Windows only (CI). A config with its own ACL (inheritance off, explicit
// grants) keeps that ACL through --apply and --undo: pqcheck rewrites the
// existing file in place.
func TestFixFakeKeepsACLWindows(t *testing.T) {
	user := os.Getenv("USERNAME")
	if user == "" {
		t.Skip("no USERNAME")
	}
	home, fx, out := oneFake(t)
	cfg := writeCfg(t, home, "KexAlgorithms curve25519-sha256\n")
	icacls(t, cfg, "/inheritance:r", "/grant:r", user+":(M)", "/grant:r", "*S-1-5-18:(F)")
	before := icacls(t, cfg)
	t.Logf("before:\n%s", before)
	if code := fx.Apply(context.Background()); code != FixExitOK {
		t.Fatalf("apply exit %d\n%s", code, out)
	}
	if got := icacls(t, cfg); got != before {
		t.Fatalf("after apply:\n%s", got)
	}
	if code := fx.Undo(context.Background()); code != FixExitOK {
		t.Fatalf("undo exit %d\n%s", code, out)
	}
	if got := icacls(t, cfg); got != before {
		t.Fatalf("after undo:\n%s", got)
	}
}

// O5. Windows only (CI). A client that reports a system directory by its
// short name (C:\PROGRA~1) is refused as a home: the textual name is not
// under a root, but the name EvalSymlinks returns is the long one.
func TestFixFakeShortNameSystemHomeWindows(t *testing.T) {
	long := os.Getenv("ProgramFiles")
	if long == "" {
		t.Skip("no ProgramFiles")
	}
	p, err := syscall.UTF16PtrFromString(long)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]uint16, 512)
	n, err := syscall.GetShortPathName(p, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 || int(n) > len(buf) {
		t.Skipf("no short name for %s: %v", long, err)
	}
	short := syscall.UTF16ToString(buf[:n])
	if strings.EqualFold(short, long) {
		t.Skipf("%s has no short name", long)
	}
	t.Logf("short name %s for %s", short, long)
	fc := &fakeClient{list: withHybrid, deflt: classicalFirst}
	fakeHome(t, map[string]*fakeClient{"/fake/bin/ssh": fc})
	fc.home = short
	plan := FixPlan{Target: filepath.Join(short, ".ssh", "config"), Clients: []string{"/fake/bin/ssh"}}
	err = Fixer{Clients: plan.Clients, Out: &strings.Builder{}}.checkTarget(context.Background(), plan)
	if !errors.Is(err, errUnsafe) || !strings.Contains(err.Error(), "system directory") {
		t.Fatalf("checkTarget(%s) = %v", plan.Target, err)
	}
	t.Logf("refused: %v", err)
}
