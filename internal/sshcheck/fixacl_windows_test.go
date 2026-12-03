//go:build windows

package sshcheck

import (
	"context"
	"os"
	"os/exec"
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
