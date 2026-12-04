//go:build windows

package sshcheck

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Item 3 of review 1, Windows only (CI). The companion that goes red on
// every system is TestFixFakeCrashEveryStep.

// noTemps fails when a temporary file of pqcheck is left beside cfg.
func noTemps(t *testing.T, cfg string) {
	t.Helper()
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(cfg), ".pqcheck-*")); len(left) != 0 {
		t.Errorf("temporary files left: %q", left)
	}
}

// FAKE ssh. A config with the read-only attribute is not written: --apply
// exits 1, the file keeps its bytes and its attribute, and nothing is
// left in pqcheck-backup.
func TestFixFakeReadOnlyWindows(t *testing.T) {
	home, fx, out := oneFake(t)
	cfg := writeCfg(t, home, recOrig)
	if err := os.Chmod(cfg, 0o444); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(cfg, 0o644) })
	code := fx.Apply(context.Background())
	if got := readStr(t, cfg); got != recOrig {
		t.Fatalf("written: %q (exit %d)\n%s", got, code, out)
	}
	if code != FixExitNotDone || !strings.Contains(out.String(), "not written") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if fi, err := os.Lstat(cfg); err != nil || fi.Mode().Perm()&0o200 != 0 {
		t.Fatalf("the read-only attribute is gone: %v %v", fi.Mode(), err)
	}
	if left := backupEntries(t, home); len(left) != 0 {
		t.Fatalf("left %v", left)
	}
	noTemps(t, cfg)
}

// FAKE ssh. Another process holds the config open without
// FILE_SHARE_DELETE, as most programs do: --apply exits 1 and leaves the
// file as it was, then works once that process is gone.
func TestFixFakeTargetOpenWindows(t *testing.T) {
	ps, err := exec.LookPath("powershell")
	if err != nil {
		t.Skipf("no powershell: %v", err)
	}
	home, fx, out := oneFake(t)
	cfg := writeCfg(t, home, recOrig)
	script := "$f = [IO.File]::Open($env:PQ_CFG, 'Open', 'Read', 'ReadWrite'); [Console]::Out.WriteLine('open'); [Console]::Out.Flush(); [Console]::In.ReadLine() | Out-Null; $f.Close()"
	cmd := exec.Command(ps, "-NoProfile", "-NonInteractive", "-Command", script)
	cmd.Env = append(os.Environ(), "PQ_CFG="+cfg)
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "open" {
		cmd.Process.Kill()
		t.Fatalf("the other process did not open the file: %q %v", line, err)
	}
	code := fx.Apply(context.Background())
	stdin.Close()
	cmd.Wait()
	if got := readStr(t, cfg); got != recOrig {
		t.Fatalf("written while open elsewhere: %q (exit %d)\n%s", got, code, out)
	}
	if code != FixExitNotDone || !strings.Contains(out.String(), "not written") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if left := backupEntries(t, home); len(left) != 0 {
		t.Fatalf("left %v", left)
	}
	noTemps(t, cfg)
	out.Reset()
	if code := fx.Apply(context.Background()); code != FixExitOK {
		t.Fatalf("apply after the other process closed it: exit %d\n%s", code, out)
	}
	if code := fx.Undo(context.Background()); code != FixExitOK || readStr(t, cfg) != recOrig {
		t.Fatalf("undo: exit %d, config %q\n%s", code, readStr(t, cfg), out)
	}
}
