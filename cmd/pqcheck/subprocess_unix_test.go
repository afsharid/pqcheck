//go:build !windows

package main

// These tests run pqcheck as a real child process: the test binary itself,
// started again with PQCHECK_TEST_CHILD=pqcheck, calls the real main().
// The ssh client it drives is a FAKE: a hard link (or copy) of the test
// binary named "ssh", which answers -V, -Q kex and -G from a temporary
// config. Nothing reads the real home, /etc/ssh or a real ssh: the child
// gets HOME in a temporary directory and fix gets ConfigFile, so the
// prescan reads that one file only (configRoots).

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/afsharid/pqcheck/internal/finding"
	"github.com/afsharid/pqcheck/internal/sshcheck"
)

func TestMain(m *testing.M) {
	if filepath.Base(os.Args[0]) == "ssh" {
		os.Exit(fakeSSH(os.Args[1:]))
	}
	if os.Getenv("PQCHECK_TEST_CHILD") == "pqcheck" {
		childMain()
		os.Exit(99) // main exits; this is not reached
	}
	os.Exit(m.Run())
}

// childMain is the pqcheck child: real main(), with every check that could
// touch the real system replaced.
func childMain() {
	cfg, client := os.Getenv("PQFAKE_CONFIG"), os.Getenv("PQFAKE_CLIENT")
	if cfg == "" || client == "" {
		fmt.Fprintln(os.Stderr, "child: PQFAKE_CONFIG and PQFAKE_CLIENT must be set")
		os.Exit(98)
	}
	newFixer = func(sshPath string, out io.Writer) fixer {
		return sshcheck.Fixer{Clients: []string{client}, ConfigFile: cfg, SSH: sshPath, Out: out}
	}
	p := finding.Finding{ID: "stub", Title: "stub", Status: finding.Protected, Evidence: "stub evidence"}
	auditChecks = func(context.Context) []finding.Finding { return []finding.Finding{p} }
	verifySSH = func(context.Context, string, string, io.Writer) finding.Finding { return p }
	verifyTLS = func(context.Context, string, io.Writer) finding.Finding { return p }
	main()
}

var (
	fakeDefault = []string{"curve25519-sha256", "mlkem768x25519-sha256", "ecdh-sha2-nistp256"}
	fakeList    = []string{"curve25519-sha256", "ecdh-sha2-nistp256", "mlkem768x25519-sha256", "sntrup761x25519-sha512"}
)

const fakeRelease = "debug1: OpenSSH_10.0p2 fake, OpenSSL 3.5.9 29 Sep 2026\n"

// fakeSSH is the FAKE ssh. PQFAKE_DIR holds its marker and gate files.
// PQFAKE_WAIT=plan waits in -Q kex (before fix writes anything);
// PQFAKE_WAIT=confirm waits in the first -G that reads a config fix
// wrote. Waiting creates <dir>/reached, then lasts until <dir>/gate
// exists, the parent goes away, or a minute passes. PQFAKE_CONFIRM=ok
// makes the written KexAlgorithms line take effect; otherwise the client
// keeps its classical default and fix's confirm fails.
func fakeSSH(args []string) int {
	dir := os.Getenv("PQFAKE_DIR")
	switch {
	case len(args) == 0:
		return 255
	case args[0] == "-V":
		fmt.Fprint(os.Stderr, fakeRelease)
		return 0
	case args[0] == "-Q":
		fakeWait(dir, "plan")
		fmt.Println(strings.Join(fakeList, "\n"))
		return 0
	case len(args) > 1 && args[0] == "-F" && args[1] == "none":
		fmt.Printf("userknownhostsfile %s/.ssh/known_hosts\nkexalgorithms %s\n", os.Getenv("HOME"), strings.Join(fakeDefault, ","))
		fmt.Fprint(os.Stderr, fakeRelease)
		return 0
	case len(args) > 1 && args[0] == "-F":
		b, err := os.ReadFile(args[1])
		if err != nil {
			fmt.Fprintln(os.Stderr, "Can't open user config file")
			return 255
		}
		kex := fakeDefault
		if tok := firstKex(string(b)); tok != "" {
			fakeWait(dir, "confirm")
			if os.Getenv("PQFAKE_CONFIRM") == "ok" {
				names := strings.Split(strings.TrimLeft(tok, "^"), ",")
				kex = append(names, slices.DeleteFunc(slices.Clone(fakeDefault), func(n string) bool { return slices.Contains(names, n) })...)
			}
		}
		fmt.Printf("kexalgorithms %s\n", strings.Join(kex, ","))
		fmt.Fprint(os.Stderr, fakeRelease+"debug1: Reading configuration data "+args[1]+"\n")
		return 0
	}
	fmt.Fprintln(os.Stderr, "fake ssh: unexpected arguments", args)
	return 255
}

func firstKex(cfg string) string {
	for _, l := range strings.Split(cfg, "\n") {
		f := strings.Fields(l)
		if len(f) > 1 && strings.EqualFold(f[0], "kexalgorithms") {
			return f[1]
		}
	}
	return ""
}

func fakeWait(dir, at string) {
	if os.Getenv("PQFAKE_WAIT") != at {
		return
	}
	ppid := os.Getppid()
	if f, err := os.OpenFile(filepath.Join(dir, "reached"), os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
		f.Close()
	}
	for end := time.Now().Add(time.Minute); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(filepath.Join(dir, "gate")); err == nil {
			return
		}
		if os.Getppid() != ppid {
			os.Exit(3)
		}
	}
	os.Exit(3)
}

// child is one temporary home with a user config and a FAKE ssh.
type child struct {
	home, cfg, dir, client string
	old                    []byte
}

const userConfig = "# my ssh config\nHost example\n    User me\n"

func newChild(t *testing.T) *child {
	t.Helper()
	c := &child{home: t.TempDir(), dir: t.TempDir()}
	if err := os.Mkdir(filepath.Join(c.home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	c.cfg = filepath.Join(c.home, ".ssh", "config")
	c.old = []byte(userConfig)
	if err := os.WriteFile(c.cfg, c.old, 0o600); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	c.client = filepath.Join(bin, "ssh")
	if err := os.Link(exe, c.client); err != nil {
		b, err := os.ReadFile(exe)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(c.client, b, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// A fake still waiting after its parent died sees the gate and exits.
	t.Cleanup(func() { os.WriteFile(filepath.Join(c.dir, "gate"), nil, 0o600) })
	return c
}

func (c *child) cmd(env []string, args ...string) *exec.Cmd {
	exe, _ := os.Executable()
	cmd := exec.Command(exe, args...)
	cmd.Env = append(os.Environ(),
		"PQCHECK_TEST_CHILD=pqcheck",
		"HOME="+c.home, "USERPROFILE="+c.home,
		"PQFAKE_DIR="+c.dir, "PQFAKE_CONFIG="+c.cfg, "PQFAKE_CLIENT="+c.client,
		"PQFAKE_WAIT=", "PQFAKE_CONFIRM=")
	cmd.Env = append(cmd.Env, env...)
	return cmd
}

// waitFor waits for the FAKE ssh to reach its wait.
func (c *child) waitFor(t *testing.T, name string) {
	t.Helper()
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(filepath.Join(c.dir, name)); err == nil {
			return
		}
	}
	t.Fatalf("the fake ssh never reached %s", name)
}

func (c *child) open() { os.WriteFile(filepath.Join(c.dir, "gate"), nil, 0o600) }

func (c *child) backups(t *testing.T) []string {
	t.Helper()
	es, err := os.ReadDir(filepath.Join(c.home, ".ssh", "pqcheck-backup"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range es {
		names = append(names, e.Name())
	}
	return names
}

// exitOf returns the child's exit code, or -1 after logging the signal
// that killed it; the caller's checks then show what the death left.
func exitOf(t *testing.T, err error, ps *os.ProcessState, stderr string) int {
	t.Helper()
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		t.Errorf("pqcheck was killed by %v (err %v); stderr:\n%s", ws.Signal(), err, stderr)
		return -1
	}
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		t.Fatalf("running pqcheck: %v", err)
	}
	return ps.ExitCode()
}

// applyClosedAfterFirstLine runs fix --apply with stdout on a pipe that
// is read for one line and closed while the FAKE ssh waits in confirm.
func applyClosedAfterFirstLine(t *testing.T, c *child, confirm string) (int, string) {
	t.Helper()
	cmd := c.cmd([]string{"PQFAKE_WAIT=confirm", "PQFAKE_CONFIRM=" + confirm}, "fix", "--apply")
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = w, &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	w.Close()
	line, err := bufio.NewReader(r).ReadString('\n')
	if err != nil {
		t.Fatalf("first line: %v", err)
	}
	if !strings.HasPrefix(line, "ssh user config: ") {
		t.Fatalf("first line %q", line)
	}
	c.waitFor(t, "reached")
	r.Close()
	c.open()
	err = cmd.Wait()
	return exitOf(t, err, cmd.ProcessState, stderr.String()), stderr.String()
}

// Item 1a/1b: confirm fails while stdout is a closed pipe. pqcheck must
// not die of SIGPIPE before the rollback: the config is as it was and the
// backup and undo record are gone.
func TestApplyClosedStdoutRollsBack(t *testing.T) {
	c := newChild(t)
	code, stderr := applyClosedAfterFirstLine(t, c, "fail")
	if got, _ := os.ReadFile(c.cfg); !bytes.Equal(got, c.old) {
		t.Fatalf("config not rolled back (exit %d):\n%s\nstderr:\n%s", code, got, stderr)
	}
	if code != sshcheck.FixExitNotDone {
		t.Fatalf("exit %d, want %d; stderr:\n%s", code, sshcheck.FixExitNotDone, stderr)
	}
	if b := c.backups(t); len(b) != 0 {
		t.Fatalf("backup or record left: %q", b)
	}
	if !strings.Contains(stderr, "pqcheck: writing output:") {
		t.Fatalf("stderr does not report the write error:\n%s", stderr)
	}
}

// Item 1a: confirm succeeds while stdout is a closed pipe. The new
// config and its undo record stay, the exit code is 2 (0 turned into 2
// by output that could not be written), and --undo restores the file.
func TestApplyClosedStdoutKeepsConfirmedWrite(t *testing.T) {
	c := newChild(t)
	code, stderr := applyClosedAfterFirstLine(t, c, "ok")
	if code != 2 {
		t.Fatalf("exit %d, want 2; stderr:\n%s", code, stderr)
	}
	got, _ := os.ReadFile(c.cfg)
	if !strings.Contains(string(got), "KexAlgorithms ^mlkem768x25519-sha256") {
		t.Fatalf("config not written:\n%s", got)
	}
	var bak, rec int
	for _, n := range c.backups(t) {
		switch {
		case strings.HasSuffix(n, ".bak"):
			bak++
		case strings.HasSuffix(n, ".json"):
			rec++
		}
	}
	if bak != 1 || rec != 1 {
		t.Fatalf("backups %q", c.backups(t))
	}
	undo := c.cmd(nil, "fix", "--undo")
	out, err := undo.CombinedOutput()
	if ucode := exitOf(t, err, undo.ProcessState, string(out)); ucode != 0 {
		t.Fatalf("undo exit %d:\n%s", ucode, out)
	}
	if got, _ := os.ReadFile(c.cfg); !bytes.Equal(got, c.old) {
		t.Fatalf("undo did not restore:\n%s", got)
	}
}

// Item 1a: every command reports a closed stdout with exit 2 instead of
// dying of SIGPIPE or turning it into 0.
func TestClosedStdoutExitCodes(t *testing.T) {
	cases := [][]string{
		{"audit"},
		{"audit", "--json"},
		{"verify", "ssh", "example.com"},
		{"verify", "tls", "example.com"},
		{"version"},
		{"--help"},
		{"fix", "--help"},
		{"fix"},
	}
	for _, args := range cases {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			c := newChild(t)
			cmd := c.cmd(nil, args...)
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			r.Close()
			var stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = w, &stderr
			err = cmd.Run()
			w.Close()
			if code := exitOf(t, err, cmd.ProcessState, stderr.String()); code != 2 {
				t.Fatalf("exit %d, want 2; stderr:\n%s", code, stderr.String())
			}
			if got, _ := os.ReadFile(c.cfg); !bytes.Equal(got, c.old) {
				t.Fatalf("config changed:\n%s", got)
			}
		})
	}
}

// Item 1c: SIGINT, SIGTERM or SIGHUP while the FAKE ssh waits in confirm
// restores the config and exits 1. "twice" sends a second SIGINT right
// after the first, which must not stop the rollback.
func TestApplySignalDuringConfirm(t *testing.T) {
	cases := map[string][]os.Signal{
		"SIGINT":  {syscall.SIGINT},
		"SIGTERM": {syscall.SIGTERM},
		"SIGHUP":  {syscall.SIGHUP},
		"twice":   {syscall.SIGINT, syscall.SIGINT},
	}
	for name, sigs := range cases {
		t.Run(name, func(t *testing.T) {
			c := newChild(t)
			cmd := c.cmd([]string{"PQFAKE_WAIT=confirm", "PQFAKE_CONFIRM=ok"}, "fix", "--apply")
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			c.waitFor(t, "reached")
			for _, s := range sigs {
				if err := cmd.Process.Signal(s); err != nil {
					t.Fatal(err)
				}
			}
			err := cmd.Wait()
			code := exitOf(t, err, cmd.ProcessState, stderr.String())
			if got, _ := os.ReadFile(c.cfg); !bytes.Equal(got, c.old) {
				t.Fatalf("config not restored (exit %d):\n%s\nstdout:\n%s", code, got, stdout.String())
			}
			if code != sshcheck.FixExitNotDone {
				t.Fatalf("exit %d, want %d; stdout:\n%s", code, sshcheck.FixExitNotDone, stdout.String())
			}
			if b := c.backups(t); len(b) != 0 {
				t.Fatalf("backup or record left: %q", b)
			}
			if !strings.Contains(stdout.String(), "interrupted") {
				t.Fatalf("stdout does not say it was interrupted:\n%s", stdout.String())
			}
		})
	}
}

// Item 1c: a signal before the first backup changes no file. This is a
// guard: pqcheck has nothing to roll back yet, so it may die of the signal.
func TestApplySignalBeforeWrite(t *testing.T) {
	for _, s := range []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		t.Run(s.String(), func(t *testing.T) {
			c := newChild(t)
			cmd := c.cmd([]string{"PQFAKE_WAIT=plan"}, "fix", "--apply")
			var out bytes.Buffer
			cmd.Stdout, cmd.Stderr = &out, &out
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			c.waitFor(t, "reached")
			if err := cmd.Process.Signal(s); err != nil {
				t.Fatal(err)
			}
			cmd.Wait()
			if got, _ := os.ReadFile(c.cfg); !bytes.Equal(got, c.old) {
				t.Fatalf("config changed:\n%s", got)
			}
			if b := c.backups(t); len(b) != 0 {
				t.Fatalf("backup or record made: %q", b)
			}
		})
	}
}
