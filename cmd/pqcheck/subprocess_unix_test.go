//go:build !windows

package main

// These tests run pqcheck as a real child process: the test binary itself,
// started again with PQCHECK_TEST_CHILD=pqcheck, calls the real main().
// The ssh client it drives is a FAKE: a sh script named "ssh", which
// answers -V, -Q kex and -G from a temporary config. Nothing reads the real home, /etc/ssh or a real ssh: the child
// gets HOME in a temporary directory and fix gets ConfigFile, so the
// prescan reads that one file only (configRoots).

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/afsharid/pqcheck/internal/finding"
	"golang.org/x/crypto/ssh"

	"github.com/afsharid/pqcheck/internal/sshcheck"
)

func TestMain(m *testing.M) {
	if os.Getenv("PQCHECK_TEST_CHILD") == "pqcheck" {
		childMain()
		os.Exit(99) // main exits; this is not reached
	}
	defaultSignalsForChildren()
	os.Exit(m.Run())
}

// defaultSignalsForChildren makes every child start with SIGINT, SIGTERM
// and SIGHUP at their default action, as in a shell a user types pqcheck
// into, whatever this test process inherited: nohup ignores SIGHUP, and a
// shell ignores SIGINT in a background job. An ignored signal stays
// ignored across exec, a caught one is reset to the default, and Notify
// turns an ignored signal into a caught one (os/signal). This process
// keeps its own behaviour: on the first such signal it undoes Notify,
// which restores what it inherited, and sends the signal to itself again.
func defaultSignalsForChildren() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		s := <-ch
		signal.Reset(syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
		syscall.Kill(os.Getpid(), s.(syscall.Signal))
	}()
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
	if os.Getenv("PQFAKE_REAL_VERIFY") == "" {
		verifySSH = func(context.Context, string, string, io.Writer) finding.Finding { return p }
	} else {
		// The real Verifier.Verify path, but with -F cfg: the prescan
		// reads the one temporary config file, never the real home or
		// /etc/ssh.
		verifySSH = func(ctx context.Context, host, sshPath string, log io.Writer) finding.Finding {
			return (sshcheck.Verifier{SSH: sshPath, Log: log,
				Options: sshcheck.Options{ConfigFile: cfg}}).Verify(ctx, host)
		}
	}
	verifyTLS = func(context.Context, string, io.Writer) finding.Finding { return p }
	main()
}

// fakeSSH is the FAKE ssh, a POSIX sh script (a copy of the race-built
// test binary starts too slowly). PQFAKE_DIR holds its marker and gate
// files. PQFAKE_WAIT=plan waits in -Q kex, before fix writes anything;
// PQFAKE_WAIT=confirm waits in the first -G that reads a KexAlgorithms
// line, which only fix writes here. Waiting creates <dir>/reached and
// lasts until <dir>/gate exists, the parent is gone, or a minute passes.
// PQFAKE_CONFIRM=ok makes the written line take effect; otherwise the
// client keeps its classical default and fix's confirm fails.
const fakeSSH = `#!/bin/sh
rel='debug1: OpenSSH_10.0p2 fake, OpenSSL 3.5.9 29 Sep 2026'
deflt='curve25519-sha256,mlkem768x25519-sha256,ecdh-sha2-nistp256'
wait_at() {
	[ "$PQFAKE_WAIT" = "$1" ] || return 0
	: > "$PQFAKE_DIR/reached"
	i=0
	while [ ! -e "$PQFAKE_DIR/gate" ]; do
		kill -0 "$PPID" 2>/dev/null || exit 3
		i=$((i + 1))
		[ "$i" -gt 3000 ] && exit 3
		sleep 0.02
	done
}
case "$1" in
-V)
	echo "$rel" >&2
	exit 0 ;;
-Q)
	wait_at plan
	printf '%s\n' curve25519-sha256 ecdh-sha2-nistp256 mlkem768x25519-sha256 sntrup761x25519-sha512
	exit 0 ;;
-F)
	if [ "$2" = none ]; then
		printf 'userknownhostsfile %s/.ssh/known_hosts\nkexalgorithms %s\n' "$HOME" "$deflt"
		echo "$rel" >&2
		exit 0
	fi
	if [ ! -r "$2" ]; then
		echo "Can't open user config file" >&2
		exit 255
	fi
	kex=$deflt
	tok=$(awk 'tolower($1) == "kexalgorithms" { print $2; exit }' "$2")
	if [ -n "$tok" ]; then
		wait_at confirm
		if [ "$PQFAKE_CONFIRM" = ok ]; then
			kex=$(awk -v names="${tok#^}" -v d="$deflt" 'BEGIN {
				n = split(names, a, ","); for (i = 1; i <= n; i++) s[a[i]] = 1
				out = names; m = split(d, b, ",")
				for (i = 1; i <= m; i++) if (!(b[i] in s)) out = out "," b[i]
				print out }')
		fi
	fi
	printf 'hostname %s\nport %s\naddressfamily inet\nkexalgorithms %s\n' "${PQFAKE_G_HOST:-127.0.0.1}" "${PQFAKE_G_PORT:-22}" "$kex"
	printf '%s\ndebug1: Reading configuration data %s\n' "$rel" "$2" >&2
	exit 0 ;;
esac
echo "fake ssh: unexpected arguments $*" >&2
exit 255
`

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
	bin := filepath.Join(t.TempDir(), "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	c.client = filepath.Join(bin, "ssh")
	if err := os.WriteFile(c.client, []byte(fakeSSH), 0o700); err != nil {
		t.Fatal(err)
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
			err := waitBounded(t, cmd, sigs[0])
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

// signalWait bounds a wait for a child after a signal. The FAKE ssh waits
// up to a minute; a child that ignores the signal is still running then.
const signalWait = 20 * time.Second

// waitBounded waits for cmd at most signalWait. A child still running then
// is killed and the test fails: it did not end on the signal.
func waitBounded(t *testing.T, cmd *exec.Cmd, s os.Signal) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return err
	case <-time.After(signalWait):
		cmd.Process.Kill()
		<-done
		t.Fatalf("pqcheck still ran %v after %v; it did not act on it", signalWait, s)
		return nil
	}
}

// Item 1c: a signal before the first backup changes no file. pqcheck has
// nothing to roll back yet and has not asked for the signal, so it dies of
// it: the test checks that it did, which shows that the signal arrived
// with its default action and was not ignored.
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
			waitBounded(t, cmd, s)
			ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
			if !ok || !ws.Signaled() || ws.Signal() != s {
				t.Errorf("pqcheck ended with %v, not by %v; output:\n%s", cmd.ProcessState, s, out.String())
			}
			if got, _ := os.ReadFile(c.cfg); !bytes.Equal(got, c.old) {
				t.Fatalf("config changed:\n%s", got)
			}
			if b := c.backups(t); len(b) != 0 {
				t.Fatalf("backup or record made: %q", b)
			}
		})
	}
}

// listenSSH starts a real SSH server on 127.0.0.1 offering the given key
// exchanges, for a pqcheck child process to dial, and returns its port.
func listenSSH(t *testing.T, kex ...string) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		Config:       ssh.Config{KeyExchanges: kex},
		NoClientAuth: true,
	}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(15 * time.Second))
				if sc, _, _, err := ssh.NewServerConn(c, cfg); err == nil {
					sc.Close()
				}
			}()
		}
	}()
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return port
}

// B-08: through the real verifySSH — the child runs sshcheck.Verifier
// against a fake ssh client and an in-memory test server — every verify
// ssh result still carries host identity: `identity:` as its own line
// after `detail:` in text, and a non-empty `host_identity` in JSON.
func TestVerifySSHRealPathStatesIdentity(t *testing.T) {
	c := newChild(t)
	verify := func(t *testing.T, env []string, args ...string) (int, string, string) {
		t.Helper()
		cmd := c.cmd(append([]string{"PQFAKE_REAL_VERIFY=1"}, env...), args...)
		var out, serr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &serr
		err := cmd.Run()
		return exitOf(t, err, cmd.ProcessState, serr.String()), out.String(), serr.String()
	}
	check := func(t *testing.T, what string, code int, out string) {
		t.Helper()
		var fs []finding.Finding
		if err := json.Unmarshal([]byte(out), &fs); err == nil {
			if len(fs) != 1 || fs[0].HostIdentity == "" {
				t.Errorf("%s: host_identity wrong in %q", what, out)
			}
			return
		}
		di, ii := strings.Index(out, "  detail:"), strings.Index(out, "  identity:")
		if di < 0 || ii < 0 || ii < di || !strings.Contains(out, "\n  identity: not checked;") {
			t.Errorf("%s: detail/identity lines wrong in output:\n%s", what, out)
		}
	}
	port := listenSSH(t, ssh.KeyExchangeMLKEM768X25519)
	if code, out, serr := verify(t, []string{"PQFAKE_G_PORT=" + port}, "verify", "ssh", "--ssh", c.client, "github.com"); code != 0 {
		t.Fatalf("protected case: exit %d\nstdout:\n%s\nstderr:\n%s", code, out, serr)
	} else {
		check(t, "protected text", code, out)
		// The default host is the literal 127.0.0.1: the evidence names
		// the connected address, and no resolver note appears for an IP.
		if !strings.Contains(out, "connected to 127.0.0.1:"+port) {
			t.Errorf("protected text: evidence does not name the connected address:\n%s", out)
		}
		if strings.Contains(out, "pqcheck's resolver") {
			t.Errorf("protected text: resolver note for an IP host name:\n%s", out)
		}
	}
	if code, out, serr := verify(t, []string{"PQFAKE_G_PORT=" + port}, "verify", "ssh", "--json", "--ssh", c.client, "github.com"); code != 0 {
		t.Fatalf("protected JSON case: exit %d\nstdout:\n%s\nstderr:\n%s", code, out, serr)
	} else {
		check(t, "protected JSON", code, out)
	}
	// A host name that is not an IP address keeps the protected verdict;
	// the evidence still names the connected address and the detail notes
	// that pqcheck's own resolver chose it.
	if code, out, serr := verify(t, []string{"PQFAKE_G_HOST=localhost", "PQFAKE_G_PORT=" + port}, "verify", "ssh", "--ssh", c.client, "github.com"); code != 0 {
		t.Fatalf("named-host case: exit %d\nstdout:\n%s\nstderr:\n%s", code, out, serr)
	} else {
		check(t, "named-host text", code, out)
		for _, want := range []string{"connected to 127.0.0.1:" + port, "pqcheck's resolver", "ssh may reach another address"} {
			if !strings.Contains(out, want) {
				t.Errorf("named-host text: output lacks %q:\n%s", want, out)
			}
		}
	}
	port = listenSSH(t, ssh.KeyExchangeCurve25519, "ecdh-sha2-nistp256")
	if code, out, serr := verify(t, []string{"PQFAKE_G_PORT=" + port}, "verify", "ssh", "--ssh", c.client, "github.com"); code != 1 {
		t.Fatalf("unprotected case: exit %d\nstdout:\n%s\nstderr:\n%s", code, out, serr)
	} else {
		check(t, "unprotected text", code, out)
	}
	if code, out, serr := verify(t, nil, "verify", "ssh", "--json", "--ssh", "/nonexistent/ssh", "github.com"); code != 4 {
		t.Fatalf("unknown case: exit %d\nstdout:\n%s\nstderr:\n%s", code, out, serr)
	} else {
		check(t, "unknown JSON", code, out)
	}
}
