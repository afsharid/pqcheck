package sshcheck

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/afsharid/pqcheck/internal/finding"
)

// requireSSHEnv set to 1 turns a missing ssh into a failure; CI sets it on
// Linux, macOS and Windows.
const requireSSHEnv = "PQCHECK_REQUIRE_SSH"

// TestKnownHostsAgainstRealSSH gives the same known_hosts files to each
// OpenSSH client found (sshClients) and to pqcheck. No file ssh refuses
// for the host may give pqcheck protected, and the control files must be
// accepted by both. ssh runs with no config (-F none), a temporary home
// and working directory, the test's own known_hosts files, no agent, no
// identity and no authentication method, against the test's own server
// on 127.0.0.1, which offers a hybrid and a classical key exchange
// (OpenSSH 9.2p1 has no hybrid x/crypto runs). Without ssh the test is
// skipped with a SKIPPED line, which is not a pass; with
// PQCHECK_REQUIRE_SSH=1 it fails.
func TestKnownHostsAgainstRealSSH(t *testing.T) {
	clients := sshClients(t, "comparison")
	fx := newKHFixture(t, hybrid, ssh.KeyExchangeCurve25519)
	cases := append(fx.refusedCases(), fx.extraCases()...)
	cases = append(cases, fx.skRealCases(t)...)
	cases = append(cases, fx.guardCases()...)
	cases = append(cases, fx.hkaCases()...)
	for _, cl := range clients {
		t.Run(cl.version, func(t *testing.T) {
			home := t.TempDir()
			global := filepath.Join(t.TempDir(), "global_known_hosts")
			if err := os.WriteFile(global, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			var refused, controls, wrong int
			for _, c := range cases {
				name := c.class + " " + c.name
				kh := writeCase(t, c)
				sshVerdict := realSSH(t, fx, c, cl, kh, global, home)
				f, dials := comparePQ(t, fx, c, kh)
				t.Logf("%-5s %-55s ssh %-7s pqcheck %-9s dials %d", c.class, c.name, sshVerdict, f.Status, dials)
				switch {
				case sshVerdict == "refused" && f.Status == finding.Protected:
					t.Errorf("%s: ssh never authenticated and pqcheck says protected; evidence %q", name, f.Evidence)
					wrong++
				case c.class == "guard" && !c.revoked && (sshVerdict != "accepted" || f.Status != finding.Protected):
					t.Errorf("%s: control file: ssh %s, pqcheck %s (%q); want both to accept it", name, sshVerdict, f.Status, f.Detail)
				case c.class == "guard" && c.revoked && sshVerdict != "refused":
					t.Errorf("%s: ssh %s; want it to refuse the revoked key", name, sshVerdict)
				case c.class == "SKNUL":
					if sshVerdict == "accepted" {
						t.Logf("NOTE: %s authenticated with the NUL-application CA file; logged, not counted", name)
					}
					if f.Status != finding.Unknown {
						t.Errorf("%s: pqcheck %s; want unknown: the file holds a sk CA", name, f.Status)
					}
				case c.class == "SKCTL" && (sshVerdict != "accepted" || f.Status != finding.Unknown):
					t.Errorf("%s: ssh %s, pqcheck %s; want ssh to accept and pqcheck to pay with unknown", name, sshVerdict, f.Status)
				case c.class == "HKA" && (sshVerdict != "refused" || f.Status != finding.Unknown || dials != 0):
					t.Errorf("%s: ssh %s, pqcheck %s, dials %d; want ssh to refuse the name and pqcheck to be unknown without a connection", name, sshVerdict, f.Status, dials)
				case c.class == "HKC" && (sshVerdict != "accepted" || f.Status != finding.Unknown || dials != 0):
					t.Errorf("%s: ssh %s, pqcheck %s, dials %d; want ssh to accept the literal-star match and pqcheck to pay with unknown without a connection", name, sshVerdict, f.Status, dials)
				}
				if sshVerdict == "refused" {
					refused++
				}
				if c.class == "guard" && !c.revoked && sshVerdict == "accepted" && f.Status == finding.Protected {
					controls++
				}
			}
			if refused == 0 || controls == 0 {
				t.Errorf("ssh refused %d files and %d control files were accepted by both; want at least one of each", refused, controls)
			}
			t.Logf("real-ssh comparison ran against %s (%s): ssh refused %d files, pqcheck said protected for %d of them; %d control files accepted by both",
				cl.version, cl.bin, refused, wrong, controls)
		})
	}
}

// sshClient is an OpenSSH client binary and the line its -V prints.
type sshClient struct {
	bin, version string
}

// sshClients returns the OpenSSH clients the real-ssh tests run: the ssh
// on PATH and, on Windows, also the client in %SystemRoot%\System32\OpenSSH
// and the one Git for Windows ships in <Git>\usr\bin, when they exist. A
// client found must print an OpenSSH version with -V. With no client the
// test is skipped with a SKIPPED line naming what did not run, or fails
// with PQCHECK_REQUIRE_SSH=1.
func sshClients(t *testing.T, what string) []sshClient {
	t.Helper()
	var bins []string
	bin, lookErr := exec.LookPath("ssh")
	if lookErr == nil {
		bins = append(bins, bin)
	}
	if runtime.GOOS == "windows" {
		if root := os.Getenv("SystemRoot"); root != "" {
			bins = append(bins, filepath.Join(root, "System32", "OpenSSH", "ssh.exe"))
		}
		// git.exe sits in <Git>\cmd, <Git>\bin or <Git>\mingw64\bin.
		if git, err := exec.LookPath("git"); err == nil {
			d := filepath.Dir(git)
			for i := 0; i < 3; i++ {
				d = filepath.Dir(d)
				bins = append(bins, filepath.Join(d, "usr", "bin", "ssh.exe"))
			}
		}
	}
	var clients []sshClient
	var seen []os.FileInfo
next:
	for _, b := range bins {
		fi, err := os.Stat(b)
		if err != nil {
			continue
		}
		for _, s := range seen {
			if os.SameFile(fi, s) {
				continue next
			}
		}
		seen = append(seen, fi)
		out, err := exec.Command(b, "-V").CombinedOutput()
		version := strings.TrimSpace(string(out))
		if err != nil || !strings.Contains(version, "OpenSSH_") {
			t.Fatalf("%s -V: %v; printed %q, not an OpenSSH version", b, err, out)
		}
		t.Logf("%s -V: %s", b, version)
		clients = append(clients, sshClient{bin: b, version: version})
	}
	if len(clients) == 0 {
		err := fmt.Errorf("no ssh found: %v", lookErr)
		if os.Getenv(requireSSHEnv) == "1" {
			t.Fatalf("no OpenSSH client (%v) and %s=1", err, requireSSHEnv)
		}
		t.Skipf("SKIPPED: the real-ssh %s did not run: no OpenSSH client (%v)", what, err)
	}
	return clients
}

// extraCases are files with a NUL or a CR, which only the rule reads;
// ssh's verdict on them is logged and checked against pqcheck.
func (fx khFixture) extraCases() []khCase {
	h := "[*]:" + fx.port
	ok := h + " " + fx.key
	var cs khCases
	cs.add("NUL", "NUL in a comment", "# a\x00b\n"+ok+"\n", 1)
	cs.add("NUL", "NUL before a negation", ok+"\n"+h+"\x00,!* "+fx.key+"\n", 2)
	cs.add("CR", "leading CR, lower case", "# comment\n\r#,"+ok+"\n", 2)
	return cs
}

// skRealCases are the @cert-authority lines of the sk CAs in
// knownhostssk_test.go, run against their own certificate servers. The
// CA whose application is "ssh:\x00x" reads "ssh:" to OpenSSH (sshkey.c
// sshkey_deserialize_sk) and "ssh:\x00x" to x/crypto, so ssh answers
// "invalid certificate signing key" and never authenticates while
// pqcheck calls the file unknown; the "ssh:" CA both read alike is the
// cost class: ssh accepts, pqcheck pays with unknown, and it does not
// count among the controls both accept. A client that authenticates
// with the NUL file is reported, not forced.
func (fx khFixture) skRealCases(t *testing.T) []khCase {
	t.Helper()
	var cs []khCase
	for _, tc := range []struct{ class, app string }{
		{"SKNUL", "ssh:\x00x"},
		{"SKCTL", "ssh:"},
	} {
		fx2, ca := skCAFixture(t, fx, tc.app, hybrid, ssh.KeyExchangeCurve25519)
		c := khCase{class: tc.class, name: `sk CA, application ` + fmt.Sprintf("%q", tc.app), line: 1,
			host: "127.0.0.1", cert: true, srv: fx2.cs,
			content: "@cert-authority [127.0.0.1]:" + fx2.cport + " " + ca + "\n"}
		cs = append(cs, c)
	}
	return cs
}

// sshPath is path as the ssh command line gets it. OpenSSH splits option
// values on its own and reads a backslash as an escape, so on Windows the
// path's backslashes become slashes, which both the Win32 client and the
// MSYS client of Git for Windows accept.
func sshPath(path string) string {
	return filepath.ToSlash(path)
}

// sshArgs is the command line for ssh as user probe to host on port, with
// the known_hosts files kh and global and the StrictHostKeyChecking value
// strict, then the extra options, then the config file cfg ("none" for
// the comparison's isolation, or a file holding the case's HostKeyAlias:
// "-o HostKeyAlias=my alias" does not parse and a "*" in the argument can
// be globbed by a Windows shell, so the name goes in a quoted line of a
// file), then the remote command true. The isolation -o options come
// before -F; the file holds only HostKeyAlias.
func sshArgs(host, port, kh, global, strict, cfg string, extra ...string) []string {
	args := []string{"-T", "-p", port,
		"-o", "UserKnownHostsFile=" + sshPath(kh),
		"-o", "GlobalKnownHostsFile=" + sshPath(global),
		"-o", "StrictHostKeyChecking=" + strict,
		"-o", "BatchMode=yes",
		"-o", "UpdateHostKeys=no",
		"-o", "IdentityAgent=none",
		"-o", "IdentitiesOnly=yes",
		"-o", "IdentityFile=none",
		"-o", "PubkeyAuthentication=no",
		"-o", "PasswordAuthentication=no",
		"-o", "KbdInteractiveAuthentication=no",
		"-o", "CheckHostIP=no",
		"-o", "ControlMaster=no",
		"-o", "ControlPath=none",
		"-o", "ConnectTimeout=10",
		"-o", "AddressFamily=inet",
	}
	for _, o := range extra {
		args = append(args, "-o", o)
	}
	return append(args, "-F", sshPath(cfg), "-l", "probe", host, "true")
}

// sshEnv is the environment ssh runs with: HOME set to home and PATH. On
// Windows USERPROFILE is home too, and the variables a Windows process
// needs to start and use the network (SystemRoot among them) are kept.
func sshEnv(home string) []string {
	env := []string{"HOME=" + home, "PATH=" + os.Getenv("PATH")}
	if runtime.GOOS == "windows" {
		env = append(env, "USERPROFILE="+home)
		// Win32-OpenSSH dies with a bare exit 255 and no output when
		// ProgramData is missing (measured by the ladder bisect, CI run
		// 47455200226): it resolves %ProgramData%\ssh early.
		for _, k := range []string{"SystemRoot", "SystemDrive", "windir", "TEMP", "TMP", "PATHEXT", "ComSpec", "ProgramData"} {
			if v, ok := os.LookupEnv(k); ok {
				env = append(env, k+"="+v)
			}
		}
	}
	return env
}

// sshRun is what one ssh call did: its output, whether the test server
// saw an authentication request, how long it took and its error, kept
// for the diagnostics a broken run leaves.
type sshRun struct {
	out    []byte
	authed bool
	dur    time.Duration
	err    error
}

// runKHSSH runs client cl with args from home against server s and
// returns what the run did.
func runKHSSH(t *testing.T, s *testServer, cl sshClient, args []string, home string) sshRun {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, cl.bin, args...)
	cmd.Dir = home
	cmd.Env = sshEnv(home)
	before := s.auths.Load()
	start := time.Now()
	out, err := cmd.CombinedOutput()
	return sshRun{out: out, authed: s.auths.Load() > before, dur: time.Since(start), err: err}
}

// runErr describes how a run ended: its exit code when it has one, the
// error itself otherwise.
func runErr(err error) string {
	if err == nil {
		return "exit 0"
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return fmt.Sprintf("exit %d (%v)", ee.ExitCode(), err)
	}
	return err.Error()
}

// tail keeps the last n bytes of output for a diagnostic line.
func tail(out []byte, n int) []byte {
	if len(out) > n {
		return out[len(out)-n:]
	}
	return out
}

// sshDiag describes a client run for a failure message: the client's
// path, its -V line, every argument, how the run ended, how long it took
// and the full output.
func sshDiag(cl sshClient, args []string, r sshRun) string {
	return fmt.Sprintf("client %s\n-V: %s\nargs: %q\nrun: %s in %v\noutput:\n%s",
		cl.bin, cl.version, args, runErr(r.err), r.dur, r.out)
}

// sshLadder isolates, in this one run, why a client never reached the
// test server: the same call again with -vvv, which has ssh say where it
// stopped; then -V under the test's environment and directory, the
// inherited one, and each with the other — which says whether the
// stripped environment or the working directory is what the client
// cannot run under; then, when the environment is the difference, a
// bisect over the variables sshEnv drops, which names the one the
// client needs; a bare call at the end prints its usage line or dies
// the same way.
func sshLadder(t *testing.T, s *testServer, cl sshClient, args []string, home string) string {
	t.Helper()
	var b strings.Builder
	r := runKHSSH(t, s, cl, append([]string{"-vvv"}, args...), home)
	fmt.Fprintf(&b, "ladder -vvv: %s in %v, authenticated %v, output (last 4 KiB):\n%s",
		runErr(r.err), r.dur, r.authed, tail(r.out, 4096))
	run := func(env []string, dir string, a ...string) ([]byte, error) {
		cmd := exec.Command(cl.bin, a...)
		cmd.Dir = dir
		cmd.Env = env
		return cmd.CombinedOutput()
	}
	log := func(what string, out []byte, err error) error {
		fmt.Fprintf(&b, "\nladder %s: %s, output:\n%s", what, runErr(err), tail(out, 2048))
		return err
	}
	envT := sshEnv(home)
	o, e := run(envT, home, "-V")
	errE := log(`ssh -V (test env, home dir)`, o, e)
	o, e = run(nil, "", "-V")
	errI := log(`ssh -V (inherited env, default dir)`, o, e)
	if errE == nil || errI != nil {
		return b.String()
	}
	o, e = run(envT, "", "-V")
	errED := log(`ssh -V (test env, default dir)`, o, e)
	o, e = run(nil, home, "-V")
	errID := log(`ssh -V (inherited env, home dir)`, o, e)
	switch {
	case errED == nil && errID != nil:
		fmt.Fprintf(&b, "\nladder: the working directory %q is the difference", home)
		return b.String()
	case errED == nil && errID == nil:
		fmt.Fprintf(&b, "\nladder: only test env and home dir together break the client")
		return b.String()
	case errED != nil && errID != nil:
		fmt.Fprintf(&b, "\nladder: the client fails in home dir under the inherited env too; bisecting the env anyway")
	}
	// The test environment is the difference. Bisect the variables it
	// drops: half of them back at a time, eight probes at most, until
	// one name is left.
	var dropped []string
	set := map[string]bool{}
	for _, kv := range envT {
		set[strings.SplitN(kv, "=", 2)[0]] = true
	}
	for _, kv := range os.Environ() {
		if k := strings.SplitN(kv, "=", 2)[0]; !set[k] {
			dropped = append(dropped, kv)
		}
	}
	for n := 0; len(dropped) > 1 && n < 8; n++ {
		half := dropped[:len(dropped)/2]
		_, err := run(append(append([]string{}, envT...), half...), "", "-V")
		log(fmt.Sprintf("ssh -V (test env + %d of %d dropped vars)", len(half), len(dropped)), nil, err)
		if err == nil {
			dropped = half
		} else {
			dropped = dropped[len(dropped)/2:]
		}
	}
	if len(dropped) == 1 {
		// The last kept variable is a guess, not a proof: when the client
		// needs two, every probe failed and the survivor is arbitrary.
		// Name it only when it alone runs the client, and then only the
		// name — the value may be a secret.
		if _, err := run(append(append([]string{}, envT...), dropped[0]), "", "-V"); err == nil {
			fmt.Fprintf(&b, "\nladder: %s is the variable the client needs", strings.SplitN(dropped[0], "=", 2)[0])
		} else {
			fmt.Fprintf(&b, "\nladder: no single variable the test env drops makes the client run")
		}
	}
	out, errB := run(envT, home)
	log(`ssh (bare, test env, home dir)`, out, errB)
	return b.String()
}

// TestSSHLadder shows what the ladder leaves when a client dies without
// a word: the exit status of each probe.
func TestSSHLadder(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a shell-script client does not run on Windows")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "ssh")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexit 3\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	fx := newKHFixture(t, hybrid)
	d := sshLadder(t, fx.s, sshClient{bin: bin, version: "OpenSSH_fake"},
		[]string{"-p", fx.port, "localhost", "true"}, t.TempDir())
	if !strings.Contains(d, "exit 3") {
		t.Fatalf("the ladder lost the exit status: %s", d)
	}
}

// When the bisect keeps one variable, the ladder must prove that one
// variable alone runs the client and then print only its name — an
// environment value may be a secret.
func TestSSHLadderNamesVariableNameOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a shell-script client does not run on Windows")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "ssh")
	script := "#!/bin/sh\nif [ \"$1\" = \"-V\" ] && [ -n \"$NEED_ONE\" ]; then exit 0; fi\nexit 3\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NEED_ONE", "canary-secret-1")
	fx := newKHFixture(t, hybrid)
	d := sshLadder(t, fx.s, sshClient{bin: bin, version: "OpenSSH_fake"},
		[]string{"-p", fx.port, "localhost", "true"}, t.TempDir())
	if strings.Contains(d, "canary-secret-1") {
		t.Fatalf("the ladder printed the variable's value: %s", d)
	}
	if !strings.Contains(d, "NEED_ONE is the variable the client needs") {
		t.Fatalf("the ladder did not name the needed variable: %s", d)
	}
}

// When the client needs two variables, every bisect probe fails and the
// last kept variable is arbitrary; the ladder must not name it.
func TestSSHLadderNamesNoVariable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a shell-script client does not run on Windows")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "ssh")
	script := "#!/bin/sh\nif [ \"$1\" = \"-V\" ] && [ -n \"$NEED_A\" ] && [ -n \"$NEED_B\" ]; then exit 0; fi\nexit 3\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NEED_A", "1")
	t.Setenv("NEED_B", "1")
	t.Setenv("ZZZ_SECRET", "canary-secret-2")
	fx := newKHFixture(t, hybrid)
	d := sshLadder(t, fx.s, sshClient{bin: bin, version: "OpenSSH_fake"},
		[]string{"-p", fx.port, "localhost", "true"}, t.TempDir())
	for _, s := range []string{"is the variable the client needs", "NEED_A", "NEED_B", "ZZZ_SECRET", "canary-secret-2"} {
		if strings.Contains(d, s) {
			t.Fatalf("the ladder printed %q: %s", s, d)
		}
	}
}

// loopbackOnly fails the test when host is not a loopback address and
// does not resolve to loopback addresses only: the name on the command
// line is what ssh looks up in known_hosts (OpenSSH uses it, whatever
// Hostname says — so there is no option that pins the connection without
// changing the lookup), and before ssh runs the test must know it cannot
// reach anything but the test server.
func loopbackOnly(t *testing.T, host string) {
	t.Helper()
	if ip := net.ParseIP(host); ip != nil {
		if !ip.IsLoopback() {
			t.Fatalf("the test would connect to %s, which is not a loopback address", host)
		}
		return
	}
	addrs, err := net.LookupHost(host)
	if err != nil {
		t.Fatalf("the test host %q does not resolve: %v", host, err)
	}
	for _, a := range addrs {
		if net.ParseIP(a) == nil || !net.ParseIP(a).IsLoopback() {
			t.Fatalf("%q resolves to %v, not only loopback addresses; the comparison cannot run ssh", host, addrs)
		}
	}
}

// realSSH runs client cl for case c with the known_hosts file kh and says
// whether it went on to authenticate ("accepted") or did not ("refused":
// it connected but never reached authentication, whatever message it
// printed). A run the test server saw no connection from is not a
// refusal; it is a broken run and fails the test with the full
// diagnostics.
func realSSH(t *testing.T, fx khFixture, c khCase, cl sshClient, kh, global, home string) string {
	t.Helper()
	s, port := fx.server(c)
	loopbackOnly(t, c.host)
	cfg := "none"
	if c.alias != "" {
		cfg = filepath.Join(t.TempDir(), "ssh_config")
		if err := os.WriteFile(cfg, []byte("HostKeyAlias \""+c.alias+"\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	args := sshArgs(c.host, port, kh, global, "yes", cfg)
	before := s.accepted.Load()
	r := runKHSSH(t, s, cl, args, home)
	if r.authed {
		return "accepted"
	}
	// The accept counter moves on the server's goroutine; give it a
	// moment before declaring the run never connected.
	for until := time.Now().Add(2 * time.Second); s.accepted.Load() == before && time.Now().Before(until); {
		time.Sleep(10 * time.Millisecond)
	}
	if s.accepted.Load() > before {
		return "refused"
	}
	t.Fatalf("%s %s: ssh never reached the test server, which is not a refusal\n%s\n%s",
		c.class, c.name, sshDiag(cl, args, r), sshLadder(t, s, cl, args, home))
	return ""
}

// comparePQ verifies case c with pqcheck, every dial going to the case's
// server, and checks that pqcheck sent no authentication request.
func comparePQ(t *testing.T, fx khFixture, c khCase, kh string) (finding.Finding, int) {
	t.Helper()
	s, _ := fx.server(c)
	dials := 0
	v := Verifier{Log: &bytes.Buffer{}, Timeout: 5 * time.Second,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			dials++
			return (&net.Dialer{}).DialContext(ctx, network, s.addr)
		}}
	before := s.auths.Load()
	f := v.VerifyClient(context.Background(), "test-host", fx.client(c, kh))
	if n := s.auths.Load() - before; n != 0 {
		t.Errorf("%s %s: pqcheck sent %d authentication requests, want 0", c.class, c.name, n)
	}
	return f, dials
}

// TestKnownHostsRealSSHWrites lets each OpenSSH client found write the
// host's entry itself into an empty known_hosts file, with
// StrictHostKeyChecking=accept-new, once plain and once with
// HashKnownHosts=yes, against the test's own server on 127.0.0.1. The
// rule (khBadLine) must accept the bytes ssh wrote and pqcheck must say
// protected with that file. ssh runs with the comparison's isolation
// options; the skip rules are the comparison's.
func TestKnownHostsRealSSHWrites(t *testing.T) {
	clients := sshClients(t, "written known_hosts test")
	fx := newKHFixture(t, hybrid, ssh.KeyExchangeCurve25519)
	c := khCase{class: "written", host: "127.0.0.1"}
	for _, cl := range clients {
		for _, hashed := range []string{"no", "yes"} {
			c.name = "HashKnownHosts=" + hashed
			t.Run(cl.version+"/"+c.name, func(t *testing.T) {
				home := t.TempDir()
				dir := t.TempDir()
				kh := filepath.Join(dir, "known_hosts")
				global := filepath.Join(dir, "global_known_hosts")
				for _, f := range []string{kh, global} {
					if err := os.WriteFile(f, nil, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				loopbackOnly(t, c.host)
				args := sshArgs(c.host, fx.port, kh, global, "accept-new", "none", "HashKnownHosts="+hashed)
				r := runKHSSH(t, fx.s, cl, args, home)
				data, err := os.ReadFile(kh)
				if err != nil {
					t.Fatal(err)
				}
				if !r.authed || len(data) == 0 {
					t.Fatalf("ssh wrote %q and authenticated: %v\n%s\n%s", data, r.authed, sshDiag(cl, args, r), sshLadder(t, fx.s, cl, args, home))
				}
				if n, why := khBadLine(data); n != 0 {
					t.Fatalf("the rule refuses line %d of the file ssh wrote (%s): %q", n, why, data)
				}
				f, dials := comparePQ(t, fx, c, kh)
				if f.Status != finding.Protected {
					t.Errorf("pqcheck %s (%q, dials %d) with the file ssh wrote: %q", f.Status, f.Detail, dials, data)
				}
				t.Logf("real-ssh written known_hosts: %s (%s) %s wrote %q; rule accepts it, pqcheck %s",
					cl.version, cl.bin, c.name, data, f.Status)
			})
		}
	}
}
