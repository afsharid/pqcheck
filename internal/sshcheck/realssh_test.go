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
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/afsharid/pqcheck/internal/finding"
)

// requireSSHEnv set to 1 turns a missing ssh into a failure; CI sets it on
// Linux, macOS and Windows.
const requireSSHEnv = "PQCHECK_REQUIRE_SSH"

// TestKEXRealSSH runs each OpenSSH client found against the same
// in-process servers pqcheck measures, through the same -F config file,
// and requires the key exchange `ssh -v` reports ("debug1: kex:
// algorithm:") to be the one pqcheck's evidence names, byte for byte.
// pqcheck's Verify runs the same client's `ssh -G`, so both sides see
// the same KexAlgorithms order, HostName and Port. ssh runs with a
// temporary home, temporary known_hosts files given only by -o
// options, BatchMode and no authentication method, against the test's
// own server on 127.0.0.1. Without a client the test is skipped with a
// SKIPPED line, which is not a pass; with PQCHECK_REQUIRE_SSH=1 it fails.
func TestKEXRealSSH(t *testing.T) {
	clients := sshClients(t, "key exchange comparison")
	for _, cl := range clients {
		t.Run(cl.version, func(t *testing.T) {
			testKEXRealSSH(t, cl)
		})
	}
}

// kexCase is one scenario of the comparison: the key exchanges the test
// server offers and the config file ssh and pqcheck share. require skips
// the case when `ssh -Q kex` of the client lacks the named algorithm;
// connect is false for the cases that must end without a dial.
type kexCase struct {
	name    string
	kex     []string
	cfg     string
	require string
	connect bool
}

// kexCfgFile writes text as a config file and returns its path.
func kexCfgFile(t *testing.T, text string) string {
	t.Helper()
	cfg := filepath.Join(t.TempDir(), "ssh_config")
	if err := os.WriteFile(cfg, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func testKEXRealSSH(t *testing.T, cl sshClient) {
	t.Helper()
	home := t.TempDir()
	host := func(port string) string {
		return "Host target\n  HostName 127.0.0.1\n  Port " + port + "\n"
	}
	var port string
	mkServer := func(kex ...string) *testServer {
		s := startServer(t, kex...)
		_, port, _ = net.SplitHostPort(s.addr)
		return s
	}
	cases := []kexCase{
		// The client's own default order, a server offering the hybrid
		// and curve25519: 10.x negotiates the hybrid (protected),
		// clients without it negotiate curve25519-sha256 — unprotected
		// when nothing hybrid was skipped before it, unknown when it
		// was (9.2p1 lists sntrup761x25519-sha512@openssh.com first).
		{name: "default order", kex: []string{hybrid, ssh.KeyExchangeCurve25519}, connect: true},
		// A classical-only order pins what every client negotiates.
		{name: "classical only", kex: []string{ssh.KeyExchangeCurve25519, classical},
			cfg: "  KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n", connect: true},
		// The reversed order: ecdh first.
		{name: "reversed order", kex: []string{ssh.KeyExchangeCurve25519, classical},
			cfg: "  KexAlgorithms ecdh-sha2-nistp256,curve25519-sha256\n", connect: true},
		// An explicit hybrid order, for clients that know it.
		{name: "explicit hybrid", kex: []string{ssh.KeyExchangeCurve25519, hybrid},
			cfg: "  KexAlgorithms mlkem768x25519-sha256\n", require: hybrid, connect: true},
		// A proxy or a host name pqcheck would not dial itself: unknown,
		// nothing contacted.
		{name: "proxycommand set", kex: []string{hybrid},
			cfg: "  ProxyCommand ssh -W %h:%p bastion\n"},
		{name: "hostname with trailing space", kex: []string{hybrid},
			cfg: "Host target\n  HostName \"127.0.0.1 \"\n  Port %PORT%\n", connect: false},
		// A name in a form pqcheck refuses reaches it only when `ssh -G`
		// prints it verbatim; inet_aton readings like 0177.0.0.1 are
		// normalized by -G itself (to 177.0.0.1), so the verbatim form
		// here is a colon name, which is not a bare IPv6 address.
		{name: "non-dialable hostname", kex: []string{hybrid},
			cfg: "Host target\n  HostName foo:2222\n  Port %PORT%\n", connect: false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.require != "" && !clientHasKex(t, cl, c.require) {
				t.Skipf("%s -Q kex lacks %s", cl.bin, c.require)
			}
			s := mkServer(c.kex...)
			// Each subtest gets its own known_hosts pair so a port
			// Windows reuses never collides with a key accept-new
			// recorded for an earlier case.
			dir := t.TempDir()
			kh := filepath.Join(dir, "known_hosts")
			global := filepath.Join(dir, "global_known_hosts")
			for _, p := range []string{kh, global} {
				if err := os.WriteFile(p, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			// A cfg starting with "Host " is the whole file (a case needs
			// a HostName of its own; the first HostName line wins under
			// ssh config rules). Else the cfg is appended to Host target.
			text := host(port) + c.cfg
			if strings.HasPrefix(c.cfg, "Host ") {
				text = strings.ReplaceAll(c.cfg, "%PORT%", port)
			}
			cfg := kexCfgFile(t, text)

			var real string
			var args []string
			var r sshRun
			if c.connect {
				loopbackOnly(t, "127.0.0.1")
				args = kexSSHArgs(cfg, kh, global)
				r = runKEXSSH(t, s, cl, args, home)
				real = realKex(r.out)
				for until := time.Now().Add(2 * time.Second); s.accepted.Load() == 0 && time.Now().Before(until); {
					time.Sleep(10 * time.Millisecond)
				}
				if real == "" || s.accepted.Load() == 0 {
					t.Fatalf("ssh printed no negotiated kex or never reached the test server\n%s\n%s",
						sshDiag(cl, args, r), sshLadder(t, s, cl, args, home))
				}
			}

			dials := 0
			var log bytes.Buffer
			v := Verifier{Log: &log, SSH: cl.bin, Timeout: 30 * time.Second,
				Options: Options{ConfigFile: cfg},
				Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
					dials++
					return (&net.Dialer{}).DialContext(ctx, network, addr)
				}}
			before := s.accepted.Load()
			authsBefore := s.auths.Load()
			f := v.Verify(context.Background(), "target")
			if f.HostIdentity == "" {
				t.Errorf("finding %+v carries no host_identity", f)
			}
			if n := s.auths.Load() - authsBefore; n != 0 {
				t.Errorf("pqcheck sent %d authentication requests, want 0", n)
			}
			if !c.connect {
				if f.Status != finding.Unknown || dials != 0 || s.accepted.Load() != before {
					t.Errorf("status %s, dials %d, evidence %q, detail %q; want unknown and no connection",
						f.Status, dials, f.Evidence, f.Detail)
				}
				return
			}

			got := pqcheckKEX(t, f)
			if got != real {
				t.Errorf("ssh negotiated %q, pqcheck %q (evidence %q)\n%s", real, got, f.Evidence, sshDiag(cl, args, r))
			}
			if !strings.Contains(f.Evidence, "; connected to "+s.addr) {
				t.Errorf("evidence %q does not name the connected address %s", f.Evidence, s.addr)
			}
			c2, err := Resolve(context.Background(), cl.bin, "target", Options{ConfigFile: cfg})
			if err != nil {
				t.Fatalf("ssh -G: %v", err)
			}
			if want := expectKEXStatus(t, c2, real); f.Status != want {
				t.Errorf("status %s, want %s (negotiated %s, evidence %q)", f.Status, want, real, f.Evidence)
			}
			if dials != 1 {
				t.Errorf("pqcheck dialed %d times, want 1", dials)
			}
			t.Logf("real-ssh KEX comparison %s: ssh negotiated %s, pqcheck %s (%s)", c.name, real, f.Status, f.Evidence)
		})
	}
	t.Logf("real-ssh KEX comparison ran against %s (%s)", cl.version, cl.bin)
}

// realKex returns the key exchange `ssh -v` reports negotiating, or "".
func realKex(out []byte) string {
	for _, l := range strings.Split(string(out), "\n") {
		if n, ok := strings.CutPrefix(strings.TrimRight(l, "\r"), "debug1: kex: algorithm: "); ok {
			return n
		}
	}
	return ""
}

// pqcheckKEX returns the key exchange the finding's evidence names.
func pqcheckKEX(t *testing.T, f finding.Finding) string {
	t.Helper()
	neg, _, _ := strings.Cut(f.Evidence, ";")
	if !strings.HasPrefix(neg, "negotiated ") {
		t.Fatalf("evidence %q does not start \"negotiated \"", f.Evidence)
	}
	return strings.TrimPrefix(neg, "negotiated ")
}

// expectKEXStatus derives the status the comparison wants from the client
// order c and the algorithm real ssh negotiated: protected when it is
// hybrid and only runnable names come before it, unprotected when it is
// classical and every skipped name before it is classical or GSSAPIKeyExchange
// is unset-or-no, unknown otherwise.
func expectKEXStatus(t *testing.T, c Client, x string) finding.Status {
	t.Helper()
	idx := slices.Index(c.Kex, x)
	if idx < 0 {
		t.Fatalf("negotiated %q is not in the client order %q", x, c.Kex)
	}
	var skipped []string
	for _, k := range c.Kex[:idx] {
		if !runnable(k) {
			skipped = append(skipped, k)
		}
	}
	if len(skipped) > 0 {
		if KindOf(x) == Classical && !slices.ContainsFunc(skipped, func(s string) bool { return KindOf(s) != Classical }) {
			return finding.Unprotected
		}
		return finding.Unknown
	}
	switch KindOf(x) {
	case Hybrid:
		if gssapiKEXSet(c.GSSAPIKeyExchange) || controlPathSet(c.ControlPath) {
			return finding.Unknown
		}
		return finding.Protected
	case Classical:
		return finding.Unprotected
	}
	return finding.Unknown
}

// clientHasKex reports whether `ssh -Q kex` of the client lists name.
func clientHasKex(t *testing.T, cl sshClient, name string) bool {
	t.Helper()
	out, err := exec.Command(cl.bin, "-Q", "kex").CombinedOutput()
	if err != nil {
		t.Fatalf("%s -Q kex: %v\n%s", cl.bin, err, out)
	}
	return slices.Contains(strings.Fields(string(out)), name)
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

// sshPath is path as the ssh command line gets it. OpenSSH splits option
// values on its own and reads a backslash as an escape, so on Windows the
// path's backslashes become slashes, which both the Win32 client and the
// MSYS client of Git for Windows accept.
func sshPath(path string) string {
	return filepath.ToSlash(path)
}

// kexSSHArgs is the command line for `ssh -v` as user probe to target
// through the config file cfg: the temporary known_hosts files by -o
// only, BatchMode and no authentication method, then target and the
// remote command true.
func kexSSHArgs(cfg, kh, global string) []string {
	return []string{"-v", "-T",
		"-o", "UserKnownHostsFile=" + sshPath(kh),
		"-o", "GlobalKnownHostsFile=" + sshPath(global),
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "BatchMode=yes",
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
		"-F", sshPath(cfg), "-l", "probe", "target", "true"}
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

// runKEXSSH runs client cl with args from home against server s and
// returns what the run did.
func runKEXSSH(t *testing.T, s *testServer, cl sshClient, args []string, home string) sshRun {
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
	r := runKEXSSH(t, s, cl, append([]string{"-vvv"}, args...), home)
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
	dropped := droppedEnv(envT, os.Environ(), runtime.GOOS)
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
	s := startServer(t, hybrid)
	_, port, _ := net.SplitHostPort(s.addr)
	d := sshLadder(t, s, sshClient{bin: bin, version: "OpenSSH_fake"},
		[]string{"-p", port, "localhost", "true"}, t.TempDir())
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
	s := startServer(t, hybrid)
	_, port, _ := net.SplitHostPort(s.addr)
	d := sshLadder(t, s, sshClient{bin: bin, version: "OpenSSH_fake"},
		[]string{"-p", port, "localhost", "true"}, t.TempDir())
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
	s := startServer(t, hybrid)
	_, port, _ := net.SplitHostPort(s.addr)
	d := sshLadder(t, s, sshClient{bin: bin, version: "OpenSSH_fake"},
		[]string{"-p", port, "localhost", "true"}, t.TempDir())
	for _, s := range []string{"is the variable the client needs", "NEED_A", "NEED_B", "ZZZ_SECRET", "canary-secret-2"} {
		if strings.Contains(d, s) {
			t.Fatalf("the ladder printed %q: %s", s, d)
		}
	}
}

// loopbackOnly fails the test when host is not a loopback address and
// does not resolve to loopback addresses only: before ssh runs the test
// must know it cannot reach anything but the test server.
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

// ssh expands ${VAR} inside an IdentityAgent value when `ssh -G` prints
// it; a hostile environment can inject whole "key value" lines into the
// answer. pqcheck must refuse the repeated key instead of trusting the
// injected list, in verify and in audit, without connecting.
func TestDupKeysRealSSH(t *testing.T) {
	for _, cl := range sshClients(t, "duplicate ssh -G keys") {
		t.Run(cl.version, func(t *testing.T) {
			cfg := kexCfgFile(t, "Host *\n  IdentityAgent ${MY_AGENT}\n")
			t.Setenv("MY_AGENT", "/tmp/s\nkexalgorithms "+ssh.KeyExchangeMLKEM768X25519+"\nproxycommand none")
			dials := 0
			var log bytes.Buffer
			v := Verifier{Log: &log, SSH: cl.bin, Timeout: 30 * time.Second,
				Options: Options{ConfigFile: cfg},
				Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
					dials++
					return (&net.Dialer{}).DialContext(ctx, network, addr)
				}}
			if f := v.Verify(context.Background(), "target"); f.Status != finding.Unknown || dials != 0 ||
				!strings.Contains(f.Detail, "repeats") || !strings.Contains(f.Detail, "kexalgorithms") {
				t.Errorf("verify: status %s, dials %d, detail %q; want unknown, no connection and the repeated key named", f.Status, dials, f.Detail)
			}
			if f := auditOne(t, Options{Clients: []string{cl.bin}, ConfigFile: cfg}); f.Status != finding.Unknown ||
				!strings.Contains(f.Detail, "repeats") || !strings.Contains(f.Detail, "kexalgorithms") {
				t.Errorf("audit: status %s, detail %q; want unknown with the repeated key named", f.Status, f.Detail)
			}
		})
	}
}

// droppedEnv returns the entries of environ whose variable name the test
// environment envT does not set. On Windows variable names are
// case-insensitive, so Path covers PATH.
func droppedEnv(envT, environ []string, goos string) []string {
	key := func(kv string) string {
		k := strings.SplitN(kv, "=", 2)[0]
		if goos == "windows" {
			k = strings.ToUpper(k)
		}
		return k
	}
	set := map[string]bool{}
	for _, kv := range envT {
		set[key(kv)] = true
	}
	var dropped []string
	for _, kv := range environ {
		if !set[key(kv)] {
			dropped = append(dropped, kv)
		}
	}
	return dropped
}

func TestDroppedEnv(t *testing.T) {
	envT := []string{"HOME=/tmp/h", "Path=/bin"}
	environ := []string{"PATH=/usr/bin", "HOME=/u", "SystemRoot=D:", "EXTRA=1"}
	if got, want := droppedEnv(envT, environ, "linux"),
		[]string{"PATH=/usr/bin", "SystemRoot=D:", "EXTRA=1"}; !slices.Equal(got, want) {
		t.Errorf("linux: %v, want %v", got, want)
	}
	if got, want := droppedEnv(envT, environ, "windows"),
		[]string{"SystemRoot=D:", "EXTRA=1"}; !slices.Equal(got, want) {
		t.Errorf("windows: %v, want %v", got, want)
	}
}
