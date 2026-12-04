package sshcheck

import (
	"bytes"
	"context"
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
// Linux and macOS.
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
	cases = append(cases, fx.guardCases()...)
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
					t.Errorf("%s: ssh refuses this file and pqcheck says protected; evidence %q", name, f.Evidence)
					wrong++
				case c.class == "guard" && !c.revoked && (sshVerdict != "accepted" || f.Status != finding.Protected):
					t.Errorf("%s: control file: ssh %s, pqcheck %s (%q); want both to accept it", name, sshVerdict, f.Status, f.Detail)
				case c.class == "guard" && c.revoked && sshVerdict != "refused":
					t.Errorf("%s: ssh %s; want it to refuse the revoked key", name, sshVerdict)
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
	cs.add("CR", "CRLF line ends", "# comment\r\n"+ok+"\r\n", 1)
	cs.add("CR", "leading CR, lower case", "# comment\n\r#,"+ok+"\n", 2)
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
// strict, then the extra options, then the remote command true. It sets
// the options that keep ssh isolated: no config, no agent, no identity,
// no authentication method, no connection sharing.
func sshArgs(host, port, kh, global, strict string, extra ...string) []string {
	args := []string{"-F", "none", "-T", "-p", port,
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
	return append(args, "-l", "probe", host, "true")
}

// sshEnv is the environment ssh runs with: HOME set to home and PATH. On
// Windows USERPROFILE is home too, and the variables a Windows process
// needs to start and use the network (SystemRoot among them) are kept.
func sshEnv(home string) []string {
	env := []string{"HOME=" + home, "PATH=" + os.Getenv("PATH")}
	if runtime.GOOS == "windows" {
		env = append(env, "USERPROFILE="+home)
		for _, k := range []string{"SystemRoot", "SystemDrive", "windir", "TEMP", "TMP", "PATHEXT", "ComSpec"} {
			if v, ok := os.LookupEnv(k); ok {
				env = append(env, k+"="+v)
			}
		}
	}
	return env
}

// runKHSSH runs client cl with args from home against server s and returns
// its output and whether s saw an authentication request.
func runKHSSH(t *testing.T, s *testServer, cl sshClient, args []string, home string) ([]byte, bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, cl.bin, args...)
	cmd.Dir = home
	cmd.Env = sshEnv(home)
	before := s.auths.Load()
	out, _ := cmd.CombinedOutput()
	return out, s.auths.Load() > before
}

// sshDiag describes a client run for a failure message: the client's path,
// its -V line, every argument and the full output.
func sshDiag(cl sshClient, args []string, out []byte) string {
	return fmt.Sprintf("client %s\n-V: %s\nargs: %q\noutput:\n%s", cl.bin, cl.version, args, out)
}

// realSSH runs client cl for case c with the known_hosts file kh and says
// whether it refused the host key ("refused") or went on to authenticate
// ("accepted").
func realSSH(t *testing.T, fx khFixture, c khCase, cl sshClient, kh, global, home string) string {
	t.Helper()
	s, port := fx.server(c)
	var extra []string
	if c.alias != "" {
		extra = append(extra, "HostKeyAlias="+c.alias)
	}
	args := sshArgs(c.host, port, kh, global, "yes", extra...)
	out, authed := runKHSSH(t, s, cl, args, home)
	switch {
	case bytes.Contains(out, []byte("Host key verification failed")):
		return "refused"
	case authed:
		return "accepted"
	}
	t.Fatalf("%s %s: ssh neither refused the host key nor authenticated\n%s", c.class, c.name, sshDiag(cl, args, out))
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
				args := sshArgs(c.host, fx.port, kh, global, "accept-new", "HashKnownHosts="+hashed)
				out, authed := runKHSSH(t, fx.s, cl, args, home)
				data, err := os.ReadFile(kh)
				if err != nil {
					t.Fatal(err)
				}
				if !authed || len(data) == 0 {
					t.Fatalf("ssh wrote %q and authenticated: %v\n%s", data, authed, sshDiag(cl, args, out))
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
