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

// TestKnownHostsAgainstRealSSH gives the same known_hosts files to the
// OpenSSH client on PATH and to pqcheck. No file ssh refuses for the host
// may give pqcheck protected, and the control files must be accepted by
// both. ssh runs with no config (-F none), a temporary HOME and working
// directory, the test's own known_hosts files, no agent, no identity and
// no authentication method, against the test's own server on 127.0.0.1,
// which offers a hybrid and a classical key exchange (OpenSSH 9.2p1 has
// no hybrid x/crypto runs). Without ssh the test is skipped with a
// SKIPPED line, which is not a pass; with PQCHECK_REQUIRE_SSH=1 it fails.
// It is skipped on Windows, where HOME and the ssh on PATH differ.
func TestKnownHostsAgainstRealSSH(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("SKIPPED: the real-ssh comparison does not run on Windows")
	}
	bin, err := exec.LookPath("ssh")
	var version string
	if err == nil {
		var out []byte
		out, err = exec.Command(bin, "-V").CombinedOutput()
		version = strings.TrimSpace(string(out))
		if err == nil && !strings.Contains(version, "OpenSSH_") {
			err = fmt.Errorf("%s -V printed %q, not an OpenSSH version", bin, out)
		}
		t.Logf("%s -V: %s", bin, version)
	}
	if err != nil {
		if os.Getenv(requireSSHEnv) == "1" {
			t.Fatalf("no OpenSSH client (%v) and %s=1", err, requireSSHEnv)
		}
		t.Skipf("SKIPPED: the real-ssh comparison did not run: no OpenSSH client (%v)", err)
	}

	fx := newKHFixture(t, hybrid, ssh.KeyExchangeCurve25519)
	home := t.TempDir()
	global := filepath.Join(t.TempDir(), "global_known_hosts")
	if err := os.WriteFile(global, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cases := append(fx.refusedCases(), fx.extraCases()...)
	cases = append(cases, fx.guardCases()...)
	var refused, controls, wrong int
	for _, c := range cases {
		name := c.class + " " + c.name
		kh := writeCase(t, c)
		sshVerdict := realSSH(t, fx, c, bin, kh, global, home)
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
		version, bin, refused, wrong, controls)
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

// realSSH runs the OpenSSH client bin for case c with the known_hosts file
// kh and says whether it refused the host key ("refused") or went on to
// authenticate ("accepted").
func realSSH(t *testing.T, fx khFixture, c khCase, bin, kh, global, home string) string {
	t.Helper()
	s, port := fx.server(c)
	args := []string{"-F", "none", "-T", "-p", port,
		"-o", "UserKnownHostsFile=" + kh,
		"-o", "GlobalKnownHostsFile=" + global,
		"-o", "StrictHostKeyChecking=yes",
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
	if c.alias != "" {
		args = append(args, "-o", "HostKeyAlias="+c.alias)
	}
	args = append(args, "-l", "probe", c.host, "true")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = home
	cmd.Env = []string{"HOME=" + home, "PATH=" + os.Getenv("PATH")}
	before := s.auths.Load()
	out, _ := cmd.CombinedOutput()
	switch {
	case bytes.Contains(out, []byte("Host key verification failed")):
		return "refused"
	case s.auths.Load() > before:
		return "accepted"
	}
	t.Fatalf("%s %s: ssh neither refused the host key nor authenticated: %s", c.class, c.name, out)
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
