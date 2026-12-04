package sshcheck

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/afsharid/pqcheck/internal/finding"
)

// Y1 of round Y. OpenSSH moves the host key algorithms whose key types
// known_hosts holds for the host to the front only when HostKeyAlgorithms
// is not set or starts with "+" or "-" (sshconnect2.c ssh_kex2,
// order_hostkeyalgs; docs/FACTS.md "Host key order"). pqcheck reorders only
// when it has evidence of that, and a host key algorithm x/crypto does not
// know that ssh may use instead makes the result unknown.

// defaultHostKeyAlgos is HostKeyAlgorithms as `ssh -G -F none` prints it
// in OpenSSH 9.2p1 and 10.0p2 (docs/FACTS.md "Host key order").
const defaultHostKeyAlgos = "ssh-ed25519-cert-v01@openssh.com,ecdsa-sha2-nistp256-cert-v01@openssh.com," +
	"ecdsa-sha2-nistp384-cert-v01@openssh.com,ecdsa-sha2-nistp521-cert-v01@openssh.com," +
	"sk-ssh-ed25519-cert-v01@openssh.com,sk-ecdsa-sha2-nistp256-cert-v01@openssh.com," +
	"rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com,ssh-ed25519," +
	"ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,sk-ssh-ed25519@openssh.com," +
	"sk-ecdsa-sha2-nistp256@openssh.com,rsa-sha2-512,rsa-sha2-256"

const skEd25519 = "sk-ssh-ed25519@openssh.com"

func newECDSA(t *testing.T) ssh.Signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// skSigner makes a test server list sk-ssh-ed25519@openssh.com, which
// x/crypto parses but does not negotiate; it is never asked to sign.
type skSigner struct{ pub ssh.PublicKey }

func (s skSigner) PublicKey() ssh.PublicKey { return s.pub }
func (s skSigner) Sign(io.Reader, []byte) (*ssh.Signature, error) {
	return nil, errors.New("sk test key does not sign")
}

func newSK(t *testing.T) skSigner {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wire := ssh.Marshal(struct {
		Name, Key, App string
	}{skEd25519, string(pub), "ssh:"})
	k, err := ssh.ParsePublicKey(wire)
	if err != nil {
		t.Fatal(err)
	}
	if k.Type() != skEd25519 {
		t.Fatalf("parsed key type %q", k.Type())
	}
	return skSigner{k}
}

// hkaRun runs Verify through Resolve with ssh -G printing hostkeyalgorithms
// hka and the single known_hosts file kh, and the config file holding
// cfgText.
func hkaRun(t *testing.T, s *testServer, hka, kh, cfgText string, skipPrescan bool) run {
	t.Helper()
	return resolveRun(t, s, "hostkeyalgorithms "+hka+"\nuserknownhostsfile "+kh+"\n", cfgText, skipPrescan)
}

// (1) and (2): HostKeyAlgorithms ecdsa-sha2-nistp256,ssh-ed25519 against a
// server with both keys, known_hosts holding only the ed25519 key. ssh
// offers ecdsa first, negotiates it and fails "Host key verification
// failed" (OpenSSH 9.2p1 and 10.0p2, docs/FACTS.md). pqcheck must not move
// ed25519 first when the scan saw the line, nor when it has no scan.
func TestVerifyHostKeyAlgorithmsSetIsNotReordered(t *testing.T) {
	ed, ec := newEd25519(t), newECDSA(t)
	s := startServerKeys(t, []ssh.Signer{ed, ec}, hybrid)
	kh := knownHostsFile(t, knownhosts.Line([]string{s.addr}, ed.PublicKey()))
	const hka = "ecdsa-sha2-nistp256,ssh-ed25519"
	for _, tc := range []struct {
		name, cfg string
		skip      bool
	}{
		{"config line", "HostKeyAlgorithms " + hka + "\n", false},
		{"config line with =", "  hostkeyalgorithms=" + hka + "\n", false},
		{"no scan", "", true},
	} {
		r := hkaRun(t, s, hka, kh, tc.cfg, tc.skip)
		if r.f.Status == finding.Protected || r.dials != 1 {
			t.Errorf("%s: status %s, dials %d, evidence %q; want a connection and no protected",
				tc.name, r.f.Status, r.dials, r.f.Evidence)
		}
		if !strings.Contains(r.f.Evidence, "host key ecdsa-sha2-nistp256") {
			t.Errorf("%s: evidence %q; want the ecdsa key ssh negotiates", tc.name, r.f.Evidence)
		}
	}
}

// A HostKeyAlgorithms option on ssh's command line is not evidence either.
func TestVerifyHostKeyAlgorithmsPassedIsNotReordered(t *testing.T) {
	ed, ec := newEd25519(t), newECDSA(t)
	s := startServerKeys(t, []ssh.Signer{ed, ec}, hybrid)
	kh := knownHostsFile(t, knownhosts.Line([]string{s.addr}, ed.PublicKey()))
	const hka = "ecdsa-sha2-nistp256,ssh-ed25519"
	r := hkaRun(t, s, hka, kh, "", false)
	if r.f.Status != finding.Protected {
		t.Fatalf("no line, no option: status %s, evidence %q, detail %q; want protected", r.f.Status, r.f.Evidence, r.f.Detail)
	}
	c, err := hkaResolve(t, s, hka, kh, "-o", "HostKeyAlgorithms="+hka)
	if err != nil {
		t.Fatal(err)
	}
	if r := verifyWith(t, s, c, nil); r.f.Status == finding.Protected || r.dials != 1 {
		t.Errorf("option passed: status %s, dials %d, evidence %q; want a connection and no protected", r.f.Status, r.dials, r.f.Evidence)
	}
}

// hkaResolve runs Resolve with an empty config file and the extra
// arguments; ssh -G prints the server's address, hostkeyalgorithms hka and
// the known_hosts file kh.
func hkaResolve(t *testing.T, s *testServer, hka, kh string, extra ...string) (Client, error) {
	t.Helper()
	host, port, _ := net.SplitHostPort(s.addr)
	cfg := knownHostsFile(t) // an empty config file
	fakeSSH(t, func(args ...string) (string, string, error) {
		return "hostname " + host + "\nport " + port + "\nkexalgorithms " + hybrid + "\nhostkeyalgorithms " + hka + "\nuserknownhostsfile " + kh + "\n", "", nil
	})
	return Resolve(context.Background(), "/fake/ssh", "test-host", Options{ConfigFile: cfg}, extra...)
}

// (3) A host key algorithm x/crypto does not know, which the server lists
// and ssh may negotiate: before the negotiated one in the client's order.
// The result is unknown and names it. A known_hosts line of a sk type is
// refused even earlier: the file is unknown before any connection.
func TestVerifyDroppedHostKeyAlgorithmIsUnknown(t *testing.T) {
	ed, sk := newEd25519(t), newSK(t)
	s := startServerKeys(t, []ssh.Signer{sk, ed}, hybrid)
	edLine := knownhosts.Line([]string{s.addr}, ed.PublicKey())
	skLine := knownhosts.Line([]string{s.addr}, sk.PublicKey())
	hka := skEd25519 + ",ssh-ed25519"
	for _, tc := range []struct {
		name, hka, kh, cfg string
		skip               bool
	}{
		{"set first", hka, knownHostsFile(t, edLine), "HostKeyAlgorithms " + hka + "\n", false},
		{"set first, no scan", hka, knownHostsFile(t, edLine), "", true},
	} {
		r := hkaRun(t, s, tc.hka, tc.kh, tc.cfg, tc.skip)
		if r.f.Status != finding.Unknown || r.dials != 1 || !strings.Contains(r.f.Evidence, skEd25519) {
			t.Errorf("%s: status %s, dials %d, evidence %q, detail %q; want unknown naming %s",
				tc.name, r.f.Status, r.dials, r.f.Evidence, r.f.Detail, skEd25519)
		}
	}
	r := hkaRun(t, s, defaultHostKeyAlgos, knownHostsFile(t, edLine, skLine), "", false)
	if r.f.Status != finding.Unknown || r.dials != 0 || !strings.Contains(r.f.Evidence, skEd25519) {
		t.Errorf("known_hosts holds a sk line: status %s, dials %d, evidence %q, detail %q; want unknown before connecting, naming %s",
			r.f.Status, r.dials, r.f.Evidence, r.f.Detail, skEd25519)
	}
}

// Guards. With evidence and the default list, known_hosts holding only
// the ecdsa key, ssh moves ecdsa first and negotiates it: protected. The
// default list against a server with one ed25519 key is protected with
// and without evidence; the sk name it holds is not listed by the server.
func TestVerifyHostKeyOrderGuards(t *testing.T) {
	ed, ec := newEd25519(t), newECDSA(t)
	two := startServerKeys(t, []ssh.Signer{ed, ec}, hybrid)
	kh := knownHostsFile(t, knownhosts.Line([]string{two.addr}, ec.PublicKey()))
	r := hkaRun(t, two, defaultHostKeyAlgos, kh, "", false)
	if r.f.Status != finding.Protected || !strings.Contains(r.f.Evidence, "host key ecdsa-sha2-nistp256") {
		t.Errorf("default list, known ecdsa: status %s, evidence %q, detail %q; want protected with ecdsa",
			r.f.Status, r.f.Evidence, r.f.Detail)
	}
	one := startServer(t, hybrid)
	kh = knownHostsFile(t, one.line())
	for _, skip := range []bool{false, true} {
		r := hkaRun(t, one, defaultHostKeyAlgos, kh, "", skip)
		if r.f.Status != finding.Protected || !strings.Contains(r.f.Evidence, "host key ssh-ed25519") {
			t.Errorf("default list, one ed25519 key, skipPrescan %v: status %s, evidence %q, detail %q; want protected",
				skip, r.f.Status, r.f.Evidence, r.f.Detail)
		}
	}
}
