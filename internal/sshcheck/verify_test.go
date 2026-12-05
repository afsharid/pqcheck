package sshcheck

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/afsharid/pqcheck/internal/finding"
)

// testServer is an in-process SSH server on 127.0.0.1 that offers the given
// key exchanges and counts every authentication request it receives.
type testServer struct {
	addr     string
	hostKey  ssh.PublicKey
	auths    atomic.Int32
	accepted atomic.Int32
}

func newEd25519(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func startServer(t *testing.T, kex ...string) *testServer {
	t.Helper()
	return startServerWith(t, newEd25519(t), kex...)
}

func startServerWith(t *testing.T, signer ssh.Signer, kex ...string) *testServer {
	t.Helper()
	return startServerKeys(t, []ssh.Signer{signer}, kex...)
}

// startServerKeys starts a server with every host key in signers, listed
// in that order; hostKey is the first.
func startServerKeys(t *testing.T, signers []ssh.Signer, kex ...string) *testServer {
	t.Helper()
	s := &testServer{hostKey: signers[0].PublicKey()}
	cfg := &ssh.ServerConfig{
		Config:           ssh.Config{KeyExchanges: kex},
		AuthLogCallback:  func(ssh.ConnMetadata, string, error) { s.auths.Add(1) },
		NoClientAuth:     true,
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, nil },
	}
	for _, signer := range signers {
		cfg.AddHostKey(signer)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.addr = ln.Addr().String()
	var wg sync.WaitGroup
	t.Cleanup(func() { ln.Close(); wg.Wait() })
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.accepted.Add(1)
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				if sc, _, _, err := ssh.NewServerConn(c, cfg); err == nil {
					sc.Close()
				}
			}()
		}
	}()
	return s
}

// knownHostsFile writes a known_hosts file with the given lines.
func knownHostsFile(t *testing.T, lines ...string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func (s *testServer) line() string { return knownhosts.Line([]string{s.addr}, s.hostKey) }

// client returns a configuration whose known_hosts records this server.
func (s *testServer) client(t *testing.T, kex ...string) Client {
	host, port, _ := net.SplitHostPort(s.addr)
	return Client{Hostname: host, Port: port, Kex: kex, UserKnownHosts: []string{knownHostsFile(t, s.line())}}
}

type run struct {
	f     finding.Finding
	log   string
	dials int
}

func verifyWith(t *testing.T, s *testServer, c Client, canRun func(string) bool) run {
	t.Helper()
	var log bytes.Buffer
	var r run
	v := Verifier{Log: &log, Timeout: 5 * time.Second, canRun: canRun,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			r.dials++
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}}
	r.f = v.VerifyClient(context.Background(), "test-host", c)
	r.log = log.String()
	if n := s.auths.Load(); n != 0 {
		t.Errorf("server saw %d authentication requests, want 0", n)
	}
	if r.f.Status == finding.Protected && r.f.Evidence == "" {
		t.Error("protected finding carries no evidence")
	}
	if r.f.HostIdentity == "" {
		t.Error("verify finding carries no host_identity")
	}
	return r
}

const (
	hybrid    = ssh.KeyExchangeMLKEM768X25519
	classical = ssh.KeyExchangeECDHP256
	sntrup    = "sntrup761x25519-sha512"
)

func TestVerifyHybridFirstKnownHost(t *testing.T) {
	s := startServer(t, hybrid, classical)
	r := verifyWith(t, s, s.client(t, hybrid, classical), nil)
	if r.f.Status != finding.Protected {
		t.Fatalf("got %+v", r.f)
	}
	want := "negotiated " + hybrid + "; host key ssh-ed25519 " + ssh.FingerprintSHA256(s.hostKey) + "; host key matches known_hosts"
	if r.f.Evidence != want {
		t.Fatalf("evidence = %q, want %q", r.f.Evidence, want)
	}
	if r.dials != 1 || s.accepted.Load() != 1 {
		t.Fatalf("dials %d, server accepted %d; want exactly 1", r.dials, s.accepted.Load())
	}
}

// The owner's Mac: ecdh-sha2-nistp256 first, then the hybrid; the server
// supports both. One connection offering both in that order.
func TestVerifyClassicalFirstAgainstHybridServer(t *testing.T) {
	s := startServer(t, hybrid, classical)
	r := verifyWith(t, s, s.client(t, classical, hybrid), nil)
	if r.f.Status != finding.Unprotected || !strings.Contains(r.f.Evidence, "negotiated "+classical) || r.dials != 1 {
		t.Fatalf("dials %d, got %+v", r.dials, r.f)
	}
}

func TestVerifyClassicalOnlyServer(t *testing.T) {
	s := startServer(t, ssh.KeyExchangeCurve25519, classical)
	r := verifyWith(t, s, s.client(t, hybrid, classical), nil)
	if r.f.Status != finding.Unprotected || !strings.Contains(r.f.Evidence, "negotiated "+classical) {
		t.Fatalf("got %+v", r.f)
	}
}

// P = [sntrup761x25519-sha512], X = mlkem768x25519-sha256: the user's ssh
// may pick sntrup, which pqcheck never offered, so the result is unknown and
// the evidence names both.
func TestVerifySkippedBeforeHybridIsUnknown(t *testing.T) {
	s := startServer(t, hybrid)
	r := verifyWith(t, s, s.client(t, sntrup, hybrid), nil)
	if r.f.Status != finding.Unknown || !strings.Contains(r.f.Evidence, hybrid) || !strings.Contains(r.f.Evidence, sntrup) {
		t.Fatalf("got %+v", r.f)
	}
	if r.dials != 1 {
		t.Fatalf("dials = %d, want 1", r.dials)
	}
}

// X classical and every skipped name classical: firmly unprotected.
func TestVerifySkippedClassicalBeforeClassical(t *testing.T) {
	s := startServer(t, classical)
	r := verifyWith(t, s, s.client(t, "diffie-hellman-group18-sha512", classical), nil)
	if r.f.Status != finding.Unprotected {
		t.Fatalf("got %+v", r.f)
	}
}

// X classical, a skipped hybrid before it: unknown.
func TestVerifySkippedHybridBeforeClassical(t *testing.T) {
	s := startServer(t, classical)
	r := verifyWith(t, s, s.client(t, sntrup, classical), nil)
	if r.f.Status != finding.Unknown {
		t.Fatalf("got %+v", r.f)
	}
}

func TestVerifyNothingRunnableConnectsNowhere(t *testing.T) {
	s := startServer(t, hybrid)
	r := verifyWith(t, s, s.client(t, sntrup, "mlkem768nistp256-sha256"), nil)
	if r.f.Status != finding.Unknown || r.dials != 0 {
		t.Fatalf("dials %d, got %+v", r.dials, r.f)
	}
}

func TestVerifyNoCommonKex(t *testing.T) {
	s := startServer(t, ssh.KeyExchangeDH14SHA256)
	r := verifyWith(t, s, s.client(t, classical, hybrid), nil)
	if r.f.Status != finding.Unknown || !strings.Contains(r.f.Detail, "lists none") {
		t.Fatalf("got %+v", r.f)
	}
}

func TestVerifyHostNotInKnownHosts(t *testing.T) {
	s := startServer(t, hybrid, classical)
	other := startServer(t, hybrid)
	for name, files := range map[string][]string{
		"other host only": {knownHostsFile(t, other.line())},
		"no file":         {filepath.Join(t.TempDir(), "missing")},
	} {
		c := s.client(t, hybrid)
		c.UserKnownHosts = files
		r := verifyWith(t, s, c, nil)
		if r.f.Status != finding.Unknown || !strings.Contains(r.f.Evidence, "not checked") || !strings.Contains(r.f.Evidence, "negotiated "+hybrid) {
			t.Errorf("%s: got %+v", name, r.f)
		}
		// A classical result needs no identity: it is unprotected either way.
		c.Kex = []string{classical}
		if r := verifyWith(t, s, c, nil); r.f.Status != finding.Unprotected {
			t.Errorf("%s classical: got %+v", name, r.f)
		}
	}
}

func TestVerifyKnownHostsMismatch(t *testing.T) {
	s := startServer(t, hybrid, classical)
	impostor := newEd25519(t).PublicKey()
	c := s.client(t, hybrid)
	c.UserKnownHosts = []string{knownHostsFile(t, knownhosts.Line([]string{s.addr}, impostor))}
	r := verifyWith(t, s, c, nil)
	if r.f.Status != finding.Unknown || !strings.Contains(r.f.Evidence, "WARNING") {
		t.Fatalf("got %+v", r.f)
	}
	// Mismatch overrides a classical result too.
	c.Kex = []string{classical}
	if r := verifyWith(t, s, c, nil); r.f.Status != finding.Unknown {
		t.Fatalf("classical: got %+v", r.f)
	}
}

func TestVerifyKnownHostsRevoked(t *testing.T) {
	s := startServer(t, hybrid)
	c := s.client(t, hybrid)
	c.UserKnownHosts = []string{knownHostsFile(t, s.line(), "@revoked * "+strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.hostKey))))}
	r := verifyWith(t, s, c, nil)
	if r.f.Status != finding.Unknown || !strings.Contains(r.f.Evidence, "revoked") {
		t.Fatalf("got %+v", r.f)
	}
}

// known_hosts holds an RSA key only; the server offers ed25519. That is a
// missing type, not a mismatch.
func TestVerifyKnownHostsOtherTypeOnly(t *testing.T) {
	s := startServer(t, hybrid)
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	c := s.client(t, hybrid)
	c.UserKnownHosts = []string{knownHostsFile(t, knownhosts.Line([]string{s.addr}, pub))}
	r := verifyWith(t, s, c, nil)
	if r.f.Status != finding.Unknown || !strings.Contains(r.f.Evidence, "no ssh-ed25519 key in known_hosts (it has ssh-rsa)") {
		t.Fatalf("got %+v", r.f)
	}
}

func TestHostKeyOrderPutsKnownTypesFirst(t *testing.T) {
	got := hostKeyOrder([]string{"ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512", "sk-ssh-ed25519@openssh.com"}, []string{"ssh-rsa"}, true)
	want := []string{"rsa-sha2-512", "ssh-ed25519", "ecdsa-sha2-nistp256"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestVerifyHostKeyAlias(t *testing.T) {
	s := startServer(t, hybrid)
	c := s.client(t, hybrid)
	c.HostKeyAlias = "myalias"
	c.UserKnownHosts = []string{knownHostsFile(t, knownhosts.Line([]string{"myalias"}, s.hostKey))}
	if r := verifyWith(t, s, c, nil); r.f.Status != finding.Protected {
		t.Fatalf("got %+v", r.f)
	}
}

func TestVerifyClosedPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	host, port, _ := net.SplitHostPort(addr)
	var log bytes.Buffer
	f := Verifier{Log: &log, Timeout: 2 * time.Second}.VerifyClient(context.Background(), "x",
		Client{Hostname: host, Port: port, Kex: []string{hybrid}})
	if f.Status != finding.Unknown {
		t.Fatalf("got %+v", f)
	}
}

// The "connecting to" line must reach the log before the dial happens.
func TestVerifyPrintsBeforeDial(t *testing.T) {
	s := startServer(t, classical)
	var log bytes.Buffer
	dialled := false
	v := Verifier{Log: &log, Timeout: 5 * time.Second,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialled = true
			if !strings.Contains(log.String(), "connecting to "+addr+"\n") {
				t.Errorf("dial to %s before log line; log so far %q", addr, log.String())
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}}
	v.VerifyClient(context.Background(), "x", s.client(t, classical))
	if !dialled {
		t.Fatal("no dial")
	}
}

// The server's log names pqcheck.
func TestVerifyClientVersion(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- ""
			return
		}
		defer c.Close()
		line, _ := bufio.NewReader(c).ReadString('\n')
		got <- line
	}()
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	var log bytes.Buffer
	Verifier{Log: &log, Timeout: time.Second}.VerifyClient(context.Background(), "x", Client{Hostname: host, Port: port, Kex: []string{hybrid}})
	if line := <-got; line != clientVersion+"\r\n" {
		t.Fatalf("client sent %q", line)
	}
}

func TestVerifyWithoutSSHConnectsNowhere(t *testing.T) {
	old := lookSSH
	lookSSH = func() (string, error) { return "", errNoSSH }
	t.Cleanup(func() { lookSSH = old })
	var log bytes.Buffer
	v := Verifier{Log: &log, Dial: func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("dialled without a client order")
		return nil, nil
	}}
	if f := v.Verify(context.Background(), "github.com"); f.Status != finding.Unknown || f.HostIdentity == "" {
		t.Fatalf("got %+v", f)
	}
	if log.Len() != 0 {
		t.Fatalf("log = %q, want empty", log.String())
	}
}

func TestVerifyUsesSSHGHostPortAndKnownHosts(t *testing.T) {
	s := startServer(t, hybrid)
	host, port, _ := net.SplitHostPort(s.addr)
	kh := knownHostsFile(t, s.line())
	absent := filepath.Join(t.TempDir(), "x")
	fakeSSH(t, func(args ...string) (string, string, error) {
		if args[0] == "-V" {
			return "", "OpenSSH_test\n", nil
		}
		if args[len(args)-1] != "alias" {
			t.Errorf("ssh -G args = %q", args)
		}
		return "hostname " + host + "\nport " + port + "\nkexalgorithms " + hybrid +
			"\nuserknownhostsfile " + filepath.ToSlash(kh) + "\nglobalknownhostsfile " + filepath.ToSlash(absent) + "\n", "", nil
	})
	self, _ := os.Executable()
	opts := fakeOpts(t)
	var log bytes.Buffer
	f := Verifier{Log: &log, SSH: self, Options: opts, Timeout: 5 * time.Second}.Verify(context.Background(), "alias")
	if f.Status != finding.Protected || f.Version != "OpenSSH_test" || f.Client != self {
		t.Fatalf("got %+v", f)
	}
	lines := strings.Split(log.String(), "\n")
	if !strings.HasPrefix(lines[0], "reading the ssh configuration for alias with "+self) || lines[1] != "connecting to "+s.addr {
		t.Fatalf("log = %q", log.String())
	}
}

func TestVerifyRejectsOptionLikeHost(t *testing.T) {
	fakeSSH(t, func(...string) (string, string, error) {
		t.Fatal("ssh run with an option-like host")
		return "", "", nil
	})
	for _, h := range []string{"-oProxyCommand=x", "a b", ""} {
		if _, err := Resolve(context.Background(), "/fake/ssh", h, Options{skipPrescan: true}); err == nil {
			t.Fatalf("%q: no error", h)
		}
	}
}

func TestNegotiated(t *testing.T) {
	if got := negotiated([]string{"a", "b", "c"}, []string{"c", "b"}); got != "b" {
		t.Fatalf("got %q", got)
	}
}

// startCertServer offers a host certificate for principal 127.0.0.1 signed by ca.
func startCertServer(t *testing.T, ca ssh.Signer) *testServer {
	t.Helper()
	host := newEd25519(t)
	cert := &ssh.Certificate{Key: host.PublicKey(), CertType: ssh.HostCert, Serial: 1,
		ValidPrincipals: []string{"127.0.0.1"}, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewCertSigner(cert, host)
	if err != nil {
		t.Fatal(err)
	}
	s := &testServer{hostKey: cert}
	cfg := &ssh.ServerConfig{Config: ssh.Config{KeyExchanges: []string{hybrid}}, NoClientAuth: true,
		AuthLogCallback: func(ssh.ConnMetadata, string, error) { s.auths.Add(1) }}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.addr = ln.Addr().String()
	var wg sync.WaitGroup
	t.Cleanup(func() { ln.Close(); wg.Wait() })
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				if sc, _, _, err := ssh.NewServerConn(c, cfg); err == nil {
					sc.Close()
				}
			}()
		}
	}()
	return s
}

// A host certificate counts as a known_hosts match only when an
// @cert-authority line for this host names the signing CA; x/crypto's
// CertChecker then also checks the principal and validity.
func TestVerifyHostCertificate(t *testing.T) {
	ca, other := newEd25519(t), newEd25519(t)
	s := startCertServer(t, ca)
	host, port, _ := net.SplitHostPort(s.addr)
	certAlgos := []string{ssh.CertAlgoED25519v01, ssh.KeyAlgoED25519}
	caLine := func(k ssh.PublicKey) string {
		return "@cert-authority " + knownhosts.Normalize(s.addr) + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
	}
	for name, c := range map[string]struct {
		lines []string
		want  finding.Status
	}{
		"CA listed":  {[]string{caLine(ca.PublicKey())}, finding.Protected},
		"other CA":   {[]string{caLine(other.PublicKey())}, finding.Unknown},
		"no CA line": {[]string{"# empty"}, finding.Unknown},
	} {
		cl := Client{Hostname: host, Port: port, Kex: []string{hybrid}, HostKeys: certAlgos,
			UserKnownHosts: []string{knownHostsFile(t, c.lines...)}}
		r := verifyWith(t, s, cl, nil)
		if r.f.Status != c.want || !strings.Contains(r.f.Evidence, ssh.CertAlgoED25519v01) {
			t.Errorf("%s: got %+v", name, r.f)
		}
	}
}

// golang.org/x/crypto v0.59.0 knownhosts skips lines it cannot parse and
// fails only when a file has no valid line (knownhosts.go, Read).
func TestVerifyKnownHostsUnparsableLines(t *testing.T) {
	// x/crypto's knownhosts skips a line it cannot parse; pqcheck refuses
	// the file before connecting (docs/FACTS.md "known_hosts line
	// format").
	s := startServer(t, hybrid)
	bad := "badhost ssh-ed25519 not-base64!"
	for name, lines := range map[string][]string{
		"bad line next to a match": {bad, s.line()},
		"only bad lines":           {bad},
	} {
		c := s.client(t, hybrid)
		kh := knownHostsFile(t, lines...)
		c.UserKnownHosts = []string{kh}
		before := s.accepted.Load()
		r := verifyWith(t, s, c, nil)
		wantNoConnection(t, name, s, before, r)
		if want := fmt.Sprintf("%q line 1 has a key that is not canonical base64", kh); !strings.Contains(r.f.Evidence, want) {
			t.Errorf("%s: evidence %q does not say %s", name, r.f.Evidence, want)
		}
	}
}

func TestVerifyRequiredRSASize(t *testing.T) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	s := startServerWith(t, signer, hybrid)
	for size, want := range map[int]finding.Status{3072: finding.Unknown, 1024: finding.Protected, 0: finding.Protected} {
		c := s.client(t, hybrid)
		c.HostKeys = []string{ssh.KeyAlgoRSASHA512}
		c.RequiredRSASize = size
		r := verifyWith(t, s, c, nil)
		if r.f.Status != want {
			t.Errorf("requiredrsasize %d: got %+v", size, r.f)
		}
		if want == finding.Unknown && !strings.Contains(r.f.Evidence, "below RequiredRSASize 3072") {
			t.Errorf("requiredrsasize %d: evidence %q", size, r.f.Evidence)
		}
	}
}

func TestVerifyRevokedHostKeysSet(t *testing.T) {
	s := startServer(t, hybrid, classical)
	c := s.client(t, hybrid)
	c.RevokedHostKeys = "/etc/ssh/revoked_keys"
	r := verifyWith(t, s, c, nil)
	if r.f.Status != finding.Unknown || !strings.Contains(r.f.Evidence, "RevokedHostKeys is set; pqcheck does not read it") {
		t.Fatalf("hybrid: got %+v", r.f)
	}
	c.Kex = []string{classical}
	if r := verifyWith(t, s, c, nil); r.f.Status != finding.Unprotected {
		t.Fatalf("classical: got %+v", r.f)
	}
	c.Kex, c.RevokedHostKeys = []string{hybrid}, "none"
	if r := verifyWith(t, s, c, nil); r.f.Status != finding.Protected {
		t.Fatalf("none: got %+v", r.f)
	}
}

func TestVerifyCASignatureAlgorithms(t *testing.T) {
	ca := newEd25519(t)
	s := startCertServer(t, ca)
	host, port, _ := net.SplitHostPort(s.addr)
	kh := knownHostsFile(t, "@cert-authority "+knownhosts.Normalize(s.addr)+" "+strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ca.PublicKey()))))
	for name, c := range map[string]struct {
		list []string
		want finding.Status
	}{
		"listed":   {[]string{"ssh-ed25519", "rsa-sha2-512"}, finding.Protected},
		"unlisted": {[]string{"rsa-sha2-512", "ecdsa-sha2-nistp256"}, finding.Unknown},
		"absent":   {nil, finding.Protected},
	} {
		cl := Client{Hostname: host, Port: port, Kex: []string{hybrid}, HostKeys: []string{ssh.CertAlgoED25519v01},
			UserKnownHosts: []string{kh}, CASignatureAlgorithms: c.list}
		if r := verifyWith(t, s, cl, nil); r.f.Status != c.want {
			t.Errorf("%s: got %+v", name, r.f)
		}
	}
}

func TestParseGHostKeyRules(t *testing.T) {
	c := ParseG("revokedhostkeys none\nrequiredrsasize 1024\ncasignaturealgorithms ssh-ed25519,rsa-sha2-512\n")
	if c.RevokedHostKeys != "none" || c.RequiredRSASize != 1024 || strings.Join(c.CASignatureAlgorithms, ",") != "ssh-ed25519,rsa-sha2-512" {
		t.Fatalf("got %+v", c)
	}
}

// Item 9 of review 1: a client whose HostKeyAlgorithms lists only names
// x/crypto cannot run would otherwise be replaced by the x/crypto
// default, which the client would never offer. pqcheck connects nowhere.
func TestVerifyNoRunnableHostKeyConnectsNowhere(t *testing.T) {
	s := startServer(t, hybrid)
	c := s.client(t, hybrid)
	c.HostKeys = []string{"ssh-ed448", "sk-ssh-ed25519@openssh.com-cert-v01@openssh.com"}
	r := verifyWith(t, s, c, nil)
	if r.f.Status != finding.Unknown || r.dials != 0 || s.accepted.Load() != 0 || strings.Contains(r.log, "connecting to") {
		t.Fatalf("status %s, dials %d, server accepted %d, log %q; want unknown, no connection and no \"connecting to\" line",
			r.f.Status, r.dials, s.accepted.Load(), r.log)
	}
	if !strings.Contains(r.f.Detail, "HostKeyAlgorithms") || !strings.Contains(r.f.Detail, "ssh-ed448") || !strings.Contains(r.f.Detail, "connected nowhere") {
		t.Fatalf("detail %q", r.f.Detail)
	}
}
