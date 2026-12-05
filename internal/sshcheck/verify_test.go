package sshcheck

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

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

// client returns a configuration for this server.
func (s *testServer) client(t *testing.T, kex ...string) Client {
	host, port, _ := net.SplitHostPort(s.addr)
	return Client{Hostname: host, Port: port, Kex: kex}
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

// wantNoConnection fails the test unless r is an unknown finding made
// without a dial, without a connection the server accepted and without a
// "connecting to" log line.
func wantNoConnection(t *testing.T, what string, s *testServer, before int32, r run) {
	t.Helper()
	if r.f.Status != finding.Unknown || r.dials != 0 || s.accepted.Load() != before || strings.Contains(r.log, "connecting to") {
		t.Errorf("%s: status %s, dials %d, evidence %q, detail %q; want unknown and no connection",
			what, r.f.Status, r.dials, r.f.Evidence, r.f.Detail)
	}
}

// resolveRun runs Verify through Resolve: a fake ssh prints the server's
// hostname and port, kexalgorithms with the hybrid, then lines, and the
// config file ssh is given holds cfgText.
func resolveRun(t *testing.T, s *testServer, lines, cfgText string, skipPrescan bool) run {
	t.Helper()
	host, port, _ := net.SplitHostPort(s.addr)
	cfg := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(cfg, []byte(cfgText), 0o600); err != nil {
		t.Fatal(err)
	}
	fakeSSH(t, func(args ...string) (string, string, error) {
		if args[0] == "-V" {
			return "", "OpenSSH_test\n", nil
		}
		return "hostname " + host + "\nport " + port + "\nkexalgorithms " + hybrid + "\n" + lines, "", nil
	})
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	var r run
	v := Verifier{Log: &log, SSH: self, Timeout: 5 * time.Second,
		Options: Options{ConfigFile: cfg, skipPrescan: skipPrescan},
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			r.dials++
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}}
	r.f = v.Verify(context.Background(), "test-host")
	r.log = log.String()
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

func TestVerifyHybridNegotiatedIsProtected(t *testing.T) {
	s := startServer(t, hybrid, classical)
	r := verifyWith(t, s, s.client(t, hybrid, classical), nil)
	if r.f.Status != finding.Protected {
		t.Fatalf("got %+v", r.f)
	}
	if want := "negotiated " + hybrid; r.f.Evidence != want {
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

// Skipped means not sent: a name pqcheck decided it could run but
// golang.org/x/crypto/ssh dropped before KEXINIT went on the wire still
// leaves a path where ssh negotiates it. canRun claims every name runs,
// the library still drops sntrup (it has no kexAlgoMap entry), so the
// skipped list must come from the sent list, not from runnable.
func TestVerifySkippedMeansNotSent(t *testing.T) {
	s := startServer(t, hybrid)
	r := verifyWith(t, s, s.client(t, sntrup, hybrid), func(string) bool { return true })
	if r.f.Status != finding.Unknown || !strings.Contains(r.f.Evidence, sntrup) || !strings.Contains(r.f.Evidence, "negotiated "+hybrid) {
		t.Fatalf("got %+v", r.f)
	}
}

// Under GODEBUG=fips140=on golang.org/x/crypto/ssh registers no
// curve25519-sha256 in kexAlgoMap, so it never reaches the wire even when
// the client's order prefers it; the hybrid is negotiated instead. The
// static supported list still names it runnable, so binding "skipped" to
// runnable reports protected where ssh could not have run that name
// either: the finding must be unknown and name the dropped algorithm.
func TestVerifyFIPSDropsPreferredClassical(t *testing.T) {
	if os.Getenv("PQCHECK_FIPS_CHILD") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run", "^TestVerifyFIPSDropsPreferredClassical$")
		cmd.Env = append(os.Environ(), "PQCHECK_FIPS_CHILD=1", "GODEBUG=fips140=on")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("fips child: %v\n%s", err, out)
		}
		return
	}
	s := startServer(t, hybrid, ssh.KeyExchangeCurve25519)
	r := verifyWith(t, s, s.client(t, ssh.KeyExchangeCurve25519, hybrid), nil)
	if r.f.Status != finding.Unknown || !strings.Contains(r.f.Evidence, ssh.KeyExchangeCurve25519) {
		t.Fatalf("got %+v", r.f)
	}
}

// GSSAPIKeyExchange set to anything but "no" keeps a hybrid result
// unknown: ssh may then run a classical gss-* exchange pqcheck does not
// see.
func TestVerifyGSSAPIKeyExchangeIsUnknown(t *testing.T) {
	s := startServer(t, hybrid)
	c := s.client(t, hybrid)
	c.GSSAPIKeyExchange = "yes"
	r := verifyWith(t, s, c, nil)
	if r.f.Status != finding.Unknown || !strings.Contains(r.f.Evidence, "GSSAPIKeyExchange") || !strings.Contains(r.f.Evidence, "negotiated "+hybrid) {
		t.Fatalf("got %+v", r.f)
	}
	c.GSSAPIKeyExchange = "no"
	if r := verifyWith(t, s, c, nil); r.f.Status != finding.Protected {
		t.Fatalf("gssapikeyexchange no: got %+v", r.f)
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

func TestVerifyUsesSSHGHostAndPort(t *testing.T) {
	s := startServer(t, hybrid)
	host, port, _ := net.SplitHostPort(s.addr)
	fakeSSH(t, func(args ...string) (string, string, error) {
		if args[0] == "-V" {
			return "", "OpenSSH_test\n", nil
		}
		if args[len(args)-1] != "alias" {
			t.Errorf("ssh -G args = %q", args)
		}
		return "hostname " + host + "\nport " + port + "\nkexalgorithms " + hybrid + "\n", "", nil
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

// ParseG records the settings verify uses and ignores the rest.
func TestParseG(t *testing.T) {
	c := ParseG("hostkeyalgorithms ssh-ed25519,rsa-sha2-512\naddressfamily inet6\ngssapikeyexchange yes\nbindaddress 10.0.0.1\nbindinterface eth0\nuserknownhostsfile /x\nhostkeyalias a\nrequiredrsasize 1024\n")
	if strings.Join(c.HostKeys, ",") != "ssh-ed25519,rsa-sha2-512" || c.AddressFamily != "inet6" ||
		c.GSSAPIKeyExchange != "yes" || c.BindAddress != "10.0.0.1" || c.BindInterface != "eth0" {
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
