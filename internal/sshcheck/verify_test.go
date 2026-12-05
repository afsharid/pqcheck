package sshcheck

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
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
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return startServerLn(t, ln, signers, kex...)
}

// startServerLn runs the server on the listener ln, so a test can pick
// the network and address (tcp6 for IPv6).
func startServerLn(t *testing.T, ln net.Listener, signers []ssh.Signer, kex ...string) *testServer {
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
	return verifyDial(t, s, c, canRun, func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	})
}

// verifyDial is verifyWith with a dialer of the test's own. The server is
// kept for the auth counter and the accepted-connection checks.
func verifyDial(t *testing.T, s *testServer, c Client, canRun func(string) bool,
	dial func(ctx context.Context, network, addr string) (net.Conn, error)) run {
	t.Helper()
	var log bytes.Buffer
	var r run
	v := Verifier{Log: &log, Timeout: 5 * time.Second, canRun: canRun,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			r.dials++
			return dial(ctx, network, addr)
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
	if want := "negotiated " + hybrid + "; connected to " + s.addr; r.f.Evidence != want {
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
	if !strings.Contains(r.f.Evidence, "connected to "+s.addr) {
		t.Fatalf("evidence %q does not name the connected address %s", r.f.Evidence, s.addr)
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

// A connection was made: the evidence names the remote address it went to,
// as ip:port, read off the connection — not off the host name pqcheck was
// asked about. A finding made without a dial names no address.
func TestVerifyEvidenceNamesConnectedIPAndPort(t *testing.T) {
	wantAddr := func(t *testing.T, what string, r run, s *testServer) {
		t.Helper()
		if !strings.Contains(r.f.Evidence, "connected to "+s.addr) {
			t.Errorf("%s: evidence %q does not name the connected address %s", what, r.f.Evidence, s.addr)
		}
	}
	t.Run("protected", func(t *testing.T) {
		s := startServer(t, hybrid)
		r := verifyWith(t, s, s.client(t, hybrid), nil)
		if r.f.Status != finding.Protected {
			t.Fatalf("got %+v", r.f)
		}
		wantAddr(t, "protected", r, s)
	})
	t.Run("unprotected", func(t *testing.T) {
		s := startServer(t, classical)
		r := verifyWith(t, s, s.client(t, classical), nil)
		if r.f.Status != finding.Unprotected {
			t.Fatalf("got %+v", r.f)
		}
		wantAddr(t, "unprotected", r, s)
	})
	t.Run("control path unknown", func(t *testing.T) {
		s := startServer(t, hybrid)
		c := s.client(t, hybrid)
		c.ControlPath = "/tmp/cm"
		r := verifyWith(t, s, c, nil)
		if r.f.Status != finding.Unknown {
			t.Fatalf("got %+v", r.f)
		}
		wantAddr(t, "control path", r, s)
	})
	t.Run("skipped unknown", func(t *testing.T) {
		s := startServer(t, hybrid)
		r := verifyWith(t, s, s.client(t, sntrup, hybrid), nil)
		if r.f.Status != finding.Unknown {
			t.Fatalf("got %+v", r.f)
		}
		wantAddr(t, "skipped", r, s)
	})
	// The dial succeeded, then the key exchange found no common name: the
	// connection still happened, and the evidence still says where it went.
	t.Run("no common key exchange", func(t *testing.T) {
		s := startServer(t, ssh.KeyExchangeDH14SHA256)
		r := verifyWith(t, s, s.client(t, classical, hybrid), nil)
		if r.f.Status != finding.Unknown {
			t.Fatalf("got %+v", r.f)
		}
		wantAddr(t, "no common kex", r, s)
	})
	t.Run("ipv6", func(t *testing.T) {
		ln, err := net.Listen("tcp6", "[::1]:0")
		if err != nil {
			t.Skipf("no IPv6 loopback: %v", err)
		}
		s := startServerLn(t, ln, []ssh.Signer{newEd25519(t)}, hybrid)
		host, port, _ := net.SplitHostPort(s.addr)
		r := verifyWith(t, s, Client{Hostname: host, Port: port, Kex: []string{hybrid}}, nil)
		if r.f.Status != finding.Protected {
			t.Fatalf("got %+v", r.f)
		}
		wantAddr(t, "ipv6", r, s)
	})
	// The evidence names the connection's remote address, not the dial
	// argument: a conn whose RemoteAddr reports another address must be
	// believed.
	t.Run("evidence follows RemoteAddr", func(t *testing.T) {
		s := startServer(t, hybrid)
		c := s.client(t, hybrid)
		r := verifyDial(t, s, c, nil, func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return &remoteConn{Conn: conn, remote: addrString("[2001:db8::1]:22")}, nil
		})
		if r.f.Status != finding.Protected || !strings.Contains(r.f.Evidence, "connected to [2001:db8::1]:22") {
			t.Fatalf("got %+v", r.f)
		}
	})
	// A Windows IPv6 zone is the interface's FriendlyName and can hold
	// spaces and parentheses; it still names where the connection went.
	t.Run("windows friendly-name zone is protected", func(t *testing.T) {
		s := startServer(t, hybrid)
		c := s.client(t, hybrid)
		for _, remote := range []string{"[fe80::1%Ethernet 2]:22", "[fe80::1%vEthernet (Default Switch)]:22"} {
			t.Run(remote, func(t *testing.T) {
				r := verifyDial(t, s, c, nil, func(ctx context.Context, network, addr string) (net.Conn, error) {
					conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
					if err != nil {
						return nil, err
					}
					return &remoteConn{Conn: conn, remote: addrString(remote)}, nil
				})
				if r.f.Status != finding.Protected || !strings.Contains(r.f.Evidence, "connected to "+remote) {
					t.Fatalf("got %+v", r.f)
				}
			})
		}
	})
	// Before any connection a finding cannot name an address.
	t.Run("no connection means no address", func(t *testing.T) {
		s := startServer(t, hybrid)
		proxy := s.client(t, hybrid)
		proxy.Proxy = "proxycommand ssh -W %h:%p bastion"
		bind := s.client(t, hybrid)
		bind.BindAddress = "10.0.0.1"
		for _, tc := range []struct {
			name string
			c    Client
		}{
			{"proxy command", proxy},
			{"bind address", bind},
			{"bad host name", Client{Hostname: "a..b", Port: "22", Kex: []string{hybrid}}},
			{"bad port", Client{Hostname: "127.0.0.1", Port: "0x16", Kex: []string{hybrid}}},
			{"nothing runnable", s.client(t, sntrup, "mlkem768nistp256-sha256")},
		} {
			r := verifyWith(t, s, tc.c, nil)
			if r.dials != 0 || strings.Contains(r.f.Evidence, "connected to ") {
				t.Errorf("%s: dials %d, evidence %q; want no connection and no address", tc.name, r.dials, r.f.Evidence)
			}
		}
	})
	// A conn that cannot say where it went leaves the finding unknown:
	// without an observed ip:port nothing may claim protected or
	// unprotected.
	t.Run("unreadable remote address is unknown", func(t *testing.T) {
		s := startServer(t, hybrid)
		c := s.client(t, hybrid)
		r := verifyDial(t, s, c, nil, func(context.Context, string, string) (net.Conn, error) {
			a, b := net.Pipe()
			t.Cleanup(func() { b.Close() })
			return a, nil
		})
		if r.f.Status != finding.Unknown {
			t.Fatalf("got %+v", r.f)
		}
		// A remote address that names no specific socket — an
		// unspecified IP, a non-canonical form or a non-canonical
		// port — cannot name the connection's endpoint either.
		for _, remote := range []string{
			"0.0.0.0:22", "[::]:22", "[::%lo0]:22", "[::ffff:0.0.0.0]:22",
			"[127.0.0.1]:22", "[2001:0db8::0001]:22",
			"127.0.0.1:0", "127.0.0.1:022", "127.0.0.1:ssh", "127.0.0.1:65536",
			"[fe80::1%lo0\x1b]:22", "[fe80::1%lo0\u202e]:22",
		} {
			t.Run(remote, func(t *testing.T) {
				r := verifyDial(t, s, c, nil, func(ctx context.Context, network, addr string) (net.Conn, error) {
					conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
					if err != nil {
						return nil, err
					}
					return &remoteConn{Conn: conn, remote: addrString(remote)}, nil
				})
				if r.f.Status != finding.Unknown {
					t.Fatalf("got %+v", r.f)
				}
			})
		}
	})
}

// addrString is a net.Addr built from a string, for remoteConn.
type addrString string

func (a addrString) Network() string { return "tcp" }
func (a addrString) String() string  { return string(a) }

// remoteConn reports remote as its RemoteAddr, whatever the dial was.
type remoteConn struct {
	net.Conn
	remote net.Addr
}

func (c *remoteConn) RemoteAddr() net.Addr { return c.remote }

// A host name that is not an IP address was resolved with pqcheck's own
// resolver, and ssh — which uses the system resolver — may reach another
// address. The detail says so on every post-connection status; an IP
// address as the host name carries no such note.
func TestVerifyNonIPHostNameDetailNotesResolver(t *testing.T) {
	wantNote := func(t *testing.T, what string, r run) {
		t.Helper()
		for _, s := range []string{"pqcheck's resolver", "ssh may reach another address"} {
			if !strings.Contains(r.f.Detail, s) {
				t.Errorf("%s: detail %q lacks %q", what, r.f.Detail, s)
			}
		}
	}
	wantNoNote := func(t *testing.T, what string, r run) {
		t.Helper()
		if strings.Contains(r.f.Detail, "pqcheck's resolver") || strings.Contains(r.f.Detail, "ssh may reach another address") {
			t.Errorf("%s: detail %q names the resolver for an IP host name", what, r.f.Detail)
		}
	}
	// dialNamed maps the DNS names below, in every port, onto the real
	// test server on 127.0.0.1 — standing in for a resolver's answer.
	dialNamed := func(ctx context.Context, network, addr string) (net.Conn, error) {
		h, p, err := net.SplitHostPort(addr)
		if err != nil || (h != "server.example.com" && h != "server.example.com.") {
			return nil, fmt.Errorf("unexpected dial to %q", addr)
		}
		return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", p))
	}
	named := func(s *testServer, name string, kex ...string) Client {
		c := s.client(t, kex...)
		c.Hostname = name
		return c
	}
	t.Run("hybrid stays protected", func(t *testing.T) {
		s := startServer(t, hybrid)
		r := verifyDial(t, s, named(s, "server.example.com", hybrid), nil, dialNamed)
		if r.f.Status != finding.Protected {
			t.Fatalf("got %+v", r.f)
		}
		if !strings.Contains(r.f.Evidence, "connected to "+s.addr) || strings.Contains(r.f.Evidence, "server.example.com") {
			t.Errorf("evidence %q must name the connected address, not the host name", r.f.Evidence)
		}
		wantNote(t, "hybrid", r)
	})
	t.Run("classical stays unprotected", func(t *testing.T) {
		s := startServer(t, classical)
		r := verifyDial(t, s, named(s, "server.example.com", classical), nil, dialNamed)
		if r.f.Status != finding.Unprotected {
			t.Fatalf("got %+v", r.f)
		}
		if !strings.Contains(r.f.Evidence, "connected to "+s.addr) {
			t.Errorf("evidence %q does not name the connected address %s", r.f.Evidence, s.addr)
		}
		wantNote(t, "classical", r)
	})
	t.Run("unknown after connect still notes", func(t *testing.T) {
		s := startServer(t, hybrid)
		c := named(s, "server.example.com", hybrid)
		c.ControlPath = "/tmp/cm"
		r := verifyDial(t, s, c, nil, dialNamed)
		if r.f.Status != finding.Unknown {
			t.Fatalf("got %+v", r.f)
		}
		if !strings.Contains(r.f.Evidence, "connected to "+s.addr) {
			t.Errorf("evidence %q does not name the connected address %s", r.f.Evidence, s.addr)
		}
		wantNote(t, "control path unknown", r)
	})
	t.Run("no common kex still notes", func(t *testing.T) {
		s := startServer(t, ssh.KeyExchangeDH14SHA256)
		r := verifyDial(t, s, named(s, "server.example.com", classical, hybrid), nil, dialNamed)
		if r.f.Status != finding.Unknown {
			t.Fatalf("got %+v", r.f)
		}
		wantNote(t, "no common kex", r)
	})
	t.Run("trailing-dot name still notes", func(t *testing.T) {
		s := startServer(t, hybrid)
		r := verifyDial(t, s, named(s, "server.example.com.", hybrid), nil, dialNamed)
		if r.f.Status != finding.Protected {
			t.Fatalf("got %+v", r.f)
		}
		wantNote(t, "trailing dot", r)
	})
	// A literal IP host name was never resolved; no note.
	t.Run("ipv4 name carries no note", func(t *testing.T) {
		s := startServer(t, hybrid)
		r := verifyWith(t, s, s.client(t, hybrid), nil)
		if r.f.Status != finding.Protected {
			t.Fatalf("got %+v", r.f)
		}
		wantNoNote(t, "ipv4", r)
	})
	t.Run("ipv6 name carries no note", func(t *testing.T) {
		ln, err := net.Listen("tcp6", "[::1]:0")
		if err != nil {
			t.Skipf("no IPv6 loopback: %v", err)
		}
		s := startServerLn(t, ln, []ssh.Signer{newEd25519(t)}, hybrid)
		host, port, _ := net.SplitHostPort(s.addr)
		r := verifyWith(t, s, Client{Hostname: host, Port: port, Kex: []string{hybrid}}, nil)
		if r.f.Status != finding.Protected {
			t.Fatalf("got %+v", r.f)
		}
		wantNoNote(t, "ipv6", r)
	})
	t.Run("zoned ipv6 name carries no note", func(t *testing.T) {
		s := startServer(t, hybrid)
		_, port, _ := net.SplitHostPort(s.addr)
		r := verifyDial(t, s, Client{Hostname: "fe80::1%lo0", Port: port, Kex: []string{hybrid}}, nil,
			func(ctx context.Context, network, addr string) (net.Conn, error) {
				conn, err := (&net.Dialer{}).DialContext(ctx, network, s.addr)
				if err != nil {
					return nil, err
				}
				return &remoteConn{Conn: conn, remote: addrString("[fe80::1%lo0]:" + port)}, nil
			})
		if r.f.Status != finding.Protected {
			t.Fatalf("got %+v", r.f)
		}
		wantNoNote(t, "zoned ipv6", r)
	})
	// Once a dial happened the detail reports it, so the resolver note
	// applies to every branch after it — even one that cannot name the
	// remote address.
	t.Run("unreadable remote address still notes", func(t *testing.T) {
		s := startServer(t, hybrid)
		r := verifyDial(t, s, named(s, "server.example.com", hybrid), nil,
			func(context.Context, string, string) (net.Conn, error) {
				a, b := net.Pipe()
				t.Cleanup(func() { b.Close() })
				return a, nil
			})
		if r.f.Status != finding.Unknown {
			t.Fatalf("got %+v", r.f)
		}
		if !strings.HasSuffix(r.f.Detail, "; one connection, no authentication was attempted") {
			t.Errorf("detail %q lacks the one-connection tail", r.f.Detail)
		}
		wantNote(t, "unreadable remote", r)
	})
	// A handshake that fails after the dial still saw a resolved name.
	t.Run("handshake failure still notes", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				conn.Close()
			}
		}()
		lnAddr := ln.Addr().String()
		_, port, _ := net.SplitHostPort(lnAddr)
		s := startServer(t, hybrid)
		c := Client{Hostname: "server.example.com", Port: port, Kex: []string{hybrid}}
		r := verifyDial(t, s, c, nil, dialNamed)
		if r.f.Status != finding.Unknown {
			t.Fatalf("got %+v", r.f)
		}
		if !strings.Contains(r.f.Evidence, "connected to "+lnAddr) {
			t.Errorf("evidence %q lacks the connected address %s", r.f.Evidence, lnAddr)
		}
		wantNote(t, "handshake failure", r)
	})
	// Before the dial nothing was resolved: a proxy command and a failed
	// dial report no resolver note.
	t.Run("pre-dial and dial failure carry no note", func(t *testing.T) {
		s := startServer(t, hybrid)
		c := named(s, "server.example.com", hybrid)
		c.Proxy = "proxycommand ssh -W %h:%p bastion"
		r := verifyDial(t, s, c, nil, dialNamed)
		if r.dials != 0 {
			t.Fatalf("proxy command dialed %d times", r.dials)
		}
		wantNoNote(t, "proxy command", r)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		_, port, _ := net.SplitHostPort(ln.Addr().String())
		ln.Close()
		c = named(s, "server.example.com", hybrid)
		c.Port = port
		r = verifyDial(t, s, c, nil, dialNamed)
		if r.dials != 1 {
			t.Fatalf("closed-port dial ran %d times", r.dials)
		}
		wantNoNote(t, "closed port", r)
	})
}
