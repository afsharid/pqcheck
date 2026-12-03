package sshcheck

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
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

func startServer(t *testing.T, kex ...string) *testServer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	s := &testServer{hostKey: signer.PublicKey()}
	cfg := &ssh.ServerConfig{
		Config: ssh.Config{KeyExchanges: kex},
		AuthLogCallback: func(ssh.ConnMetadata, string, error) {
			s.auths.Add(1)
		},
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
			return nil, nil
		},
	}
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

func (s *testServer) client(kex ...string) Client {
	host, port, _ := net.SplitHostPort(s.addr)
	return Client{Hostname: host, Port: port, Kex: kex}
}

func verifyAgainst(t *testing.T, s *testServer, kex ...string) (finding.Finding, string) {
	t.Helper()
	var log bytes.Buffer
	v := Verifier{Log: &log, Timeout: 5 * time.Second}
	f := v.VerifyClient(context.Background(), "test-host", s.client(kex...))
	if s.auths.Load() != 0 {
		t.Errorf("server saw %d authentication requests, want 0", s.auths.Load())
	}
	if f.Status == finding.Protected && f.Evidence == "" {
		t.Error("protected finding carries no evidence")
	}
	return f, log.String()
}

const (
	hybrid    = ssh.KeyExchangeMLKEM768X25519
	classical = ssh.KeyExchangeECDHP256
)

func TestVerifyClassicalOnlyServer(t *testing.T) {
	s := startServer(t, ssh.KeyExchangeCurve25519, classical)
	f, _ := verifyAgainst(t, s, hybrid, classical)
	if f.Status != finding.Unprotected || !strings.Contains(f.Evidence, "negotiated "+classical) {
		t.Fatalf("got %+v", f)
	}
}

func TestVerifyHybridFirst(t *testing.T) {
	s := startServer(t, hybrid, classical)
	f, _ := verifyAgainst(t, s, hybrid, classical)
	if f.Status != finding.Protected {
		t.Fatalf("got %+v", f)
	}
	want := "negotiated " + hybrid + "; host key ssh-ed25519 " + ssh.FingerprintSHA256(s.hostKey)
	if f.Evidence != want {
		t.Fatalf("evidence = %q, want %q", f.Evidence, want)
	}
}

// The owner's Mac: ecdh-sha2-nistp256 first, then the hybrid.
func TestVerifyClassicalFirstAgainstHybridServer(t *testing.T) {
	s := startServer(t, hybrid, classical)
	f, _ := verifyAgainst(t, s, classical, hybrid, "sntrup761x25519-sha512")
	if f.Status != finding.Unprotected || !strings.Contains(f.Evidence, "negotiated "+classical) {
		t.Fatalf("got %+v", f)
	}
}

// sntrup761 first: x/crypto cannot run it and the server's list is
// unknown, so a completed hybrid behind it must not become protected
// unless the server's list rules sntrup out.
func TestVerifyUnrunnableFirst(t *testing.T) {
	s := startServer(t, hybrid, classical, probeKex)
	f, _ := verifyAgainst(t, s, "sntrup761x25519-sha512", hybrid)
	if f.Status != finding.Unknown {
		t.Fatalf("got %+v", f)
	}
}

// With the server's list readable through the probe, sntrup is ruled out
// and the observed hybrid stands.
func TestVerifyUnrunnableFirstServerListKnown(t *testing.T) {
	s := startServer(t, hybrid, classical)
	f, log := verifyAgainst(t, s, "sntrup761x25519-sha512", hybrid)
	if f.Status != finding.Protected {
		t.Fatalf("got %+v\nlog:\n%s", f, log)
	}
}

// The server lists a hybrid pqcheck cannot run (simulated by marking
// mlkem768x25519-sha256 unrunnable). A rejection reveals the list, the
// hybrid is the computed match, and a computed hybrid is never protected.
func TestVerifyComputedHybridIsUnknown(t *testing.T) {
	s := startServer(t, hybrid, ssh.KeyExchangeCurve25519)
	var log bytes.Buffer
	v := Verifier{Log: &log, Timeout: 5 * time.Second, canRun: func(n string) bool { return n != hybrid && runnable(n) }}
	f := v.VerifyClient(context.Background(), "h", s.client(classical, hybrid, ssh.KeyExchangeCurve25519))
	if f.Status != finding.Unknown || !strings.Contains(f.Evidence, "computed") || !strings.Contains(f.Detail, "ssh -v") {
		t.Fatalf("got %+v", f)
	}
}

// Same server list, but the computed match is classical: a firm unprotected.
func TestVerifyComputedClassicalIsUnprotected(t *testing.T) {
	s := startServer(t, ssh.KeyExchangeDH16SHA512, hybrid)
	var log bytes.Buffer
	v := Verifier{Log: &log, Timeout: 5 * time.Second, canRun: func(n string) bool { return n != ssh.KeyExchangeDH16SHA512 && runnable(n) }}
	f := v.VerifyClient(context.Background(), "h", s.client(classical, ssh.KeyExchangeDH16SHA512, hybrid))
	if f.Status != finding.Unprotected {
		t.Fatalf("got %+v", f)
	}
}

// The server lacks curve25519-sha256 but has the libssh alias, which
// x/crypto adds on its own; the walk must continue to the hybrid.
func TestVerifyLibsshAliasDoesNotStopWalk(t *testing.T) {
	s := startServer(t, libsshCurve25519, hybrid)
	f, log := verifyAgainst(t, s, ssh.KeyExchangeCurve25519, hybrid)
	if f.Status != finding.Protected {
		t.Fatalf("got %+v\nlog:\n%s", f, log)
	}
}

func TestVerifyNoCommonKex(t *testing.T) {
	s := startServer(t, ssh.KeyExchangeDH14SHA256)
	f, _ := verifyAgainst(t, s, classical, hybrid)
	if f.Status != finding.Unknown || !strings.Contains(f.Detail, "lists no key exchange") {
		t.Fatalf("got %+v", f)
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
	dials := 0
	v := Verifier{Log: &log, Timeout: 5 * time.Second,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dials++
			want := "connecting to " + addr + " "
			if strings.Count(log.String(), want) != dials {
				t.Errorf("dial %d to %s before log line; log so far %q", dials, addr, log.String())
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}}
	v.VerifyClient(context.Background(), "x", s.client(classical))
	if dials == 0 {
		t.Fatal("no dial")
	}
}

func TestVerifyWithoutSSHConnectsNowhere(t *testing.T) {
	fakeSSH(t, func(...string) (string, string, error) { return "", "", errNoSSH })
	var log bytes.Buffer
	v := Verifier{Log: &log, Dial: func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("dialled without a client order")
		return nil, nil
	}}
	if f := v.Verify(context.Background(), "github.com"); f.Status != finding.Unknown {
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
		return "hostname " + host + "\nport " + port + "\nkexalgorithms " + hybrid + "\nproxyjump bastion\n", "", nil
	})
	var log bytes.Buffer
	f := Verifier{Log: &log, Timeout: 5 * time.Second}.Verify(context.Background(), "alias")
	if f.Status != finding.Protected || f.Version != "OpenSSH_test" || !strings.Contains(f.Detail, "proxyjump bastion") {
		t.Fatalf("got %+v", f)
	}
	if !strings.HasPrefix(log.String(), "connecting to "+s.addr+" ") {
		t.Fatalf("log = %q", log.String())
	}
}

func TestVerifyRejectsOptionLikeHost(t *testing.T) {
	fakeSSH(t, func(...string) (string, string, error) {
		t.Fatal("ssh run with an option-like host")
		return "", "", nil
	})
	if _, err := Resolve(context.Background(), "-oProxyCommand=x"); err == nil {
		t.Fatal("no error")
	}
}
