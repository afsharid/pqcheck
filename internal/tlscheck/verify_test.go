package tlscheck

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/afsharid/pqcheck/internal/finding"
)

// testCA is a certificate authority made for one test run.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "pqcheck test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &testCA{cert: cert, key: key, pool: pool}
}

// leaf issues a server certificate for ips and names, valid from nb to na.
func (ca *testCA) leaf(t *testing.T, names []string, ips []net.IP, nb, na time.Time) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "pqcheck test server"},
		NotBefore:    nb,
		NotAfter:     na,
		DNSNames:     names,
		IPAddresses:  ips,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func (ca *testCA) good(t *testing.T) tls.Certificate {
	return ca.leaf(t, nil, []net.IP{net.IPv4(127, 0, 0, 1)}, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
}

// server is an in-process TLS server on 127.0.0.1.
type server struct {
	addr     string
	accepted atomic.Int32
	mu       sync.Mutex
	appBytes int   // application data read after the handshake
	readErr  error // error of that read
	wg       sync.WaitGroup
}

// startServer serves cfg; with cfg nil it accepts and closes at once.
func startServer(t *testing.T, cfg *tls.Config) *server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &server{addr: ln.Addr().String()}
	t.Cleanup(func() { ln.Close(); s.wg.Wait() })
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.accepted.Add(1)
			if cfg == nil {
				c.Close()
				continue
			}
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				tc := tls.Server(c, cfg)
				if tc.Handshake() != nil {
					return
				}
				buf := make([]byte, 64)
				n, err := tc.Read(buf)
				s.mu.Lock()
				s.appBytes, s.readErr = n, err
				s.mu.Unlock()
			}()
		}
	}()
	return s
}

func verifyWith(t *testing.T, ca *testCA, addr string) (finding.Finding, string) {
	t.Helper()
	var log bytes.Buffer
	v := Verifier{Log: &log, Timeout: 5 * time.Second}
	if ca != nil {
		v.roots = ca.pool
	}
	return v.Verify(context.Background(), addr), log.String()
}

func TestVerifyAgainstLocalServers(t *testing.T) {
	ca := newCA(t)
	cert := ca.good(t)
	cases := []struct {
		name    string
		cfg     *tls.Config
		status  finding.Status
		inEvid  string
		inScope bool
	}{
		{"default server", &tls.Config{Certificates: []tls.Certificate{cert}}, finding.Protected, "X25519MLKEM768 (0x11EC), TLS 1.3", true},
		{"classical-only server", &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: []tls.CurveID{tls.X25519}}, finding.Unprotected, "x25519 (0x001D), TLS 1.3", true},
		{"SecP256r1MLKEM768 only (HelloRetryRequest)", &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: []tls.CurveID{tls.SecP256r1MLKEM768}}, finding.Protected, "SecP256r1MLKEM768 (0x11EB), TLS 1.3", true},
		{"P-384 only (HelloRetryRequest)", &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: []tls.CurveID{tls.CurveP384}}, finding.Unprotected, "secp384r1 (0x0018), TLS 1.3", true},
		{"TLS 1.2 server", &tls.Config{Certificates: []tls.Certificate{cert}, MaxVersion: tls.VersionTLS12}, finding.Unprotected, "TLS 1.2", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := startServer(t, c.cfg)
			f, _ := verifyWith(t, ca, s.addr)
			if f.Status != c.status || !strings.Contains(f.Evidence, c.inEvid) {
				t.Fatalf("got %+v, want %s with evidence containing %q", f, c.status, c.inEvid)
			}
			if !strings.Contains(f.Evidence, "certificate verified for 127.0.0.1") {
				t.Errorf("evidence %q does not name the verified certificate", f.Evidence)
			}
			if !strings.Contains(f.Detail, "Go crypto/tls") || !strings.Contains(f.Detail, "not by your browser") {
				t.Errorf("detail %q does not state the scope", f.Detail)
			}
		})
	}
}

func TestCertificateFailuresAreUnknown(t *testing.T) {
	ca := newCA(t)
	other := newCA(t)
	now := time.Now()
	ip := []net.IP{net.IPv4(127, 0, 0, 1)}
	cases := []struct {
		name string
		cert tls.Certificate
	}{
		{"untrusted CA", other.leaf(t, nil, ip, now.Add(-time.Hour), now.Add(time.Hour))},
		{"wrong name", ca.leaf(t, []string{"other.example"}, nil, now.Add(-time.Hour), now.Add(time.Hour))},
		{"expired", ca.leaf(t, nil, ip, now.Add(-2*time.Hour), now.Add(-time.Hour))},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := startServer(t, &tls.Config{Certificates: []tls.Certificate{c.cert}})
			f, _ := verifyWith(t, ca, s.addr)
			if f.Status != finding.Unknown || f.Evidence != "" {
				t.Fatalf("got %+v, want unknown without evidence", f)
			}
			if !strings.Contains(f.Detail, "certificate could not be verified") || !strings.Contains(f.Detail, "no claim about its key exchange") {
				t.Errorf("detail %q", f.Detail)
			}
		})
	}
}

func TestConnectionFailuresAreUnknown(t *testing.T) {
	ca := newCA(t)
	t.Run("server closes during handshake", func(t *testing.T) {
		s := startServer(t, nil)
		f, _ := verifyWith(t, ca, s.addr)
		if f.Status != finding.Unknown || !strings.Contains(f.Detail, "large post-quantum ClientHello") {
			t.Fatalf("got %+v", f)
		}
	})
	t.Run("closed port", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		ln.Close()
		f, _ := verifyWith(t, ca, addr)
		if f.Status != finding.Unknown || !strings.Contains(f.Detail, "could not connect") {
			t.Fatalf("got %+v", f)
		}
	})
}

// logProbe checks, at the moment "connecting to" is written, that the
// server has not seen a connection yet.
type logProbe struct {
	s       *server
	buf     bytes.Buffer
	before  int32
	written bool
}

func (p *logProbe) Write(b []byte) (int, error) {
	if strings.HasPrefix(string(b), "connecting to ") && !p.written {
		p.before = p.s.accepted.Load()
		p.written = true
	}
	return p.buf.Write(b)
}

func TestOneConnectionAnnouncedFirstNoAppData(t *testing.T) {
	ca := newCA(t)
	s := startServer(t, &tls.Config{Certificates: []tls.Certificate{ca.good(t)}})
	p := &logProbe{s: s}
	f := Verifier{Log: p, Timeout: 5 * time.Second, roots: ca.pool}.Verify(context.Background(), s.addr)
	if f.Status != finding.Protected {
		t.Fatalf("got %+v", f)
	}
	if !p.written || p.before != 0 || p.buf.String() != "connecting to "+s.addr+"\n" {
		t.Fatalf("log %q, connections seen before it: %d", p.buf.String(), p.before)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		s.mu.Lock()
		done := s.readErr != nil
		n, err := s.appBytes, s.readErr
		s.mu.Unlock()
		if done {
			if n != 0 || !errors.Is(err, io.EOF) {
				t.Fatalf("server read %d application bytes, err %v; want 0 and EOF", n, err)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("server never finished its read")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := s.accepted.Load(); got != 1 {
		t.Fatalf("server accepted %d connections, want 1", got)
	}
}

// A ClientHello without hybrid groups (what GODEBUG=tlsmlkem=0 causes
// under Go 1.26) turns a classical result into unknown.
func TestClassicalWithoutOfferedHybridIsUnknown(t *testing.T) {
	ca := newCA(t)
	s := startServer(t, &tls.Config{Certificates: []tls.Certificate{ca.good(t)}})
	for _, curves := range [][]tls.CurveID{
		{tls.X25519, tls.CurveP256},
		{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}, // tlssecpmlkem=0 under Go 1.26
	} {
		srv := s
		if len(curves) == 3 {
			srv = startServer(t, &tls.Config{Certificates: []tls.Certificate{ca.good(t)}, CurvePreferences: []tls.CurveID{tls.SecP256r1MLKEM768, tls.X25519}})
		}
		v := Verifier{Log: io.Discard, Timeout: 5 * time.Second, roots: ca.pool, curves: curves}
		f := v.Verify(context.Background(), srv.addr)
		if f.Status != finding.Unknown || !strings.Contains(f.Detail, "lacked") {
			t.Errorf("curves %v: got %+v", curves, f)
		}
	}
}

// Under a real GODEBUG setting the result is protected (Go 1.27 honours the
// explicit list) or unknown (Go 1.26 drops the hybrids), never unprotected.
func TestGODEBUGNeverYieldsUnprotected(t *testing.T) {
	ca := newCA(t)
	all := offered()
	for _, env := range []string{"tlsmlkem=0", "tlssecpmlkem=0", "tlsmlkem=1,tlsmlkem=0"} {
		t.Run(env, func(t *testing.T) {
			t.Setenv("GODEBUG", env)
			s := startServer(t, &tls.Config{Certificates: []tls.Certificate{ca.good(t)}, CurvePreferences: all})
			f, _ := verifyWith(t, ca, s.addr)
			if f.Status == finding.Unprotected {
				t.Fatalf("got %+v", f)
			}
			if !strings.Contains(f.Detail, "GODEBUG sets") {
				t.Errorf("detail %q does not mention GODEBUG", f.Detail)
			}
			t.Logf("%s: %s, %s", env, f.Status, f.Evidence)
		})
	}
}

func TestGodebugNote(t *testing.T) {
	for env, want := range map[string]string{
		"":                          "",
		"tlsmlkem=1":                "",
		"tlsmlkem=0":                "tlsmlkem=0",
		"x=1, tlssecpmlkem=0":       "tlssecpmlkem=0",
		"tlsmlkem=0,tlsmlkem=1":     "",
		"tlsmlkem=0,tlssecpmlkem=0": "tlsmlkem=0, tlssecpmlkem=0",
	} {
		got := godebugNote(env)
		if (want == "") != (got == "") || !strings.Contains(got, want) {
			t.Errorf("%q: got %q, want it to name %q", env, got, want)
		}
	}
}

// No group outside the table's hybrids ever gives protected, whatever the
// version and whatever the ClientHello offered.
func TestJudgeNeverProtectedWithoutHybrid(t *testing.T) {
	everything := &hello{versions: []uint16{tls.VersionTLS13, tls.VersionTLS12}}
	for id := 0; id <= 0xFFFF; id++ {
		everything.groups = append(everything.groups, tls.CurveID(id))
	}
	hellos := []*hello{nil, {}, everything}
	for id := 0; id <= 0xFFFF; id++ {
		cid := tls.CurveID(id)
		for _, ver := range []uint16{tls.VersionTLS10, tls.VersionTLS12, tls.VersionTLS13} {
			for _, h := range hellos {
				st, _ := judge(ver, cid, h)
				if st == finding.Protected && (KindOf(cid) != Hybrid || ver != tls.VersionTLS13) {
					t.Fatalf("judge(%x, %v, %v) = protected", ver, cid, h)
				}
			}
		}
	}
}

func TestTableHasNoPureMLKEM(t *testing.T) {
	for _, g := range tlsGroupTable {
		if g.Source == "" || g.Name == "" {
			t.Errorf("row %v lacks a name or source", g)
		}
		switch uint16(g.ID) {
		case 0x0200, 0x0201, 0x0202:
			t.Errorf("pure ML-KEM %s is in the table", g.Name)
		}
	}
}

func TestParseTarget(t *testing.T) {
	good := map[string][2]string{
		"example.com":                {"example.com", "443"},
		"example.com:8443":           {"example.com", "8443"},
		"127.0.0.1":                  {"127.0.0.1", "443"},
		"[::1]:443":                  {"::1", "443"},
		"[::1]":                      {"::1", "443"},
		"::1":                        {"::1", "443"},
		"github.com.":                {"github.com.", "443"},
		"GITHUB.COM":                 {"GITHUB.COM", "443"},
		"xn--bcher-kva.example:8443": {"xn--bcher-kva.example", "8443"},
	}
	for in, want := range good {
		h, p, err := ParseTarget(in)
		if err != nil || h != want[0] || p != want[1] {
			t.Errorf("%q: got %q %q %v", in, h, p, err)
		}
	}
	for _, in := range []string{"", "-x", "--json", "https://example.com", "example.com/x", "a b", "a\tb", "a\x00b",
		"example.com:", "example.com:0", "example.com:65536", "example.com:https", "example.com:+443", ":443",
		"[example.com]:443", "::1:443x", "fe80::1:443:",
		"user@example.com", "example.com?x", "example.com#x", `example.com\x`, "bücher.example", "a..b", "-a.com",
		"a-.com", "a_b.com", "..", strings.Repeat("a", 64) + ".com"} {
		if _, _, err := ParseTarget(in); err == nil {
			t.Errorf("%q: accepted", in)
		}
	}
}

// U2 of round U: Verify writes the address to its log as it is. That is
// safe because ParseTarget passes only an IP address or an ASCII DNS name
// and a decimal port; this guard keeps it so.
func TestParseTargetPassesOnlyPrintableASCII(t *testing.T) {
	for _, in := range []string{"a\u202eb.example", "\u202e", "a.example:\u202e443", "[::1\u202e]:443",
		"a\x1b[31m.example", "\x1b]0;t\x07", "a.example\u200b", "a.example\u00a0", "\ufeffa.example"} {
		if _, _, err := ParseTarget(in); err == nil {
			t.Errorf("%q: accepted", in)
		}
	}
	for _, in := range []string{"example.com:8443", "[::ffff:1.2.3.4]:443", "1.2.3.4", "xn--bcher-kva.example."} {
		h, p, err := ParseTarget(in)
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		for _, r := range net.JoinHostPort(h, p) {
			if r < 0x21 || r > 0x7e {
				t.Errorf("%q: address holds %U", in, r)
			}
		}
	}
}

func TestParseClientHelloRejectsGarbage(t *testing.T) {
	for _, b := range [][]byte{nil, {1, 2, 3}, bytes.Repeat([]byte{0xff}, 100)} {
		if parseClientHello(b) != nil {
			t.Errorf("%x parsed", b)
		}
	}
}

// The ClientHello reader sees what crypto/tls actually wrote, also when the
// bytes arrive one at a time.
func TestHelloConnReadsOwnClientHello(t *testing.T) {
	cli, srv := net.Pipe()
	rec := &helloConn{Conn: cli}
	var wire bytes.Buffer
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1<<16)
		_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _ := srv.Read(buf)
		wire.Write(buf[:n])
		srv.Close()
	}()
	tc := tls.Client(rec, &tls.Config{ServerName: "example.com", CurvePreferences: offered()})
	_ = tc.Handshake()
	<-done
	h := rec.hello()
	if h == nil || !h.offersVersion(tls.VersionTLS13) {
		t.Fatalf("hello %+v", h)
	}
	for _, g := range tlsGroupTable {
		if !h.offersGroup(g.ID) {
			t.Errorf("ClientHello lacks %s: %v", g.Name, h.groups)
		}
	}
	byByte := &helloConn{}
	for _, b := range wire.Bytes() {
		byByte.observe([]byte{b})
	}
	if got := byByte.hello(); got == nil || len(got.groups) != len(h.groups) {
		t.Fatalf("byte-wise parse %+v, want %+v", got, h)
	}
}

// The hint on a dropped handshake is chosen by error number on every
// system, Windows numbering included; the status stays unknown either way.
func TestDroppedClassifiesByNumber(t *testing.T) {
	wrap := func(e error) error {
		return &net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("wsarecv", e)}
	}
	cases := []struct {
		name string
		err  error
		goos string
		want bool
	}{
		{"windows WSAECONNABORTED", wrap(syscall.Errno(10053)), "windows", true},
		{"windows WSAECONNRESET", wrap(syscall.Errno(10054)), "windows", true},
		{"windows WSAECONNREFUSED", wrap(syscall.Errno(10061)), "windows", false},
		{"windows 104 is not a reset there", wrap(syscall.Errno(104)), "windows", false},
		{"host ECONNRESET", wrap(syscall.ECONNRESET), runtime.GOOS, runtime.GOOS != "windows"},
		{"host ECONNABORTED", wrap(syscall.ECONNABORTED), runtime.GOOS, runtime.GOOS != "windows"},
		{"unix 10054 is no errno", wrap(syscall.Errno(10054)), "linux", false},
		{"EOF", fmt.Errorf("tls: %w", io.EOF), "windows", true},
		{"unexpected EOF", io.ErrUnexpectedEOF, "linux", true},
		{"deadline", context.DeadlineExceeded, "darwin", true},
		{"other", errors.New("tls: handshake failure"), "windows", false},
	}
	for _, c := range cases {
		if got := dropped(c.err, c.goos); got != c.want {
			t.Errorf("%s: dropped = %v, want %v", c.name, got, c.want)
		}
	}
	// Message text plays no part: a localized message with the number gives
	// the hint, the English text without it does not.
	if !dropped(wrap(syscall.Errno(10053)), "windows") ||
		dropped(errors.New("An established connection was aborted by the software in your host machine."), "windows") {
		t.Error("classification depends on message text")
	}
	if d := handshakeDetail("127.0.0.1:1", wrap(syscall.Errno(10053))); runtime.GOOS == "windows" && !strings.Contains(d, "large post-quantum ClientHello") {
		t.Errorf("detail %q", d)
	}
}

// TLS 1.2 is unprotected only when pqcheck observably offered TLS 1.3 and
// every hybrid group; otherwise the server may not have had the choice.
func TestTLS12NeedsFullOffer(t *testing.T) {
	h := &hello{versions: []uint16{tls.VersionTLS13, tls.VersionTLS12}, groups: []tls.CurveID{tls.X25519, tls.CurveP256}}
	st, why := judge(tls.VersionTLS12, tls.CurveP256, h)
	if st != finding.Unknown || !strings.Contains(why, "X25519MLKEM768") || !strings.Contains(why, "SecP384r1MLKEM1024") {
		t.Errorf("classical-only offer: %s %q", st, why)
	}
	full := &hello{versions: []uint16{tls.VersionTLS13, tls.VersionTLS12}, groups: offered()}
	if st, why := judge(tls.VersionTLS12, tls.CurveP256, full); st != finding.Unprotected {
		t.Errorf("full offer: %s %q", st, why)
	}
	no13 := &hello{versions: []uint16{tls.VersionTLS12}, groups: offered()}
	if st, why := judge(tls.VersionTLS12, tls.CurveP256, no13); st != finding.Unknown || !strings.Contains(why, "TLS 1.3") {
		t.Errorf("no TLS 1.3 offer: %s %q", st, why)
	}

	ca := newCA(t)
	s := startServer(t, &tls.Config{Certificates: []tls.Certificate{ca.good(t)}, MaxVersion: tls.VersionTLS12})
	v := Verifier{Log: io.Discard, Timeout: 5 * time.Second, roots: ca.pool, curves: []tls.CurveID{tls.X25519, tls.CurveP256}}
	f := v.Verify(context.Background(), s.addr)
	if f.Status != finding.Unknown || !strings.Contains(f.Evidence, "TLS 1.2") || !strings.Contains(f.Detail, "lacked X25519MLKEM768") {
		t.Errorf("TLS 1.2 server, classical-only offer: %+v", f)
	}
}
