package sshcheck

import (
	"crypto/rand"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/afsharid/pqcheck/internal/finding"
)

// known_hosts files that real OpenSSH (9.2p1 and 10.0p2, reviewer's probe
// on 4de1f97) refuses for the host, and that pqcheck read with x/crypto's
// knownhosts and called protected. Each must be unknown before
// connecting, the evidence naming the file, the line and the reason. The
// guard files below must stay protected. knownhostsrealssh_test.go gives
// the same files to the real OpenSSH client.

// khCase is one known_hosts file.
type khCase struct {
	class, name string
	content     string      // the whole file
	line        int         // the line pqcheck must name; 0 for a file it uses
	host, alias string      // the host name and HostKeyAlias looked up
	cert        bool        // the certificate server
	srv         *testServer // when set, the server this case runs against
	revoked     bool        // ssh refuses the key as revoked; pqcheck must not say protected
}

// khFixture holds the two servers the cases refer to.
type khFixture struct {
	s, cs       *testServer
	port, cport string
	key, cakey  string // "type base64" of the host key and of the CA key
}

func newKHFixture(t *testing.T, kex ...string) khFixture {
	t.Helper()
	ca := newEd25519(t)
	fx := khFixture{s: startServer(t, kex...), cs: startCertServerFor(t, ca, kex, "localhost", "127.0.0.1", "t", "h.example.com")}
	_, fx.port, _ = net.SplitHostPort(fx.s.addr)
	_, fx.cport, _ = net.SplitHostPort(fx.cs.addr)
	fx.key = strings.TrimPrefix(knownhosts.Line([]string{"x"}, fx.s.hostKey), "x ")
	fx.cakey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ca.PublicKey())))
	return fx
}

// startCertServerFor offers a host certificate signed by ca for the given
// principals, with the given key exchanges, and counts connections and
// authentication requests.
func startCertServerFor(t *testing.T, ca ssh.Signer, kex []string, principals ...string) *testServer {
	t.Helper()
	host := newEd25519(t)
	cert := &ssh.Certificate{Key: host.PublicKey(), CertType: ssh.HostCert, Serial: 1,
		ValidPrincipals: principals, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewCertSigner(cert, host)
	if err != nil {
		t.Fatal(err)
	}
	s := &testServer{hostKey: cert}
	cfg := &ssh.ServerConfig{Config: ssh.Config{KeyExchanges: kex}, NoClientAuth: true,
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

// server returns the server and port of case c.
func (fx khFixture) server(c khCase) (*testServer, string) {
	if c.srv != nil {
		_, port, _ := net.SplitHostPort(c.srv.addr)
		return c.srv, port
	}
	if c.cert {
		return fx.cs, fx.cport
	}
	return fx.s, fx.port
}

// client is the configuration pqcheck verifies for case c, with the
// known_hosts file kh.
func (fx khFixture) client(c khCase, kh string) Client {
	_, port := fx.server(c)
	cl := Client{Hostname: c.host, Port: port, Kex: []string{hybrid}, UserKnownHosts: []string{kh}, HostKeyAlias: c.alias}
	if c.cert {
		cl.HostKeys = []string{ssh.CertAlgoED25519v01, ssh.KeyAlgoED25519}
	}
	return cl
}

// hashedName returns the hashed host field for name, and its salt and
// hash.
func hashedName(name string) (field, salt, hash string) {
	field = knownhosts.HashHostname(name)
	p := strings.Split(field, "|") // "", "1", salt, hash
	return field, p[2], p[3]
}

// setUnusedBit sets the lowest of the two unused bits of a 20-byte base64
// value (28 digits, one "="), which canonical base64 leaves zero.
func setUnusedBit(s string) string {
	const abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	i := strings.Index(s, "=") - 1
	return s[:i] + string(abc[strings.IndexByte(abc, s[i])|1]) + s[i+1:]
}

// refusedCases are files real ssh refuses for the host; pqcheck must name
// the line given.
func (fx khFixture) refusedCases() []khCase {
	var cs []khCase
	for _, group := range []func(*khCases){fx.k1Cases, fx.probeCases, fx.upperCRCases} {
		var g khCases
		group(&g)
		cs = append(cs, g...)
	}
	return cs
}

type khCases []khCase

func (cs *khCases) add(class, name, content string, line int) *khCase {
	*cs = append(*cs, khCase{class: class, name: name, content: content, line: line, host: "localhost"})
	return &(*cs)[len(*cs)-1]
}

func certCase(c *khCase, host, alias string) { c.cert, c.host, c.alias = true, host, alias }

// k1Cases: a "#" at the start of the host field after a marker, which
// pqcheck's upper-case check took for a comment (reviewer's K1).
func (fx khFixture) k1Cases(cs *khCases) {
	cp := fx.cport
	certCase(cs.add("K1", "#foo, upper-case negation, [*]:CP", "@cert-authority #foo,![LOCALHOST]:"+cp+",[*]:"+cp+" "+fx.cakey+"\n", 1), "localhost", "")
	certCase(cs.add("K1", "comment line, then #foo,!T,* with alias t", "# comment\n@cert-authority #foo,!T,* "+fx.cakey+"\n", 2), "127.0.0.1", "t")
	certCase(cs.add("K1", "TAB after the marker, #foo, upper-case negation", "@cert-authority\t#foo,![LOCALHOST]:"+cp+",[*]:"+cp+"\t"+fx.cakey+"\n", 1), "localhost", "")
}

// probeCases: the 28 files the reviewer's probe on 4de1f97 flagged, by
// class.
func (fx khFixture) probeCases(cs *khCases) {
	typ, blob, _ := strings.Cut(fx.key, " ")
	h := "[*]:" + fx.port
	ok := h + " " + fx.key + "\n"
	cp := fx.cport
	_, salt, hash := hashedName(knownhosts.Normalize(net.JoinHostPort("localhost", fx.port)))
	long := func(n int) string { return strings.Repeat("x", n) }
	add := cs.add
	cert := certCase

	// B1: a VT or FF byte in the key of a @revoked line; ssh still reads
	// the key and refuses it as revoked.
	for _, b := range []string{"\x0b", "\x0c"} {
		x := fmt.Sprintf("%#02x", b[0])
		add("B1", "revoked, "+x+" inside the key", ok+"@revoked * "+typ+" "+blob[:20]+b+blob[20:]+"\n", 2).revoked = true
		add("B1", "revoked, "+x+" at the end of the key", ok+"@revoked * "+typ+" "+blob+b+"\n", 2).revoked = true
		add("B1", "revoked, "+x+" before the key", ok+"@revoked * "+typ+" "+b+blob+"\n", 2).revoked = true
		add("B1", "revoked, "+x+" at the end of the key, then a comment", ok+"@revoked * "+typ+" "+blob+b+" c\n", 2).revoked = true
	}
	// B2: a CR in a hashed host field, which Go's base64 skips.
	add("B2", "hashed, CR inside the salt", "|1|"+salt[:5]+"\r"+salt[5:]+"|"+hash+" "+fx.key+"\n", 1)
	add("B2", "hashed, CR inside the hash", "|1|"+salt+"|"+hash[:5]+"\r"+hash[5:]+" "+fx.key+"\n", 1)
	add("B2", "hashed, CR at the end of the hash", "|1|"+salt+"|"+hash+"\r "+fx.key+"\n", 1)
	// B3: a TAB after @cert-authority, then a space (10.0p2 refuses).
	cert(add("B3", "@cert-authority, TAB then a space", "@cert-authority\t[127.0.0.1]:"+cp+" "+fx.cakey+"\n", 1), "127.0.0.1", "")
	// B4: a pattern of 1023 bytes or more makes ssh match nothing.
	add("B4", "second pattern 1023 bytes", h+","+long(1023)+" "+fx.key+"\n", 1)
	add("B4", "first pattern 1023 bytes", long(1023)+","+h+" "+fx.key+"\n", 1)
	add("B4", "second pattern 5000 bytes", h+","+long(5000)+" "+fx.key+"\n", 1)
	add("B4", "negated pattern 1023 bytes", h+",!"+long(1023)+" "+fx.key+"\n", 1)
	// M1: a port without brackets, or port 22 for an alias.
	add("M1", "host:port without brackets", "localhost:"+fx.port+" "+fx.key+"\n", 1)
	add("M1", "alias [name]:22", "[myalias]:22 "+fx.key+"\n", 1).alias = "myalias"
	add("M1", "alias name:22", "myalias:22 "+fx.key+"\n", 1).alias = "myalias"
	// M2: negations ssh matches and x/crypto does not.
	add("M2", "negation, trailing star on the full name", h+",![localhost*]:"+fx.port+" "+fx.key+"\n", 1)
	add("M2", "negation, two trailing stars", h+",![localhost**]:"+fx.port+" "+fx.key+"\n", 1)
	add("M2", "negation, bare star", h+",!* "+fx.key+"\n", 1)
	add("M2", "negation, star around the name", h+",!*localhost* "+fx.key+"\n", 1)
	add("M2", "negation, star port", h+",![localhost]:* "+fx.key+"\n", 1)
	add("M2", "negation, ? for the brackets", h+",!?localhost?:"+fx.port+" "+fx.key+"\n", 1)
	add("M2", "alias, negation name*", "*,!myalias* "+fx.key+"\n", 1).alias = "myalias"
	// M3: non-canonical base64 in a hashed host field.
	add("M3", "hashed, salt with a non-zero unused bit", "|1|"+setUnusedBit(salt)+"|"+hash+" "+fx.key+"\n", 1)
	add("M3", "hashed, hash with a non-zero unused bit", "|1|"+salt+"|"+setUnusedBit(hash)+" "+fx.key+"\n", 1)

}

// hkaCases: a looked-up name — the host name or HostKeyAlias — whose
// form OpenSSH reads literally but pqcheck must not look up, because it
// is not the form the two readers share: brackets, a trailing dot, a
// space, a wildcard, a percent, or a non-canonical IPv6 spelling. ssh
// refuses each against the file given. The "HKC" case ssh accepts — its
// glob lets a literal "*" name match a "*" pattern — and pqcheck pays
// with unknown.
func (fx khFixture) hkaCases() []khCase {
	var cs khCases
	cs.add("HKA", "alias [myalias], plain file", "myalias "+fx.key+"\n", 0).alias = "[myalias]"
	field, _, _ := hashedName("myalias")
	cs.add("HKA", "alias [myalias], hashed file", field+" "+fx.key+"\n", 0).alias = "[myalias]"
	cs.add("HKA", "alias [localhost]", "localhost "+fx.key+"\n", 0).alias = "[localhost]"
	cs.add("HKA", "alias [::1]", "::1 "+fx.key+"\n", 0).alias = "[::1]"
	cs.add("HKA", "alias myalias.", "myalias "+fx.key+"\n", 0).alias = "myalias."
	cs.add("HKA", "alias my alias", "myalias "+fx.key+"\n", 0).alias = "my alias"
	cs.add("HKA", "alias *", "myalias "+fx.key+"\n", 0).alias = "*"
	cs.add("HKA", "alias 0:0:0:0:0:0:0:1", "::1 "+fx.key+"\n", 0).alias = "0:0:0:0:0:0:0:1"
	cs.add("HKA", "alias my%alias", "myalias "+fx.key+"\n", 0).alias = "my%alias"
	cs.add("HKA", "alias fe80::1%lo0", "::1 "+fx.key+"\n", 0).alias = "fe80::1%lo0"
	cs.add("HKC", "alias *.example.com", "*.example.com "+fx.key+"\n", 0).alias = "*.example.com"
	return cs
}

// upperCRCases: an upper-case letter in a host field and a CR at the start
// of a line (rounds Y and Z), which pqcheck refused without evidence.
func (fx khFixture) upperCRCases(cs *khCases) {
	h := "[*]:" + fx.port
	ok := h + " " + fx.key + "\n"
	add := cs.add
	add("U", "upper-case negation", "# A Comment\n\n"+ok+h+",![LocalHost]:"+fx.port+" "+fx.key+"\n", 4)
	add("U", "upper case after a marker", "# A Comment\n\n"+ok+"@revoked [Localhost]:"+fx.port+" "+fx.key+"\n", 4)
	add("CR", "CR then #, upper-case negation", "# comment\n\r#,![LocalHost]:"+fx.port+",[*]:"+fx.port+" "+fx.key+"\n", 2)
	add("CR", "space, CR then #, upper-case negation", "# comment\n \r#,![LocalHost]:"+fx.port+",[*]:"+fx.port+" "+fx.key+"\n", 2)
	add("CR", "CR then |1|, upper-case negation", "# comment\n\r|1|x,![LocalHost]:"+fx.port+",[*]:"+fx.port+" "+fx.key+"\n", 2)
}

// guardCases are files real ssh and pqcheck both read: each must stay
// protected, except the @revoked one, which both refuse.
func (fx khFixture) guardCases() []khCase {
	p := fx.port
	hashed, _, _ := hashedName(knownhosts.Normalize(net.JoinHostPort("localhost", p)))
	var cs []khCase
	add := func(name, content string) *khCase {
		cs = append(cs, khCase{class: "guard", name: name, content: content, host: "localhost"})
		return &cs[len(cs)-1]
	}
	add("host key (alias)", "h.example.com "+fx.key+"\n").alias = "h.example.com"
	add("host,ip key (alias)", "h.example.com,127.0.0.1 "+fx.key+"\n").alias = "h.example.com"
	add("[host]:port key", "[localhost]:"+p+" "+fx.key+"\n")
	add("[host]:port,[ip]:port key", "[localhost]:"+p+",[127.0.0.1]:"+p+" "+fx.key+"\n")
	add("hashed, as ssh-keygen -H writes it", hashed+" "+fx.key+"\n")
	add("comment, blank line, comment after the key", "# known hosts\n\n[localhost]:"+p+" "+fx.key+" user@example\n")
	add("wildcard [*]:port", "[*]:"+p+" "+fx.key+"\n")
	add("wildcard ? in the name", "[local?ost]:"+p+" "+fx.key+"\n")
	add("wildcard *.example.com (alias)", "*.example.com "+fx.key+"\n").alias = "h.example.com"
	add("no newline at the end", "[localhost]:"+p+" "+fx.key)
	add("CRLF line ends, as Win32-OpenSSH writes them", "# comment\r\n[localhost]:"+p+" "+fx.key+"\r\n")
	// Looked-up names in the accepted form: an upper-case host name and
	// HostKeyAlias are looked up lowercased, and a bare canonical IPv6
	// address is looked up literally.
	add("upper-case alias, lower-case file", "myalias "+fx.key+"\n").alias = "MYALIAS"
	add("upper-case host name", "[localhost]:"+p+" "+fx.key+"\n").host = "LOCALHOST"
	add("IPv6 alias", "::1 "+fx.key+"\n").alias = "::1"
	c := add("@cert-authority *.example.com (alias)", "@cert-authority *.example.com "+fx.cakey+"\n")
	c.cert, c.host, c.alias = true, "127.0.0.1", "h.example.com"
	c = add("@cert-authority [127.0.0.1]:port", "@cert-authority [127.0.0.1]:"+fx.cport+" "+fx.cakey+"\n")
	c.cert, c.host = true, "127.0.0.1"
	add("@revoked refuses a known key", "[localhost]:"+p+" "+fx.key+"\n@revoked * "+fx.key+"\n").revoked = true
	return cs
}

// writeCase writes c to a new file named known_hosts.
func writeCase(t *testing.T, c khCase) string {
	t.Helper()
	kh := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(kh, []byte(c.content), 0o600); err != nil {
		t.Fatal(err)
	}
	return kh
}

func TestVerifyKnownHostsFormatRefused(t *testing.T) {
	fx := newKHFixture(t, hybrid)
	for _, c := range fx.refusedCases() {
		name := c.class + " " + c.name
		kh := writeCase(t, c)
		s, _ := fx.server(c)
		before := s.accepted.Load()
		r := caseRun(t, s, fx.client(c, kh))
		wantNoConnection(t, name, s, before, r)
		want := fmt.Sprintf("%q line %d ", kh, c.line)
		if i := strings.Index(r.f.Evidence, want); i < 0 || len(strings.TrimSpace(r.f.Evidence[i+len(want):])) == 0 {
			t.Errorf("%s: evidence %q does not name %s and a reason", name, r.f.Evidence, strings.TrimSpace(want))
		}
		if !strings.HasSuffix(r.f.Detail, "; it connected nowhere") || r.f.Absent {
			t.Errorf("%s: detail %q, absent %v; want a reason ending in \"; it connected nowhere\" and not absent", name, r.f.Detail, r.f.Absent)
		}
	}
}

func TestVerifyKnownHostsFormatGuards(t *testing.T) {
	fx := newKHFixture(t, hybrid)
	for _, c := range fx.guardCases() {
		name := c.class + " " + c.name
		s, _ := fx.server(c)
		r := caseRun(t, s, fx.client(c, writeCase(t, c)))
		switch {
		case c.revoked && r.f.Status == finding.Protected:
			t.Errorf("%s: protected; the key is revoked", name)
		case !c.revoked && (r.f.Status != finding.Protected || r.dials != 1):
			t.Errorf("%s: status %s, dials %d, evidence %q, detail %q; want protected and one connection",
				name, r.f.Status, r.dials, r.f.Evidence, r.f.Detail)
		}
	}
}
