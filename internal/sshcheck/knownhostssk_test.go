package sshcheck

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/afsharid/pqcheck/internal/finding"
)

// Security-key (sk-) types and non-canonical key encodings in known_hosts
// (docs/FACTS.md "known_hosts line format", "Key types pqcheck reads").
// x/crypto offers no sk host key algorithm in a handshake, so a sk line can
// only be a CA or a revoked key to pqcheck, and there OpenSSH and x/crypto
// read the key's application string differently: OpenSSH stops at a NUL,
// x/crypto keeps it.

// skCASigner signs as a FIDO security key holding an ed25519 key does:
// over sha256(application) || flags || counter || sha256(data)
// (PROTOCOL.u2f). skSigner in hostkeyorder_test.go does not sign.
type skCASigner struct {
	pub  ssh.PublicKey
	priv ed25519.PrivateKey
	app  string
}

func (s skCASigner) PublicKey() ssh.PublicKey { return s.pub }

func (s skCASigner) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	const flags, counter = 0x01, 1
	app, msg := sha256.Sum256([]byte(s.app)), sha256.Sum256(data)
	blob := append(append([]byte{}, app[:]...), flags)
	blob = binary.BigEndian.AppendUint32(blob, counter)
	blob = append(blob, msg[:]...)
	rest := binary.BigEndian.AppendUint32([]byte{flags}, counter)
	return &ssh.Signature{Format: ssh.KeyAlgoSKED25519, Blob: ed25519.Sign(s.priv, blob), Rest: rest}, nil
}

// newSKCA returns a sk-ssh-ed25519 signer for application app.
func newSKCA(t *testing.T, app string) skCASigner {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wire := ssh.Marshal(struct {
		Name string
		Key  []byte
		App  string
	}{ssh.KeyAlgoSKED25519, pub, app})
	k, err := ssh.ParsePublicKey(wire)
	if err != nil {
		t.Fatal(err)
	}
	return skCASigner{pub: k, priv: priv, app: app}
}

// skECDSAKey returns "type base64" of a new sk-ecdsa-sha2-nistp256 key.
func skECDSAKey(t *testing.T) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := k.PublicKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	wire := ssh.Marshal(struct {
		Name, Curve string
		Key         []byte
		App         string
	}{ssh.KeyAlgoSKECDSA256, "nistp256", pt.Bytes(), "ssh:"})
	return ssh.KeyAlgoSKECDSA256 + " " + base64.StdEncoding.EncodeToString(wire)
}

// authorizedKey returns "type base64" of k.
func authorizedKey(k ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

// skCAFixture is fx with its certificate server replaced by one whose host
// certificate is signed by a sk CA for application app; it returns that
// CA as "type base64".
func skCAFixture(t *testing.T, fx khFixture, app string, kex ...string) (khFixture, string) {
	t.Helper()
	ca := newSKCA(t, app)
	fx.cs = startCertServerFor(t, ca, kex, "localhost", "127.0.0.1")
	_, fx.cport, _ = net.SplitHostPort(fx.cs.addr)
	return fx, authorizedKey(ca.PublicKey())
}

// rsaWire encodes an ssh-rsa public key with pad extra zero bytes in front
// of the exponent and of the modulus mpints. pad 0 is the canonical
// encoding (RFC 4251 section 5).
func rsaWire(k *rsa.PublicKey, pad int) []byte {
	var w []byte
	str := func(b []byte) { w = append(binary.BigEndian.AppendUint32(w, uint32(len(b))), b...) }
	str([]byte(ssh.KeyAlgoRSA))
	for _, n := range []*big.Int{big.NewInt(int64(k.E)), k.N} {
		b := n.Bytes()
		if b[0]&0x80 != 0 {
			b = append([]byte{0}, b...)
		}
		str(append(make([]byte, pad), b...))
	}
	return w
}

// quoteLine is how the evidence names line n of file kh.
func quoteLine(kh string, n int) string { return fmt.Sprintf("%q line %d ", kh, n) }

// khOfferable reports whether some host key algorithm pqcheck can offer in
// a handshake has the plain key type typ.
func khOfferable(typ string) bool {
	for _, a := range append(ssh.SupportedAlgorithms().HostKeys, ssh.InsecureAlgorithms().HostKeys...) {
		if offerable(a) && plainKeyType(a) == typ {
			return true
		}
	}
	return false
}

// TestKnownHostsKeyTypesOfferable: no key type pqcheck cannot offer in a
// handshake stays in the accepted list (docs/FACTS.md "Key types pqcheck
// reads"). Adding sk-ssh-ed25519 back to khKeyTypes breaks this test.
func TestKnownHostsKeyTypesOfferable(t *testing.T) {
	for _, typ := range khKeyTypes {
		if !khOfferable(typ) {
			t.Errorf("khKeyTypes holds %q, which no host key algorithm pqcheck offers has", typ)
		}
	}
	for _, typ := range []string{ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256, ssh.KeyAlgoDSA} {
		if khOfferable(typ) {
			t.Errorf("%q counts as offerable; the check above proves nothing", typ)
		}
	}
}

// wantUnknownBeforeConnect runs case c and wants unknown with no connection,
// the evidence naming the file, line c.line and a reason.
func wantUnknownBeforeConnect(t *testing.T, fx khFixture, c khCase) {
	t.Helper()
	name := c.class + " " + c.name
	kh := writeCase(t, c)
	s, _ := fx.server(c)
	before := s.accepted.Load()
	r := caseRun(t, s, fx.client(c, kh))
	wantNoConnection(t, name, s, before, r)
	want := quoteLine(kh, c.line)
	if i := strings.Index(r.f.Evidence, want); i < 0 || len(strings.TrimSpace(r.f.Evidence[i+len(want):])) == 0 {
		t.Errorf("%s: evidence %q does not name %s and a reason", name, r.f.Evidence, strings.TrimSpace(want))
	}
	if !strings.HasSuffix(r.f.Detail, "; it connected nowhere") || r.f.Absent {
		t.Errorf("%s: detail %q, absent %v; want a reason ending in \"; it connected nowhere\" and not absent", name, r.f.Detail, r.f.Absent)
	}
}

// skCases: a sk key as a plain line, a CA or a revoked key; the sk CA with
// a NUL in its application ("ssh:\x00x"), which real OpenSSH refuses
// ("invalid certificate signing key") and x/crypto accepts; and the same CA
// with application "ssh:", which both accept (cost class: pqcheck says
// unknown where ssh connects). fxNUL and fxSSH are skCAFixture results.
func skCases(t *testing.T, fx, fxNUL, fxSSH khFixture, nulCA, sshCA string) (cs khCases, nul, ctl khCase) {
	t.Helper()
	ok := "[*]:" + fx.port + " " + fx.key + "\n"
	skEd := authorizedKey(newSKCA(t, "ssh:").PublicKey())
	skEC := skECDSAKey(t)
	for _, k := range []string{skEd, skEC} {
		typ, _, _ := strings.Cut(k, " ")
		cs.add("SK", "plain "+typ+" line for another host", ok+"other.example "+k+"\n", 2)
		cs.add("SK", "@cert-authority "+typ+" for another host", ok+"@cert-authority *.example.com "+k+"\n", 2)
		cs.add("SK", "@revoked "+typ, ok+"@revoked * "+k+"\n", 2)
		certCase(cs.add("SK", "@cert-authority "+typ+" before the host's CA", "@cert-authority *.example.com "+k+"\n@cert-authority [127.0.0.1]:"+fx.cport+" "+fx.cakey+"\n", 1), "127.0.0.1", "")
	}
	nul = khCase{class: "SK", name: `sk CA, application "ssh:\x00x"`, line: 1,
		content: "@cert-authority [127.0.0.1]:" + fxNUL.cport + " " + nulCA + "\n"}
	certCase(&nul, "127.0.0.1", "")
	ctl = khCase{class: "SK", name: `sk CA, application "ssh:" (ssh accepts; pqcheck unknown)`, line: 1,
		content: "@cert-authority [127.0.0.1]:" + fxSSH.cport + " " + sshCA + "\n"}
	certCase(&ctl, "127.0.0.1", "")
	return cs, nul, ctl
}

// TestVerifyKnownHostsSKIsUnknown: a known_hosts file with a sk key on any
// line is unknown before connecting. Before, the sk CA with a NUL in its
// application made pqcheck say protected where ssh refuses the host.
func TestVerifyKnownHostsSKIsUnknown(t *testing.T) {
	fx := newKHFixture(t, hybrid)
	fxNUL, nulCA := skCAFixture(t, fx, "ssh:\x00x", hybrid)
	fxSSH, sshCA := skCAFixture(t, fx, "ssh:", hybrid)
	cs, nul, ctl := skCases(t, fx, fxNUL, fxSSH, nulCA, sshCA)
	for _, c := range cs {
		wantUnknownBeforeConnect(t, fx, c)
	}
	wantUnknownBeforeConnect(t, fxNUL, nul)
	wantUnknownBeforeConnect(t, fxSSH, ctl)
}

// rsaFixture is a server with an RSA host key and that key, canonical and
// with a zero byte in front of each mpint.
func rsaFixture(t *testing.T) (s *testServer, port, canonical, padded string) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	s = startServerWith(t, signer, hybrid)
	_, port, _ = net.SplitHostPort(s.addr)
	canonical = authorizedKey(signer.PublicKey())
	if got := ssh.KeyAlgoRSA + " " + base64.StdEncoding.EncodeToString(rsaWire(&k.PublicKey, 0)); got != canonical {
		t.Fatalf("rsaWire(0) = %q, want %q", got, canonical)
	}
	padded = ssh.KeyAlgoRSA + " " + base64.StdEncoding.EncodeToString(rsaWire(&k.PublicKey, 1))
	if _, err := ssh.ParsePublicKey(rsaWire(&k.PublicKey, 1)); err != nil {
		t.Fatalf("x/crypto no longer parses the padded key (%v); the case tests nothing", err)
	}
	return s, port, canonical, padded
}

// TestVerifyKnownHostsKeyEncoding: a key whose base64 decodes to a blob
// that x/crypto parses but does not re-encode byte for byte (here an RSA
// key with a leading zero byte in its mpints, which OpenSSH and x/crypto
// both accept) is unknown before connecting: pqcheck reads only the
// encoding both write. Canonical keys of every accepted type stay
// protected.
func TestVerifyKnownHostsKeyEncoding(t *testing.T) {
	s, port, canonical, padded := rsaFixture(t)
	rsaClient := func(kh string) Client {
		return Client{Hostname: "localhost", Port: port, Kex: []string{hybrid}, UserKnownHosts: []string{kh}}
	}
	for _, content := range []string{
		"[*]:" + port + " " + padded + "\n",
		"[*]:" + port + " " + canonical + "\nother.example " + padded + "\n",
	} {
		kh := writeCase(t, khCase{content: content})
		before := s.accepted.Load()
		r := caseRun(t, s, rsaClient(kh))
		wantNoConnection(t, "RSA key with zero-padded mpints", s, before, r)
		if !strings.Contains(r.f.Evidence, quoteLine(kh, strings.Count(content, "\n"))) {
			t.Errorf("evidence %q does not name the padded line", r.f.Evidence)
		}
	}

	r := caseRun(t, s, rsaClient(writeCase(t, khCase{content: "[*]:" + port + " " + canonical + "\n"})))
	if r.f.Status != finding.Protected || r.dials != 1 {
		t.Errorf("canonical RSA host key: status %s, dials %d, detail %q; want protected", r.f.Status, r.dials, r.f.Detail)
	}

	fx := newKHFixture(t, hybrid)
	others := []string{canonical, authorizedKey(newEd25519(t).PublicKey())}
	for _, c := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		k, err := ecdsa.GenerateKey(c, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pub, err := ssh.NewPublicKey(&k.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		others = append(others, authorizedKey(pub))
	}
	for _, k := range others {
		c := khCase{content: "[*]:" + fx.port + " " + fx.key + "\nother.example " + k + "\n", host: "localhost"}
		r := caseRun(t, fx.s, fx.client(c, writeCase(t, c)))
		if r.f.Status != finding.Protected || r.dials != 1 {
			t.Errorf("canonical %s line: status %s, dials %d, evidence %q, detail %q; want protected",
				strings.Fields(k)[0], r.f.Status, r.dials, r.f.Evidence, r.f.Detail)
		}
	}
}
