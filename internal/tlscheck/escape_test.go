package tlscheck

import (
	"bytes"
	"crypto/tls"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/afsharid/pqcheck/internal/finding"
	"github.com/afsharid/pqcheck/internal/report"
)

// A certificate name is bytes from the network. The x509 error that names
// it reaches the detail line; the text output shows ESC as \x1b, never raw.
func TestVerifyTLSTextEscapesCertificateName(t *testing.T) {
	ca := newCA(t)
	now := time.Now()
	const evil = "evil\x1b[2J.example"
	cert := ca.leaf(t, []string{evil}, nil, now.Add(-time.Hour), now.Add(time.Hour))
	s := startServer(t, &tls.Config{Certificates: []tls.Certificate{cert}})
	_, port, _ := net.SplitHostPort(s.addr)
	f, _ := verifyWith(t, ca, net.JoinHostPort("localhost", port))
	if f.Status != finding.Unknown || !strings.Contains(f.Detail, evil) {
		t.Fatalf("got %+v; want unknown with the certificate name in the detail", f)
	}
	var b bytes.Buffer
	if err := report.Render(&b, []finding.Finding{f}, report.Text); err != nil {
		t.Fatal(err)
	}
	if out := b.String(); strings.ContainsRune(out, 0x1b) || !strings.Contains(out, `evil\x1b[2J.example`) {
		t.Errorf("text output %q: want no raw ESC and the visible escape \\x1b", out)
	}
	b.Reset()
	if err := report.Render(&b, []finding.Finding{f}, report.JSON); err != nil {
		t.Fatal(err)
	}
	if bytes.ContainsRune(b.Bytes(), 0x1b) {
		t.Errorf("raw ESC in JSON output %q", b.String())
	}
}
