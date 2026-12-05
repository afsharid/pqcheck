package sshcheck

import (
	"net"
	"testing"

	"github.com/afsharid/pqcheck/internal/finding"
)

// A bindaddress or bindinterface line makes ssh connect from a local
// address pqcheck does not use, so the negotiated exchange is
// unobservable: the finding is unknown and nothing is contacted. "none"
// alone sets no binding, so pqcheck still connects.
func TestVerifyClientBindConnectsNowhere(t *testing.T) {
	for _, lines := range []string{
		"bindaddress 10.0.0.1\n",
		"bindinterface lo0\n",
	} {
		s := startServer(t, hybrid)
		host, port, _ := net.SplitHostPort(s.addr)
		g := "hostname " + host + "\nport " + port + "\nkexalgorithms " + hybrid + "\n" + lines
		r := verifyWith(t, s, ParseG(g), nil)
		wantNoConnection(t, g, s, 0, r)
		if r.f.Status != finding.Unknown {
			t.Errorf("%q: status %s, want unknown", lines, r.f.Status)
		}
	}
}

func TestVerifyClientBindNoneConnects(t *testing.T) {
	s := startServer(t, hybrid)
	host, port, _ := net.SplitHostPort(s.addr)
	g := "hostname " + host + "\nport " + port + "\nkexalgorithms " + hybrid + "\nbindaddress none\nbindinterface none\n"
	r := verifyWith(t, s, ParseG(g), nil)
	if r.dials == 0 {
		t.Errorf("pqcheck did not connect")
	}
}
