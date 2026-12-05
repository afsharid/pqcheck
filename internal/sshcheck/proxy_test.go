package sshcheck

import (
	"net"
	"testing"

	"github.com/afsharid/pqcheck/internal/finding"
)

// A proxyjump or proxycommand line routes the connection through a program
// pqcheck cannot run, so the negotiated exchange is unobservable: the
// finding is unknown and nothing is contacted. The value is taken as
// `ssh -G` prints it, so only a real "none" means no proxy; a whitespace-
// only value is not "none" and stops the run just the same. The first
// line wins, so "none" followed by a set line still sets a proxy.
func TestVerifyClientProxySetConnectsNowhere(t *testing.T) {
	for _, lines := range []string{
		"proxyjump bastion\n",
		"proxycommand ssh -W %h:%p b\n",
		"proxycommand    \n",
		"proxycommand none\nproxyjump bastion\n",
		"proxyjump none\nproxycommand ssh -W %h:%p b\n",
	} {
		s := startServer(t, hybrid)
		host, port, _ := net.SplitHostPort(s.addr)
		g := "hostname " + host + "\nport " + port + "\nkexalgorithms " + hybrid + "\n" + lines
		c := ParseG(g)
		if c.Proxy == "" {
			t.Fatalf("ParseG(%q) recorded no proxy", lines)
		}
		r := verifyWith(t, s, c, nil)
		wantNoConnection(t, g, s, 0, r)
		if r.f.Status != finding.Unknown {
			t.Errorf("%q: status %s, want unknown", lines, r.f.Status)
		}
	}
}

// Verify connects nowhere either when the resolved config sets a proxy.
func TestVerifyProxySetConnectsNowhere(t *testing.T) {
	s := startServer(t, hybrid)
	r := resolveRun(t, s, "proxyjump bastion\n", "", false)
	wantNoConnection(t, "proxyjump bastion", s, 0, r)
}

// "proxyjump none" or "proxycommand none" alone sets no proxy, so pqcheck
// still connects. The two together are refused as a repeated key:
// dump_client_config prints only one of them.
func TestVerifyClientProxyNoneConnects(t *testing.T) {
	for _, lines := range []string{
		"proxyjump none\n",
		"proxycommand none\n",
	} {
		s := startServer(t, hybrid)
		host, port, _ := net.SplitHostPort(s.addr)
		g := "hostname " + host + "\nport " + port + "\nkexalgorithms " + hybrid + "\n" + lines
		c := ParseG(g)
		if c.Proxy != "" {
			t.Fatalf("ParseG(%q) recorded proxy %q", lines, c.Proxy)
		}
		r := verifyWith(t, s, c, nil)
		if r.dials == 0 {
			t.Errorf("%q: pqcheck did not connect", lines)
		}
	}
}
