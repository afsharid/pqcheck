package sshcheck

import (
	"net"
	"strings"
	"testing"

	"github.com/afsharid/pqcheck/internal/finding"
)

const (
	notCheckedDetail = "was not checked against known_hosts"
	limitedDetail    = "the host key matches known_hosts, but with this setting known_hosts alone does not show what ssh accepts"
)

// E2 of round Z. With a setting from hostKeyMatchLimits, the key matched
// known_hosts and the result is unknown: the detail says so, and does not
// say the identity was not checked.
func TestVerifyHostKeyLimitDetail(t *testing.T) {
	s := startServer(t, hybrid)
	host, port, _ := net.SplitHostPort(s.addr)
	kh := knownHostsFile(t, s.line())
	for _, line := range []string{
		"gssapikeyexchange yes\n",
		"bindaddress 127.0.0.1\n",
		"bindinterface lo0\n",
	} {
		c := ParseG("hostname " + host + "\nport " + port + "\nkexalgorithms " + hybrid + "\n" + line + "userknownhostsfile " + kh + "\n")
		r := verifyWith(t, s, c, nil)
		if r.f.Status != finding.Unknown || strings.Contains(r.f.Detail, notCheckedDetail) || !strings.Contains(r.f.Detail, limitedDetail) {
			t.Errorf("%q: status %s, detail %q; want unknown saying %q", line, r.f.Status, r.f.Detail, limitedDetail)
		}
	}
}

// Guard: with no known_hosts entry for the server the detail is the old one.
func TestVerifyHostKeyNoEntryDetail(t *testing.T) {
	s := startServer(t, hybrid)
	host, port, _ := net.SplitHostPort(s.addr)
	kh := knownHostsFile(t, "# no entry")
	c := ParseG("hostname " + host + "\nport " + port + "\nkexalgorithms " + hybrid + "\nuserknownhostsfile " + kh + "\n")
	r := verifyWith(t, s, c, nil)
	if r.f.Status != finding.Unknown || !strings.Contains(r.f.Detail, "the hybrid exchange completed, but the peer identity "+notCheckedDetail) {
		t.Errorf("status %s, detail %q; want unknown saying the identity %s", r.f.Status, r.f.Detail, notCheckedDetail)
	}
}
