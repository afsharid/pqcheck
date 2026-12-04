package sshcheck

import (
	"net"
	"strings"
	"testing"

	"github.com/afsharid/pqcheck/internal/finding"
)

// Y4 of round Y. With one of these set, ssh may look at host keys from a
// source pqcheck does not read, or connect from another address than
// pqcheck does: a known_hosts match is not enough for protected
// (docs/FACTS.md "Host key sources pqcheck does not read").
func TestVerifyUnreadHostKeySettings(t *testing.T) {
	s := startServer(t, hybrid, classical)
	host, port, _ := net.SplitHostPort(s.addr)
	kh := knownHostsFile(t, s.line())
	client := func(kex, line string) Client {
		return ParseG("hostname " + host + "\nport " + port + "\nkexalgorithms " + kex + "\n" + line + "userknownhostsfile " + kh + "\n")
	}
	for _, line := range []string{
		"gssapikeyexchange yes\n",
		"checkhostip yes\n",
		"bindaddress 127.0.0.1\n",
		"bindinterface lo0\n",
	} {
		key := strings.Fields(line)[0]
		r := verifyWith(t, s, client(hybrid, line), nil)
		if r.f.Status != finding.Unknown || r.dials != 1 || !strings.Contains(strings.ToLower(r.f.Evidence), key) {
			t.Errorf("%q: status %s, dials %d, evidence %q; want unknown naming the setting", line, r.f.Status, r.dials, r.f.Evidence)
		}
		if r := verifyWith(t, s, client(classical, line), nil); r.f.Status != finding.Unprotected {
			t.Errorf("%q, classical: status %s, evidence %q; want unprotected", line, r.f.Status, r.f.Evidence)
		}
	}
	for _, line := range []string{
		"",
		"gssapikeyexchange no\n",
		"checkhostip no\n",
		"bindaddress none\n",
		"bindinterface none\n",
	} {
		if r := verifyWith(t, s, client(hybrid, line), nil); r.f.Status != finding.Protected {
			t.Errorf("%q: status %s, evidence %q, detail %q; want protected", line, r.f.Status, r.f.Evidence, r.f.Detail)
		}
	}
}
