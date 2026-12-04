package sshcheck

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/afsharid/pqcheck/internal/finding"
)

// W1 of round W. ssh -G prints the known_hosts paths with their % tokens
// expanded and a "%%" as one "%" (docs/FACTS.md), so a "%" in the printed
// value is a literal one ssh reads, or a token pqcheck cannot expand.
// pqcheck does not guess which: unknown before any connection. Here
// "<d>/100%/revoked" exists and revokes the server's key, as
// `UserKnownHostsFile <kh> "<d>/100%%/revoked"` would make ssh read it;
// the server's key is in <kh>. "/tmp/%h.kh" is an unexpanded token.
func TestVerifyKnownHostsPercentIsUnknown(t *testing.T) {
	s := startServer(t, hybrid)
	kh := filepath.ToSlash(knownHostsFile(t, s.line()))
	d := t.TempDir()
	rev := filepath.Join(d, "100%", "revoked")
	if err := os.MkdirAll(filepath.Dir(rev), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rev, []byte("@revoked "+s.line()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{
		kh + " " + filepath.ToSlash(rev),
		kh + " " + filepath.ToSlash(d) + "/%h.kh",
	} {
		for _, key := range []string{"userknownhostsfile", "globalknownhostsfile"} {
			c := s.client(t, hybrid)
			g := ParseG(key + " " + value + "\n")
			if key == "userknownhostsfile" {
				c.UserKnownHosts = g.UserKnownHosts
			} else {
				c.UserKnownHosts, c.GlobalKnownHosts = nil, g.GlobalKnownHosts
			}
			before := s.accepted.Load()
			r := verifyWith(t, s, c, nil)
			if r.f.Status != finding.Unknown || r.dials != 0 || s.accepted.Load() != before || strings.Contains(r.log, "connecting to") {
				t.Errorf("%s %q: status %s, dials %d, evidence %q, detail %q; want unknown and no connection",
					key, value, r.f.Status, r.dials, r.f.Evidence, r.f.Detail)
				continue
			}
			if !strings.Contains(r.f.Detail, "%") {
				t.Errorf("%s %q: detail %q does not say a %% is the reason", key, value, r.f.Detail)
			}
		}
	}
}
