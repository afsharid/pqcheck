package sshcheck

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/afsharid/pqcheck/internal/finding"
)

// V6 of round V. A rejoined known_hosts path that exists is still one
// reading of two when a shorter join of its parts exists too: with
// "/base/A B/known_hosts" and "/base/A" both there, ssh may read /base/A
// and a relative "B/known_hosts". If /base/A revokes the server's key,
// ssh refuses it, so pqcheck must not say protected from the joined file
// alone: unknown, nothing contacted, and the detail names both paths.
func TestVerifyJoinedKnownHostsWithShorterJoinIsUnknown(t *testing.T) {
	s := startServer(t, hybrid)
	for _, key := range []string{"userknownhostsfile", "globalknownhostsfile"} {
		for _, kind := range []string{"revoking file", "directory"} {
			t.Run(key+"/"+kind, func(t *testing.T) {
				base := t.TempDir()
				dir := filepath.Join(base, "A B")
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				kh := filepath.Join(dir, "known_hosts")
				if err := os.WriteFile(kh, []byte(s.line()+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				short := filepath.Join(base, "A")
				if kind == "directory" {
					if err := os.Mkdir(short, 0o700); err != nil {
						t.Fatal(err)
					}
				} else if err := os.WriteFile(short, []byte("@revoked "+s.line()+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				c := s.client(t, hybrid)
				g := ParseG(key + " " + filepath.ToSlash(kh) + "\n")
				if key == "userknownhostsfile" {
					c.UserKnownHosts = g.UserKnownHosts
				} else {
					c.UserKnownHosts, c.GlobalKnownHosts = nil, g.GlobalKnownHosts
				}
				before := s.accepted.Load()
				r := verifyWith(t, s, c, nil)
				if r.f.Status != finding.Unknown || r.dials != 0 || s.accepted.Load() != before || strings.Contains(r.log, "connecting to") {
					t.Fatalf("status %s, dials %d, log %q, evidence %q, detail %q; want unknown and no connection",
						r.f.Status, r.dials, r.log, r.f.Evidence, r.f.Detail)
				}
				for _, w := range []string{filepath.ToSlash(kh), filepath.ToSlash(short)} {
					if !strings.Contains(r.f.Detail, w) {
						t.Errorf("detail %q does not name %s", r.f.Detail, w)
					}
				}
			})
		}
	}
}
