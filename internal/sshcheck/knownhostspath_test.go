package sshcheck

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/afsharid/pqcheck/internal/finding"
)

// ssh -G prints UserKnownHostsFile and GlobalKnownHostsFile joined by one
// space, unquoted, so a path with a space in it splits on Fields. A part
// that does not start a path belongs to the one before it.
func TestParseGKnownHostsRejoinsSpaces(t *testing.T) {
	old := scanGOOS
	t.Cleanup(func() { scanGOOS = old })
	for _, tc := range []struct {
		goos, value string
		want        []string
	}{
		{"linux", "/home/a b/.ssh/known_hosts /home/a b/.ssh/known_hosts2",
			[]string{"/home/a b/.ssh/known_hosts", "/home/a b/.ssh/known_hosts2"}},
		{"linux", "/etc/ssh/ssh_known_hosts /etc/ssh/ssh_known_hosts2",
			[]string{"/etc/ssh/ssh_known_hosts", "/etc/ssh/ssh_known_hosts2"}},
		{"linux", "~/my  hosts none", []string{"~/my hosts", "none"}},
		{"linux", "/x a b c", []string{"/x a b c"}},
		{"linux", "rel /abs", []string{"rel", "/abs"}},
		{"darwin", "/Users/a b/k", []string{"/Users/a b/k"}},
		{"windows", `C:\Users\a b/.ssh/known_hosts C:\Users\a b/.ssh/known_hosts2`,
			[]string{`C:\Users\a b/.ssh/known_hosts`, `C:\Users\a b/.ssh/known_hosts2`}},
		{"windows", "__PROGRAMDATA__/ssh/ssh_known_hosts __PROGRAMDATA__/ssh/ssh_known_hosts2",
			[]string{"__PROGRAMDATA__/ssh/ssh_known_hosts", "__PROGRAMDATA__/ssh/ssh_known_hosts2"}},
		{"windows", "/c/Users/a b/.ssh/known_hosts /etc/ssh/ssh_known_hosts",
			[]string{"/c/Users/a b/.ssh/known_hosts", "/etc/ssh/ssh_known_hosts"}},
	} {
		scanGOOS = tc.goos
		c := ParseG("kexalgorithms " + hybrid + "\nuserknownhostsfile " + tc.value + "\nglobalknownhostsfile " + tc.value + "\n")
		if !slices.Equal(c.UserKnownHosts, tc.want) || !slices.Equal(c.GlobalKnownHosts, tc.want) {
			t.Errorf("%s %q: user %q, global %q; want %q", tc.goos, tc.value, c.UserKnownHosts, c.GlobalKnownHosts, tc.want)
		}
	}
}

// A known_hosts path with a space is read as one file.
func TestVerifyKnownHostsPathWithSpace(t *testing.T) {
	s := startServer(t, hybrid)
	dir := filepath.Join(t.TempDir(), "a b")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	kh := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(kh, []byte(s.line()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := s.client(t, hybrid)
	c.UserKnownHosts = ParseG("userknownhostsfile " + filepath.ToSlash(kh) + "\n").UserKnownHosts
	r := verifyWith(t, s, c, nil)
	if r.f.Status != finding.Protected || !strings.Contains(r.f.Evidence, "host key matches known_hosts") {
		t.Fatalf("known_hosts at %q: got %+v; want protected with a known_hosts match", kh, r.f)
	}
}

// A relative known_hosts path is never opened: the result is unknown and
// nothing is contacted, even when the working directory holds a file of
// that name that would match.
func TestVerifyRelativeKnownHostsIsUnknown(t *testing.T) {
	s := startServer(t, hybrid)
	cwd := t.TempDir()
	if err := os.WriteFile(filepath.Join(cwd, "known_hosts"), []byte(s.line()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(cwd)
	for _, value := range []string{"known_hosts", "known_hosts " + filepath.ToSlash(knownHostsFile(t, s.line()))} {
		c := s.client(t, hybrid)
		c.UserKnownHosts = ParseG("userknownhostsfile " + value + "\n").UserKnownHosts
		before := s.accepted.Load()
		r := verifyWith(t, s, c, nil)
		if r.f.Status != finding.Unknown || r.dials != 0 || s.accepted.Load() != before || strings.Contains(r.log, "connecting to") {
			t.Errorf("userknownhostsfile %q: status %s, dials %d, log %q, detail %q; want unknown and no connection",
				value, r.f.Status, r.dials, r.log, r.f.Detail)
		}
	}
}

// A path rejoined from parts that does not exist or cannot be read makes
// the result unknown, not "no known_hosts file".
func TestVerifyJoinedKnownHostsMissingIsUnknown(t *testing.T) {
	s := startServer(t, hybrid)
	missing := filepath.Join(t.TempDir(), "no such", "known_hosts")
	c := s.client(t, hybrid)
	c.UserKnownHosts = append(c.UserKnownHosts, ParseG("userknownhostsfile "+filepath.ToSlash(missing)+"\n").UserKnownHosts...)
	r := verifyWith(t, s, c, nil)
	if r.f.Status != finding.Unknown || r.dials != 0 {
		t.Fatalf("status %s, dials %d, detail %q; want unknown and no connection", r.f.Status, r.dials, r.f.Detail)
	}
}
