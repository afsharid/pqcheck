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

// A path rejoined from parts that does not exist, while a shorter join of
// its parts does ("no" here), makes the result unknown, not "no known_hosts
// file" (S1 of round S narrowed this from any missing rejoined path).
func TestVerifyJoinedKnownHostsMissingIsUnknown(t *testing.T) {
	s := startServer(t, hybrid)
	base := t.TempDir()
	if err := os.Mkdir(filepath.Join(base, "no"), 0o700); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(base, "no such", "known_hosts")
	c := s.client(t, hybrid)
	c.UserKnownHosts = append(c.UserKnownHosts, ParseG("userknownhostsfile "+filepath.ToSlash(missing)+"\n").UserKnownHosts...)
	r := verifyWith(t, s, c, nil)
	if r.f.Status != finding.Unknown || r.dials != 0 {
		t.Fatalf("status %s, dials %d, detail %q; want unknown and no connection", r.f.Status, r.dials, r.f.Detail)
	}
}

// S1 of round S. With a space in the home, ssh -G prints OpenSSH's default
// pair ".../known_hosts .../known_hosts2" and pqcheck rejoins each. A
// rejoined path that does not exist is a missing file, as an unsplit one
// is, when no shorter join of its parts exists either; then ssh would read
// nothing at any reading of the line.
func TestVerifyDefaultPairWithSpace(t *testing.T) {
	s := startServer(t, hybrid)
	dir := filepath.Join(t.TempDir(), "Jane Doe", ".ssh")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	kh := filepath.Join(dir, "known_hosts")
	pair := filepath.ToSlash(kh) + " " + filepath.ToSlash(kh) + "2"

	// known_hosts holds the host, known_hosts2 does not exist.
	if err := os.WriteFile(kh, []byte(s.line()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := s.client(t, hybrid)
	c.UserKnownHosts = ParseG("userknownhostsfile " + pair + "\n").UserKnownHosts
	r := verifyWith(t, s, c, nil)
	if r.f.Status != finding.Protected || !strings.Contains(r.f.Evidence, "host key matches known_hosts") {
		t.Errorf("known_hosts2 missing: got %s, dials %d, evidence %q, detail %q; want protected with a known_hosts match",
			r.f.Status, r.dials, r.f.Evidence, r.f.Detail)
	}

	// Neither exists: as without a space, no known_hosts file is found.
	if err := os.Remove(kh); err != nil {
		t.Fatal(err)
	}
	r = verifyWith(t, s, c, nil)
	c.UserKnownHosts = []string{filepath.Join(t.TempDir(), "known_hosts")}
	plain := verifyWith(t, s, c, nil)
	if r.dials != 1 || r.f.Status != plain.f.Status || !strings.Contains(r.f.Evidence, "host key not checked: no known_hosts file found") {
		t.Errorf("both missing: got %s, dials %d, evidence %q, detail %q; want one connection and %s with no known_hosts file, as for a missing path without a space",
			r.f.Status, r.dials, r.f.Evidence, r.f.Detail, plain.f.Status)
	}
}

// S1 of round S. A rejoined path that does not exist, while a shorter join
// of its parts does, leaves it open which file ssh reads: unknown, nothing
// contacted, and the part after the space, a relative path, is not opened.
func TestVerifyJoinedKnownHostsPrefixExistsIsUnknown(t *testing.T) {
	s := startServer(t, hybrid)
	base := t.TempDir()
	if err := os.WriteFile(filepath.Join(base, "Jane"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cwd := t.TempDir()
	if err := os.MkdirAll(filepath.Join(cwd, "Doe"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cwd, "Doe", "known_hosts"), []byte(s.line()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(cwd)
	c := s.client(t, hybrid)
	c.UserKnownHosts = ParseG("userknownhostsfile " + filepath.ToSlash(filepath.Join(base, "Jane")) + " Doe/known_hosts\n").UserKnownHosts
	r := verifyWith(t, s, c, nil)
	if r.f.Status != finding.Unknown || r.dials != 0 || strings.Contains(r.log, "connecting to") {
		t.Errorf("status %s, dials %d, detail %q; want unknown and no connection", r.f.Status, r.dials, r.f.Detail)
	}
}

// S2 of round S. OpenSSH accepts "none" in UserKnownHostsFile and
// GlobalKnownHostsFile only alone (readconf.c, docs/FACTS.md), so a "none"
// next to another path in ssh -G output is part of a path with a space,
// such as "/dir/known_hosts none". pqcheck cannot tell which file that is:
// unknown, nothing contacted, and /dir/known_hosts is not taken for it.
func TestVerifyKnownHostsNoneBesidePathIsUnknown(t *testing.T) {
	s := startServer(t, hybrid)
	kh := knownHostsFile(t, s.line())
	for _, key := range []string{"userknownhostsfile", "globalknownhostsfile"} {
		c := s.client(t, hybrid)
		g := ParseG(key + " " + filepath.ToSlash(kh) + " none\n")
		if key == "userknownhostsfile" {
			c.UserKnownHosts = g.UserKnownHosts
		} else {
			c.GlobalKnownHosts = g.GlobalKnownHosts
		}
		r := verifyWith(t, s, c, nil)
		if r.f.Status != finding.Unknown || r.dials != 0 {
			t.Errorf("%s %q none: status %s, dials %d, evidence %q; want unknown and no connection", key, kh, r.f.Status, r.dials, r.f.Evidence)
		}
	}
}
