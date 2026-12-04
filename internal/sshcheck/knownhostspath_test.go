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
		// The parts keep the white space ssh -G printed: a run of spaces
		// or a tab stays in the path (loadKnownHosts refuses it).
		{"linux", "~/my  hosts none", []string{"~/my  hosts", "none"}},
		{"linux", "/x\ta /y", []string{"/x\ta", "/y"}},
		{"linux", "/x/a  /y", []string{"/x/a ", "/y"}},
		{"linux", "/x/a /y ", []string{"/x/a", "/y "}},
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
// missing known_hosts2 is a missing file, as an unsplit one is, when it
// follows a known_hosts pqcheck read and no shorter join of its parts
// exists (U1 of round U narrowed this to the default second file).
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

	// Neither exists: known_hosts2 is the default second file only after
	// a known_hosts pqcheck read, and a missing joined known_hosts has no
	// entry before it, so pqcheck cannot tell what ssh reads (U1 of round
	// U; S1 of round S counted both as missing).
	if err := os.Remove(kh); err != nil {
		t.Fatal(err)
	}
	r = verifyWith(t, s, c, nil)
	if r.dials != 0 || r.f.Status != finding.Unknown {
		t.Errorf("both missing: got %s, dials %d, evidence %q, detail %q; want unknown and no connection",
			r.f.Status, r.dials, r.f.Evidence, r.f.Detail)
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

// U1 of round U. ssh -G prints the known_hosts paths unquoted and joined
// by one space, so "A B" may be one path or two. pqcheck reads a rejoined
// path only when that leaves one reading: a missing rejoined path counts
// as missing only as OpenSSH's default second file, the entry before it
// plus "2", after a known_hosts (user list) or ssh_known_hosts (global
// list) pqcheck read. Whitespace other than single spaces between parts,
// or any other missing rejoined path, makes the result unknown before any
// connection. The server's key is in the first file each time.
func TestVerifyKnownHostsAmbiguousJoinIsUnknown(t *testing.T) {
	s := startServer(t, hybrid)
	kh := filepath.ToSlash(knownHostsFile(t, s.line()))
	revoked := []byte("@revoked " + s.line() + "\n")
	base := t.TempDir()
	write := func(rel string, data []byte) string {
		t.Helper()
		winName(t, rel)
		p := filepath.Join(base, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return filepath.ToSlash(p)
	}
	b := filepath.ToSlash(base)
	// (a): ssh reads relative_revoked from its working directory.
	cwd := t.TempDir()
	if err := os.WriteFile(filepath.Join(cwd, "relative_revoked"), revoked, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(cwd)
	doubled := write("a  b/revoked", revoked)
	// The refusal of a tab never touches the disk, so the path is not
	// created: Windows cannot create a name with a tab (W5 of round W).
	tabbed := b + "/c d\te/revoked"
	write("hosts dir/hosts", nil)
	for _, tc := range []struct{ name, value string }{
		{"(a) missing absolute path, then a relative one", kh + " " + b + "/missing relative_revoked"},
		{"(b) two spaces in a path", kh + " " + doubled},
		{"(b) a tab in a joined path", kh + " " + tabbed},
		{"a trailing space before the next path", kh + " " + b + "/x  " + kh},
		{"a missing joined path that is not the entry before it plus 2", kh + " " + b + "/no such/known_hosts"},
		{"the entry before it plus 2, while that entry is missing", kh + " " + b + "/Jane Doe/known_hosts " + b + "/Jane Doe/known_hosts2"},
		{"the entry before it plus 2, after a file not named known_hosts", kh + " " + b + "/hosts dir/hosts " + b + "/hosts dir/hosts2"},
	} {
		for _, key := range []string{"userknownhostsfile", "globalknownhostsfile"} {
			c := s.client(t, hybrid)
			g := ParseG(key + " " + tc.value + "\n")
			if key == "userknownhostsfile" {
				c.UserKnownHosts = g.UserKnownHosts
			} else {
				c.UserKnownHosts, c.GlobalKnownHosts = nil, g.GlobalKnownHosts
			}
			before := s.accepted.Load()
			r := verifyWith(t, s, c, nil)
			if r.f.Status != finding.Unknown || r.dials != 0 || s.accepted.Load() != before || strings.Contains(r.log, "connecting to") {
				t.Errorf("%s, %s %q: status %s, dials %d, evidence %q, detail %q; want unknown and no connection",
					tc.name, key, tc.value, r.f.Status, r.dials, r.f.Evidence, r.f.Detail)
			}
		}
	}
}

// U1 of round U. The default pairs with a space in the path, known_hosts2
// or ssh_known_hosts2 missing, are still read and checked.
func TestVerifyDefaultPairsWithSpaceStillVerify(t *testing.T) {
	s := startServer(t, hybrid)
	for _, tc := range []struct{ key, name string }{
		{"userknownhostsfile", "known_hosts"},
		{"globalknownhostsfile", "ssh_known_hosts"},
	} {
		dir := filepath.Join(t.TempDir(), "Jane Doe", "etc ssh")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, tc.name)
		if err := os.WriteFile(p, []byte(s.line()+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		c := s.client(t, hybrid)
		g := ParseG(tc.key + " " + filepath.ToSlash(p) + " " + filepath.ToSlash(p) + "2\n")
		if tc.key == "userknownhostsfile" {
			c.UserKnownHosts = g.UserKnownHosts
		} else {
			c.UserKnownHosts, c.GlobalKnownHosts = nil, g.GlobalKnownHosts
		}
		r := verifyWith(t, s, c, nil)
		if r.f.Status != finding.Protected || r.dials != 1 || !strings.Contains(r.f.Evidence, "host key matches known_hosts") {
			t.Errorf("%s pair in %q: status %s, dials %d, evidence %q, detail %q; want protected with a known_hosts match",
				tc.key, dir, r.f.Status, r.dials, r.f.Evidence, r.f.Detail)
		}
	}
}

// U1 of round U: the default second file rule on each platform's path
// forms (simulated GOOS), with the forms of TestParseGKnownHostsRejoinsSpaces.
func TestDefaultSecondKnownHosts(t *testing.T) {
	old := scanGOOS
	t.Cleanup(func() { scanGOOS = old })
	for _, tc := range []struct {
		goos, prev, p string
		global, want  bool
	}{
		{"linux", "/home/a b/.ssh/known_hosts", "/home/a b/.ssh/known_hosts2", false, true},
		{"linux", "/e t/ssh/ssh_known_hosts", "/e t/ssh/ssh_known_hosts2", true, true},
		{"linux", "/home/a b/.ssh/known_hosts", "/home/a b/.ssh/known_hosts2", true, false},
		{"linux", "/e t/ssh/ssh_known_hosts", "/e t/ssh/ssh_known_hosts2", false, false},
		{"linux", "/home/a b/.ssh/hosts", "/home/a b/.ssh/hosts2", false, false},
		{"linux", "/home/a b/.ssh/known_hosts", "/home/a b/.ssh/known_hosts3", false, false},
		{"linux", "/home/a b/.ssh/known_hosts", "/home/a b/.ssh/other known_hosts2", false, false},
		{"linux", "/home/a b/x/known_hosts", "/home/a b/y/known_hosts2", false, false},
		{"darwin", "/Users/a b/.ssh/known_hosts", "/Users/a b/.ssh/known_hosts2", false, true},
		{"windows", `C:\Users\a b/.ssh/known_hosts`, `C:\Users\a b/.ssh/known_hosts2`, false, true},
		{"windows", `C:\Users\a b\.ssh\known_hosts`, `C:\Users\a b\.ssh\known_hosts2`, false, true},
		{"windows", "__PROGRAMDATA__/s s/ssh_known_hosts", "__PROGRAMDATA__/s s/ssh_known_hosts2", true, true},
		{"windows", "/c/Users/a b/.ssh/known_hosts", "/c/Users/a b/.ssh/known_hosts2", false, true},
		{"windows", `C:\Users\a b/.ssh/known_hosts`, `C:\Users\a b/.ssh/known_hosts2`, true, false},
		{"windows", `C:\Users\a b/.ssh/hosts`, `C:\Users\a b/.ssh/hosts2`, false, false},
	} {
		scanGOOS = tc.goos
		if got := defaultSecondKnownHosts(tc.prev, tc.p, tc.global); got != tc.want {
			t.Errorf("%s %q then %q (global %v): %v, want %v", tc.goos, tc.prev, tc.p, tc.global, got, tc.want)
		}
	}
}
