package sshcheck

import (
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

// X1 of round X. Outside Windows a file name may end in a CR:
// `UserKnownHostsFile <kh> "<d>/rev\r"` makes ssh read "<d>/rev\r", and
// ssh -G prints the CR before the LF. pqcheck must not drop it and skip
// "<d>/rev" as missing: the value has white space other than one space
// between its parts, so the result is unknown before any connection.
func TestVerifyKnownHostsTrailingCRIsUnknown(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("on Windows ssh -G ends its lines with CRLF and a file name cannot hold a CR")
	}
	s := startServer(t, hybrid)
	kh := knownHostsFile(t, s.line())
	d := t.TempDir()
	mkfile(t, filepath.Join(d, "rev\r"), []byte("@revoked "+s.line()+"\n"))
	for _, k := range khKeys {
		before := s.accepted.Load()
		r := khList(t, s, k.key, kh+" "+d+"/rev\r", "", false)
		wantNoConnection(t, k.key, s, before, r)
	}
}

// ParseG keeps a CR that ends a known_hosts value outside Windows, and
// drops the CR of a CRLF line on Windows, where ssh ends its lines so.
func TestParseGKnownHostsCR(t *testing.T) {
	old := scanGOOS
	t.Cleanup(func() { scanGOOS = old })
	for _, tc := range []struct {
		goos, out  string
		user, glob []string
	}{
		{"linux", "userknownhostsfile /d/kh /d/rev\r\nglobalknownhostsfile /g/rev\r\n",
			[]string{"/d/kh", "/d/rev\r"}, []string{"/g/rev\r"}},
		{"darwin", "userknownhostsfile /d/kh\nglobalknownhostsfile /g/kh\n",
			[]string{"/d/kh"}, []string{"/g/kh"}},
		{"windows", "userknownhostsfile C:/d/kh C:/d/kh2\r\nglobalknownhostsfile __PROGRAMDATA__/ssh/ssh_known_hosts\r\n",
			[]string{"C:/d/kh", "C:/d/kh2"}, []string{"__PROGRAMDATA__/ssh/ssh_known_hosts"}},
	} {
		scanGOOS = tc.goos
		c := ParseG(tc.out)
		if !slices.Equal(c.UserKnownHosts, tc.user) || !slices.Equal(c.GlobalKnownHosts, tc.glob) {
			t.Errorf("%s %q: user %q, global %q; want %q, %q", tc.goos, tc.out, c.UserKnownHosts, c.GlobalKnownHosts, tc.user, tc.glob)
		}
	}
}
