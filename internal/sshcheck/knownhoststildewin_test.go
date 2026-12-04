package sshcheck

import (
	"strings"
	"testing"
)

// Y6 of round Y. On Windows pqcheck does not know which home ssh expands
// an unexpanded "~" in a known_hosts value to (Win32-OpenSSH and Git for
// Windows' MSYS ssh each have their own), so a "~" or "~/" path is unknown
// before connecting. The test runs with scanGOOS "windows" on every
// system; the account's home is faked as /etc/ssh, which Git for Windows'
// ssh reads under its MSYS root, so without the rule pqcheck would map
// "~/revoked" to a missing <root>\etc\ssh\revoked and read the list as
// protected.
func TestVerifyKnownHostsTildeOnWindowsIsUnknown(t *testing.T) {
	for _, v := range []string{
		"/etc/ssh/ssh_known_hosts ~/revoked",
		"/etc/ssh/ssh_known_hosts ~",
	} {
		s := startServer(t, hybrid)
		c, _ := msysClient(t, s, v)
		fakeAccountHome(t, "/etc/ssh")
		before := s.accepted.Load()
		r := verifyWith(t, s, c, nil)
		wantNoConnection(t, v, s, before, r)
		if !strings.Contains(r.f.Detail, "~") || !strings.Contains(r.f.Detail, "Windows") {
			t.Errorf("%s: detail %q does not say that ~ is not expanded on Windows", v, r.f.Detail)
		}
	}
}
