//go:build !windows

package sshcheck

import (
	"os/exec"
	"testing"
)

// R3 of the review-1 audit, POSIX side, which stays as it was: the
// argument the hint shows, pasted into sh, is the path itself.
func TestShellArgPOSIXRoundTrip(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	for _, p := range []string{
		"/usr/bin/ssh",
		"/opt/my ssh/ssh",
		"/opt/it's/ssh",
		"/opt/$HOME/$(id)/`id`/ssh",
		"/opt/a;b&c|d/ssh",
		"/opt/*/?/[a]/ssh",
		"/opt/~user/ssh",
		`/opt/a\b"c/ssh`,
		"/opt/Çağrı Işık/ssh",
		"/opt/a,b@c+d=e/ssh",
	} {
		arg, ok := shellArg(p, "linux")
		if !ok {
			t.Errorf("%q: not printed", p)
			continue
		}
		out, err := exec.Command(sh, "-c", "printf %s "+arg).Output()
		if err != nil || string(out) != p {
			t.Errorf("%q: sh read %s as %q (%v)", p, arg, out, err)
		}
	}
}
