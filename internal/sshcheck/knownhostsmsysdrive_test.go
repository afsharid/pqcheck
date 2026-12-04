package sshcheck

import (
	"runtime"
	"strings"
	"testing"
)

// Z3 of round Z. Git for Windows' ssh prints a drive path as /c/...; one
// with a "..", "." or empty element or a backslash was mapped as it was:
// /c/../lib/revoked became c:/../lib/revoked, which Windows takes for an
// absolute path, a missing file is skipped, and a list holding the
// @revoked record could read as protected. Such a path is now mapped by
// neither knownHostsPath nor localPath. The tests look at what the two
// return, not at the host's filepath.IsAbs, so they fail on every system.
var msysDriveUnclean = []string{
	"/c/../lib/revoked",
	"/c/dir/../x",
	"/c/./x",
	"/c//x",
	`/c/dir\x`,
	"/c/..",
}

const msysDriveWhy = "is a drive path in MSYS form with a \".\", \"..\" or empty element or a backslash"

func TestMSYSDriveUncleanNotMapped(t *testing.T) {
	old := scanGOOS
	scanGOOS = "windows"
	defer func() { scanGOOS = old }()
	for _, p := range msysDriveUnclean {
		if got, ok := (&scanner{}).localPath(p); ok {
			t.Errorf("localPath(%q) = %q, true; want no mapping", p, got)
		}
		if got, why := knownHostsPath(Client{}, p); !strings.Contains(why, msysDriveWhy) {
			t.Errorf("knownHostsPath(%q) = %q, %q; want the reason %q", p, got, why, msysDriveWhy)
		}
	}
	// Guards: a clean drive path maps as before.
	for p, want := range map[string]string{
		"/c/Users/me/.ssh/known_hosts": "c:/Users/me/.ssh/known_hosts",
		"/c":                           "c:/",
	} {
		if got, ok := (&scanner{}).localPath(p); !ok || got != want {
			t.Errorf("localPath(%q) = %q, %v; want %q, true", p, got, ok, want)
		}
		if _, why := knownHostsPath(Client{}, p); strings.Contains(why, msysDriveWhy) {
			t.Errorf("knownHostsPath(%q): %q; want a clean drive path mapped", p, why)
		}
	}
}

// Outside Windows the same paths are POSIX paths, used as they are.
func TestMSYSDriveUncleanPOSIX(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("knownHostsPath ends with the host's filepath.IsAbs, and on Windows a POSIX path such as /c/x is not absolute")
	}
	old := scanGOOS
	scanGOOS = "linux"
	defer func() { scanGOOS = old }()
	for _, p := range append(msysDriveUnclean, "/c/Users/me/.ssh/known_hosts") {
		if got, why := knownHostsPath(Client{}, p); got != p || why != "" {
			t.Errorf("knownHostsPath(%q) = %q, %q; want the path itself", p, got, why)
		}
	}
}

// End to end: a list with the unclean drive path is unknown before
// connecting.
func TestVerifyKnownHostsMSYSDriveUnclean(t *testing.T) {
	for _, p := range msysDriveUnclean {
		v := "/etc/ssh/ssh_known_hosts " + p
		s := startServer(t, hybrid)
		c, _ := msysClient(t, s, v)
		before := s.accepted.Load()
		r := verifyWith(t, s, c, nil)
		wantNoConnection(t, v, s, before, r)
	}
}
