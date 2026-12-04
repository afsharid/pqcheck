package sshcheck

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/afsharid/pqcheck/internal/finding"
)

// X6 of round X. Git for Windows' ssh prints known_hosts paths in POSIX
// form. /etc/ssh is <root>\etc\ssh under its MSYS root, but other root
// directories may be mounts pqcheck does not read: /lib is <root>\usr\lib
// in Git for Windows' default fstab (docs/FACTS.md, Unverified), so
// <root>\lib\revoked is missing while the file ssh reads exists, and a
// list that holds it read as protected. Only /etc/ssh/ is mapped for a
// known_hosts path; any other root POSIX path is unknown before
// connecting. The tests run with scanGOOS "windows" on every system.
func msysClient(t *testing.T, s *testServer, value string) (Client, string) {
	t.Helper()
	old := scanGOOS
	scanGOOS = "windows"
	t.Cleanup(func() { scanGOOS = old })
	root := t.TempDir()
	mkfile(t, filepath.Join(root, "usr", "bin", "ssh.exe"), nil)
	mkfile(t, filepath.Join(root, "etc", "ssh", "ssh_known_hosts"), []byte(s.line()+"\n"))
	c := s.client(t, hybrid)
	c.sshPath = filepath.Join(root, "usr", "bin", "ssh.exe")
	g := ParseG("globalknownhostsfile " + value + "\n")
	c.UserKnownHosts, c.GlobalKnownHosts = nil, g.GlobalKnownHosts
	return c, root
}

func TestVerifyKnownHostsMSYSRootOutsideEtcSSH(t *testing.T) {
	for _, v := range []string{
		"/etc/ssh/ssh_known_hosts /lib/revoked",
		"/etc/ssh/ssh_known_hosts /usr/lib/revoked",
		"/etc/ssh/ssh_known_hosts /home/u/.ssh/known_hosts",
		"/etc/ssh/ssh_known_hosts /etc/ssh/../../lib/revoked",
		"/etc/ssh/ssh_known_hosts /etc/ssh/..\\..\\lib\\revoked",
		"/etc/ssh/ssh_known_hosts /etc/hosts.revoked",
	} {
		s := startServer(t, hybrid)
		c, _ := msysClient(t, s, v)
		before := s.accepted.Load()
		r := verifyWith(t, s, c, nil)
		wantNoConnection(t, v, s, before, r)
	}
}

// Guard: /etc/ssh/ is still mapped through the MSYS root, so the default
// global list of Git for Windows' ssh reads as it did.
func TestVerifyKnownHostsMSYSRootEtcSSH(t *testing.T) {
	s := startServer(t, hybrid)
	c, _ := msysClient(t, s, "/etc/ssh/ssh_known_hosts /etc/ssh/ssh_known_hosts2")
	r := verifyWith(t, s, c, nil)
	if r.f.Status != finding.Protected || !strings.Contains(r.f.Evidence, "known_hosts") {
		t.Errorf("status %s, evidence %q, detail %q; want protected", r.f.Status, r.f.Evidence, r.f.Detail)
	}
}
