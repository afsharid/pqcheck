//go:build unix

package sshcheck

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh/knownhosts"
)

// A known_hosts file that is there but cannot be read is not skipped:
// the first file of a list may hold a @revoked marker or a different
// key, and reading only the next file would let that first file's key
// or revocation through unchecked. OpenSSH skips a file it cannot open,
// but pqcheck reports unknown before connecting instead. Unix only: a
// 0000 mode refuses reads there, not on Windows, and root reads the
// file anyway.
func TestVerifyKnownHostsUnreadableFileIsUnknown(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads a 0000-mode file")
	}
	s := startServer(t, hybrid)
	_, port, _ := net.SplitHostPort(s.addr)
	key := strings.TrimPrefix(knownhosts.Line([]string{"x"}, s.hostKey), "x ")
	dir := t.TempDir()
	// kh1 revokes every key: read, it would refuse the server's key.
	kh1 := filepath.Join(dir, "unreadable")
	if err := os.WriteFile(kh1, []byte("@revoked * "+key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(kh1, 0o000); err != nil {
		t.Fatal(err)
	}
	kh2 := filepath.Join(dir, "known_hosts2")
	if err := os.WriteFile(kh2, []byte("[localhost]:"+port+" "+key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := Client{Hostname: "localhost", Port: port, Kex: []string{hybrid}, UserKnownHosts: []string{kh1, kh2}}
	before := s.accepted.Load()
	r := caseRun(t, s, c)
	wantNoConnection(t, "unreadable first file", s, before, r)
	if !strings.Contains(r.f.Evidence, kh1) || !strings.Contains(r.f.Evidence, "cannot be read") ||
		!strings.Contains(r.f.Detail, kh1) || !strings.Contains(r.f.Detail, "cannot be read") {
		t.Errorf("evidence %q / detail %q must name %s and that it cannot be read", r.f.Evidence, r.f.Detail, kh1)
	}
}
