package sshcheck

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/afsharid/pqcheck/internal/finding"
)

// X3 of round X. KnownHostsCommand gives ssh more known_hosts lines, which
// may revoke the server's key or record a different one (docs/FACTS.md).
// pqcheck never runs it, so with it set a key known_hosts matches is not
// enough for protected.
func TestVerifyKnownHostsCommandSet(t *testing.T) {
	s := startServer(t, hybrid)
	kh := knownHostsFile(t, s.line())
	marker := filepath.Join(t.TempDir(), "ran")
	script := filepath.Join(t.TempDir(), "kh-cmd")
	if err := os.WriteFile(script, []byte("#!/bin/sh\ntouch "+marker+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	// The fake ssh prints the known_hosts line, then the command's.
	r := khList(t, s, "userknownhostsfile", kh+"\nknownhostscommand /bin/sh "+script+" %H", "", false)
	if r.f.Status == finding.Protected || !strings.Contains(r.f.Evidence, "KnownHostsCommand is set; pqcheck does not run it") {
		t.Errorf("status %s, evidence %q; want unknown and the KnownHostsCommand note", r.f.Status, r.f.Evidence)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("pqcheck ran the KnownHostsCommand")
	}
}

// Guard: "none" and no line at all leave the result as it was.
func TestVerifyKnownHostsCommandNone(t *testing.T) {
	s := startServer(t, hybrid)
	kh := knownHostsFile(t, s.line())
	for _, extra := range []string{"\nknownhostscommand none", "\nknownhostscommand NONE", ""} {
		r := khList(t, s, "userknownhostsfile", kh+extra, "", false)
		if r.f.Status != finding.Protected {
			t.Errorf("%q: status %s, detail %q; want protected", extra, r.f.Status, r.f.Detail)
		}
	}
}
