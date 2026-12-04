package sshcheck

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestFindClientsDedupesAndKeepsOrder(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses POSIX execute bits and #! scripts, which Windows does not have")
	}
	a, b, c := t.TempDir(), t.TempDir(), t.TempDir()
	real := filepath.Join(a, "ssh")
	if err := os.WriteFile(real, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, filepath.Join(b, "ssh")); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(c, "ssh")
	if err := os.WriteFile(other, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	notExec := filepath.Join(t.TempDir(), "ssh")
	if err := os.WriteFile(notExec, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	path := b + string(os.PathListSeparator) + "relative" + string(os.PathListSeparator) + filepath.Dir(notExec) + string(os.PathListSeparator) + a
	got := findClients(path, []string{other, real, "/nonexistent/ssh"})
	want := []string{filepath.Join(b, "ssh"), other}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestFirstOnPathSkipsRelativeEntries(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "git.exe"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	sep := string(os.PathListSeparator)
	if got := firstOnPath("."+sep+"sub"+sep, "git.exe"); got != "" {
		t.Errorf("relative entry followed: %q", got)
	}
	if got, want := firstOnPath(filepath.Join(dir, "sub")+sep+dir, "git.exe"), filepath.Join(dir, "git.exe"); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// noClient: absent only when every PATH entry is local and absolute and no
// place holds a file named ssh, executable or not.
func TestNoClient(t *testing.T) {
	empty := t.TempDir()
	plain := t.TempDir()
	if err := os.WriteFile(filepath.Join(plain, sshName()), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	sep := string(os.PathListSeparator)
	missing := filepath.Join(empty, "nonexistent", sshName())
	for _, c := range []struct {
		name, path string
		extra      []string
		want       bool
	}{
		{"nothing anywhere", empty, []string{missing}, true},
		{"PATH unset", "", []string{missing}, false},
		{"relative entry", empty + sep + "relative", nil, false},
		{"empty entry", empty + sep, nil, false},
		{"not executable on PATH", empty + sep + plain, nil, false},
		{"at a known place", empty, []string{filepath.Join(plain, sshName())}, false},
	} {
		if got := noClient(c.path, c.extra); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
