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
