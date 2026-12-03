//go:build unix

package sshcheck

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/afsharid/pqcheck/internal/finding"
	"github.com/afsharid/pqcheck/internal/regfile"
)

// symlinkTo makes a symlink to target in a new temporary directory.
func symlinkTo(t *testing.T, target string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config")
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
	return p
}

// The null device opens as an empty file, directly or through a symlink;
// another device stays refused, and a client scanned as Windows refuses
// it too.
func TestOpenConfigNullDevice(t *testing.T) {
	if _, err := os.Stat(os.DevNull); err != nil {
		t.Skipf("no %s: %v", os.DevNull, err)
	}
	for _, p := range []string{os.DevNull, symlinkTo(t, os.DevNull)} {
		f, fi, err := openConfig(p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		data, err := io.ReadAll(f)
		f.Close()
		null, _ := os.Stat(os.DevNull)
		if err != nil || len(data) != 0 || !os.SameFile(fi, null) {
			t.Fatalf("%s: read %q, %v, same file %v", p, data, err, os.SameFile(fi, null))
		}
	}
	if _, err := os.Stat("/dev/zero"); err == nil {
		for _, p := range []string{"/dev/zero", symlinkTo(t, "/dev/zero")} {
			if f, _, err := openConfig(p); !errors.Is(err, regfile.ErrNotRegular) {
				if f != nil {
					f.Close()
				}
				t.Fatalf("%s: got %v, want ErrNotRegular", p, err)
			}
		}
	}
	old := scanGOOS
	scanGOOS = "windows"
	defer func() { scanGOOS = old }()
	if f, _, err := openConfig(os.DevNull); !errors.Is(err, regfile.ErrNotRegular) {
		if f != nil {
			f.Close()
		}
		t.Fatalf("scanned as windows: got %v, want ErrNotRegular", err)
	}
}

// -F names a symlink to /dev/null: the audit reads it as an empty file
// and takes its verdict from ssh -G.
func TestAuditConfigLinkedToNull(t *testing.T) {
	fakeAccountHome(t, t.TempDir())
	cfg := symlinkTo(t, os.DevNull)
	reportingSSH(t, mlkemG, cfg)
	fs := Audit(t.Context(), Options{Clients: []string{"/fake/bin/ssh"}, ConfigFile: cfg})
	if len(fs) != 1 || fs[0].Status != finding.Protected {
		t.Fatalf("got %+v", fs)
	}
}

// Include /dev/null adds an empty file to the scan.
func TestAuditIncludeNull(t *testing.T) {
	fakeAccountHome(t, t.TempDir())
	cfg := writeFile(t, filepath.Join(t.TempDir(), "user"), "Include "+os.DevNull+"\nHost *\n    KexAlgorithms mlkem768x25519-sha256\n")
	reportingSSH(t, mlkemG, cfg, os.DevNull)
	fs := Audit(t.Context(), Options{Clients: []string{"/fake/bin/ssh"}, ConfigFile: cfg})
	if len(fs) != 1 || fs[0].Status != finding.Protected {
		t.Fatalf("got %+v", fs)
	}
}

// A symlink to another device is still refused, by name.
func TestAuditConfigLinkedToZero(t *testing.T) {
	if _, err := os.Stat("/dev/zero"); err != nil {
		t.Skipf("no /dev/zero: %v", err)
	}
	fakeAccountHome(t, t.TempDir())
	cfg := symlinkTo(t, "/dev/zero")
	reportingSSH(t, mlkemG, cfg)
	fs := Audit(t.Context(), Options{Clients: []string{"/fake/bin/ssh"}, ConfigFile: cfg})
	if len(fs) != 1 || fs[0].Status != finding.Unknown || !strings.Contains(fs[0].Detail, "not a regular file") {
		t.Fatalf("got %+v", fs)
	}
}
