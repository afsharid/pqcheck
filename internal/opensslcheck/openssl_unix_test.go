//go:build unix

package opensslcheck

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// A file without execute bits is skipped; a symlink to an executable
// already found is reported once.
func TestExecutableBitsAndSymlinks(t *testing.T) {
	f := &fake{replies: map[string]reply{"version": {out: "X\n"}, "list -kem-algorithms": {}, "list -signature-algorithms": {}}}
	s := sys(t, "linux", "/noexec:/a:/link", f, "/noexec", "/a")
	if err := os.Chmod(s.Path("/noexec/openssl"), 0o644); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(s.Path("/link"), 0o755)
	if err := os.Symlink(s.Path("/a/openssl"), s.Path("/link/openssl")); err != nil {
		t.Fatal(err)
	}
	fs := Audit(context.Background(), s)
	if len(fs) != 1 || fs[0].Client != filepath.FromSlash("/a/openssl") {
		t.Fatalf("%+v", fs)
	}
}

// The openssl executables on this machine's PATH, through the real runner.
// Logged, not asserted beyond the evidence rule: what is installed varies.
func TestRealOpenSSL(t *testing.T) {
	for _, f := range Audit(context.Background(), realSystem()) {
		t.Logf("%s: %s, version %q, evidence %q", f.Client, f.Status, f.Version, f.Evidence)
		if (f.Status == "protected" || f.Status == "capable") && f.Evidence == "" {
			t.Errorf("%s: %s without evidence", f.Client, f.Status)
		}
	}
}
