//go:build unix

package wgcheck

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/afsharid/pqcheck/internal/finding"
)

// The real writable (wg_unix.go) on a directory this account owns: it
// writes there, so wg does not run; read-only, wg runs. Windows has no
// socket directory (wg_windows.go), so this test is unix only.
func TestSocketDirWritableReal(t *testing.T) {
	for _, d := range sockDirs {
		f := &fake{out: wg1}
		s := sys(t, "linux", f, false)
		if err := os.MkdirAll(s.Path(d), 0o700); err != nil {
			t.Fatal(err)
		}
		g := Audit(context.Background(), s)[0]
		if g.Status != finding.Unknown || len(f.calls) != 0 || !strings.Contains(g.Detail, "can write to "+d) {
			t.Fatalf("%s: got %+v, calls %q", d, g, f.calls)
		}
		if err := os.Chmod(s.Path(d), 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(s.Path(d), 0o700) })
		if os.Geteuid() == 0 {
			continue // root may write to any directory
		}
		g = Audit(context.Background(), s)[0]
		if g.Status != finding.Protected || len(f.calls) != 2 {
			t.Fatalf("%s read-only: got %+v, calls %q", d, g, f.calls)
		}
	}
}
