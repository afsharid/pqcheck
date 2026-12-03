//go:build unix

package diskcheck

import (
	"os"
	"testing"

	"github.com/afsharid/pqcheck/internal/finding"
)

// btrfs reports an anonymous device (0:N) in mountinfo; the source under
// /dev/mapper names the block device through a symlink.
func TestLUKSBtrfsSource(t *testing.T) {
	var calls []call
	s := newSys(t, "linux", nil, "", nil, &calls)
	linuxTree(t, s, miBtrfs, map[string]map[string]string{
		"dm-0":      {"dev": "252:0", "dm/uuid": "CRYPT-LUKS2-35443b9097b04222b8d080df555293e8-luks-abc", "dm/name": "luks-abc", "slaves/nvme0n1p3": ""},
		"nvme0n1p3": {"dev": "259:3"},
	})
	os.MkdirAll(s.Path("/dev/mapper"), 0o755)
	write(t, s.Path("/dev/dm-0"), "")
	if err := os.Symlink("../dm-0", s.Path("/dev/mapper/luks-abc")); err != nil {
		t.Fatal(err)
	}
	f := one(t, s)
	if f.Status != finding.Protected {
		t.Fatalf("%+v", f)
	}
	// A source that resolves outside the block devices is unknown.
	os.Remove(s.Path("/dev/mapper/luks-abc"))
	write(t, s.Path("/dev/other"), "")
	os.Symlink("../other", s.Path("/dev/mapper/luks-abc"))
	if f := one(t, s); f.Status != finding.Unknown {
		t.Fatalf("%+v", f)
	}
}
