//go:build unix

package diskcheck

import (
	"os"
	"strings"
	"testing"

	"github.com/afsharid/pqcheck/internal/finding"
)

// btrfsTree adds /sys/fs/btrfs/<fsid> with a devices/ entry per link and
// ids devinfo/ entries.
func btrfsTree(t *testing.T, s interface{ Path(...string) string }, fsid string, links []string, ids int) {
	t.Helper()
	for _, l := range links {
		write(t, s.Path(sysBtrfs, fsid, "devices", l), "")
	}
	for i := 1; i <= ids; i++ {
		os.MkdirAll(s.Path(sysBtrfs, fsid, "devinfo", string(rune('0'+i))), 0o755)
	}
}

// btrfs reports an anonymous device (0:N) in mountinfo; the source under
// /dev/mapper names one member through a symlink, and
// /sys/fs/btrfs/<fsid>/devices names every member.
func TestLUKSBtrfs(t *testing.T) {
	const fsid = "6f0c3a1e-0000-4000-8000-000000000001"
	luks := func(n, slave string) map[string]string {
		return map[string]string{"dev": "252:" + n[len(n)-1:], "dm/uuid": "CRYPT-LUKS2-35443b9097b04222b8d080df555293e8-luks-" + n, "dm/name": "luks-" + n, "slaves/" + slave: ""}
	}
	base := map[string]map[string]string{
		"dm-0": luks("dm-0", "nvme0n1p3"), "nvme0n1p3": {"dev": "259:3"},
		"dm-1": luks("dm-1", "sdb1"), "sdb1": {"dev": "8:17"}, "sdc1": {"dev": "8:33"},
	}
	cases := []struct {
		name  string
		setup func(s interface{ Path(...string) string })
		want  finding.Status
		text  string
	}{
		{"one LUKS member", func(s interface{ Path(...string) string }) { btrfsTree(t, s, fsid, []string{"dm-0"}, 1) },
			finding.Protected, "1 member device(s): dm-0"},
		{"two LUKS members", func(s interface{ Path(...string) string }) { btrfsTree(t, s, fsid, []string{"dm-0", "dm-1"}, 2) },
			finding.Protected, "2 member device(s): dm-0, dm-1"},
		{"second member plain", func(s interface{ Path(...string) string }) { btrfsTree(t, s, fsid, []string{"dm-0", "sdc1"}, 2) },
			finding.Unknown, "cover only part"},
		{"member without a block device", func(s interface{ Path(...string) string }) { btrfsTree(t, s, fsid, []string{"dm-0"}, 2) },
			finding.Unknown, "2 devinfo entries but 1 devices links"},
		{"no btrfs in sysfs", func(s interface{ Path(...string) string }) {}, finding.Unknown, "cannot list"},
		{"two filesystems list it", func(s interface{ Path(...string) string }) {
			btrfsTree(t, s, fsid, []string{"dm-0"}, 1)
			btrfsTree(t, s, "6f0c3a1e-0000-4000-8000-000000000002", []string{"dm-0"}, 1)
		}, finding.Unknown, "2 filesystems"},
		{"no devinfo", func(s interface{ Path(...string) string }) { write(t, s.Path(sysBtrfs, fsid, "devices", "dm-0"), "") },
			finding.Unknown, "devinfo"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var calls []call
			s := newSys(t, "linux", nil, "", nil, &calls)
			linuxTree(t, s, miBtrfs, base)
			os.MkdirAll(s.Path("/dev/mapper"), 0o755)
			write(t, s.Path("/dev/dm-0"), "")
			if err := os.Symlink("../dm-0", s.Path("/dev/mapper/luks-abc")); err != nil {
				t.Fatal(err)
			}
			c.setup(s)
			f := one(t, s)
			if f.Status != c.want || !strings.Contains(f.Evidence+f.Detail, c.text) {
				t.Fatalf("%s: %+v", f.Status, f)
			}
			if strings.Contains(f.Evidence+f.Detail, fsid) {
				t.Fatalf("finding carries the filesystem UUID: %+v", f)
			}
		})
	}
	t.Run("plain members", func(t *testing.T) {
		var calls []call
		s := newSys(t, "linux", nil, "", nil, &calls)
		linuxTree(t, s, "29 1 0:27 /@ / rw - btrfs /dev/sdb1 rw\n", base)
		btrfsTree(t, s, fsid, []string{"sdb1", "sdc1"}, 2)
		write(t, s.Path("/dev/sdb1"), "")
		if f := one(t, s); f.Status != finding.Unprotected || !strings.Contains(f.Evidence, "chain sdb1, sdc1") {
			t.Fatalf("%+v", f)
		}
	})
	// A source that resolves outside the block devices is unknown.
	t.Run("source outside", func(t *testing.T) {
		var calls []call
		s := newSys(t, "linux", nil, "", nil, &calls)
		linuxTree(t, s, miBtrfs, base)
		btrfsTree(t, s, fsid, []string{"dm-0"}, 1)
		os.MkdirAll(s.Path("/dev/mapper"), 0o755)
		write(t, s.Path("/dev/other"), "")
		os.Symlink("../other", s.Path("/dev/mapper/luks-abc"))
		if f := one(t, s); f.Status != finding.Unknown {
			t.Fatalf("%+v", f)
		}
	})
}
