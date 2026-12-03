package diskcheck

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/afsharid/pqcheck/internal/finding"
	"github.com/afsharid/pqcheck/internal/guide"
	"github.com/afsharid/pqcheck/internal/machine"
	"github.com/afsharid/pqcheck/internal/regfile"
)

// cryptsetup names a mapping's device-mapper UUID
// "CRYPT-<devicetype>-[<uuid>-]<device name>" (lib/libdevmapper.c); LUKS
// devices have the types LUKS1 and LUKS2 (docs/FACTS.md, "LUKS").
var luksPrefixes = []string{"CRYPT-LUKS1-", "CRYPT-LUKS2-"}

const cryptPrefix = "CRYPT-"

// maxDepth bounds the slaves chain followed below the root device.
const maxDepth = 8

const sysBlock = "/sys/class/block"

// sysBtrfs holds one directory per mounted btrfs, named by its UUID, with
// devices/ (a link per member block device, Linux 5.6) and devinfo/ (a
// directory per member device ID, Linux 5.6) (btrfs-progs
// Documentation/ch-sysfs.rst; fs/btrfs/sysfs.c btrfs_sysfs_add_device;
// docs/FACTS.md, "btrfs members").
const sysBtrfs = "/sys/fs/btrfs"

func luks(s machine.System) finding.Finding {
	f := finding.Finding{ID: IDLUKS, Title: "LUKS on the system volume", Status: finding.Unknown}
	data, err := regfile.ReadFile(s.Path("/proc/self/mountinfo"), 4<<20)
	if err != nil {
		f.Detail = "cannot read /proc/self/mountinfo: " + err.Error() + "."
		return f
	}
	m, ok := rootMount(string(data))
	if !ok {
		f.Detail = "/proc/self/mountinfo has no line pqcheck reads for /."
		return f
	}
	where := fmt.Sprintf("/ is %s on %s (%s)", m.fstype, m.source, m.dev)
	name, err := blockName(s, m)
	if err != nil {
		f.Detail = where + ", which pqcheck cannot follow to a block device: " + err.Error() + "."
		return f
	}
	members := []string{name}
	if m.fstype == "btrfs" {
		all, err := btrfsMembers(s, name)
		if err != nil {
			f.Detail = where + ", resolved to " + name + ", whose btrfs member devices pqcheck cannot list: " + err.Error() + "."
			return f
		}
		members = all
		where += fmt.Sprintf("; the btrfs has %d member device(s): %s", len(all), strings.Join(all, ", "))
	}
	w := &walker{s: s}
	covered, err := true, error(nil)
	for _, mem := range members {
		var c bool
		if c, err = w.visit(mem, 0); err != nil {
			break
		}
		covered = covered && c
	}
	return luksVerdict(f, where, members, w, covered, err)
}

// luksVerdict judges the walk. protected needs at least one member device
// and at least one LUKS layer seen, besides every path being covered: an
// empty walk is not evidence.
func luksVerdict(f finding.Finding, where string, members []string, w *walker, covered bool, err error) finding.Finding {
	chain := strings.Join(w.chain, ", ")
	switch {
	case err != nil:
		f.Detail = fmt.Sprintf("%s; reading its device chain (%s) failed: %v.", where, chain, err)
	case covered && (len(members) == 0 || len(w.luks) == 0):
		f.Detail = fmt.Sprintf("%s; chain %s; pqcheck saw %d member device(s) and %d LUKS layer(s), which shows nothing, so it does not judge.", where, chain, len(members), len(w.luks))
	case covered:
		f.Status = finding.Protected
		f.Evidence = fmt.Sprintf("%s; chain %s; %s", where, chain, strings.Join(w.luks, "; "))
	case len(w.luks) > 0 || len(w.other) > 0:
		f.Detail = fmt.Sprintf("%s; chain %s; dm-crypt layers %s cover only part of it or are not LUKS.", where, chain, strings.Join(append(w.luks, w.other...), "; "))
	default:
		f.Status = finding.Unprotected
		f.Evidence = fmt.Sprintf("%s; chain %s; no dm-crypt LUKS layer", where, chain)
		f.Fix = guide.Fix("encrypting an existing system volume usually means reinstalling with disk encryption on", "disk")
	}
	return f
}

type mount struct{ dev, fstype, source string }

// rootMount returns the last mount of "/" in mountinfo, the one on top
// (proc(5), Documentation/filesystems/proc.rst 3.5): fields are mount ID,
// parent ID, major:minor, root, mount point, options, optional fields,
// "-", filesystem type, mount source, super options.
func rootMount(data string) (mount, bool) {
	var m mount
	found := false
	for _, line := range strings.Split(data, "\n") {
		fs := strings.Fields(line)
		sep := -1
		for i := 6; i < len(fs); i++ {
			if fs[i] == "-" {
				sep = i
				break
			}
		}
		if sep < 0 || sep+2 >= len(fs) || fs[4] != "/" {
			continue
		}
		m, found = mount{dev: fs[2], fstype: fs[sep+1], source: unescape(fs[sep+2])}, true
	}
	return m, found && validDev(m.dev)
}

func validDev(d string) bool {
	a, b, ok := strings.Cut(d, ":")
	_, e1 := strconv.ParseUint(a, 10, 32)
	_, e2 := strconv.ParseUint(b, 10, 32)
	return ok && e1 == nil && e2 == nil
}

// unescape undoes mountinfo's octal escapes (\040 for a space).
func unescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// blockName finds the block device of m under /sys/class/block: the one
// whose dev attribute is m's major:minor, or, when there is none (btrfs
// reports an anonymous device), the one m's /dev source resolves to.
func blockName(s machine.System, m mount) (string, error) {
	entries, err := os.ReadDir(s.Path(sysBlock))
	if err != nil {
		return "", err
	}
	for _, e := range entries {
		if d, err := readAttr(s, e.Name(), "dev"); err == nil && d == m.dev {
			return e.Name(), nil
		}
	}
	if !strings.HasPrefix(m.source, "/dev/") {
		return "", fmt.Errorf("no block device has %s, and the source is not under /dev", m.dev)
	}
	r, err := filepath.EvalSymlinks(s.Path(m.source))
	if err != nil {
		return "", err
	}
	name := filepath.Base(r)
	if _, err := os.Stat(s.Path(sysBlock, name)); err != nil {
		return "", fmt.Errorf("%s resolves to %s, which is not in %s", m.source, name, sysBlock)
	}
	return name, nil
}

func readAttr(s machine.System, name string, attr ...string) (string, error) {
	b, err := regfile.ReadFile(s.Path(append([]string{sysBlock, name}, attr...)...), 4096)
	return strings.TrimSpace(string(b)), err
}

type walker struct {
	s     machine.System
	chain []string // each device visited, with its dm name
	luks  []string // LUKS layers: device, dm name, uuid prefix
	other []string // other dm-crypt layers
}

// visit reports whether every path from name down to its leaves passes
// through a LUKS layer.
func (w *walker) visit(name string, depth int) (bool, error) {
	if depth > maxDepth {
		return false, fmt.Errorf("chain deeper than %d", maxDepth)
	}
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		return false, fmt.Errorf("odd device name %q", name)
	}
	dir := w.s.Path(sysBlock, name)
	if _, err := os.Stat(dir); err != nil {
		return false, err
	}
	_, derr := os.Stat(filepath.Join(dir, "dm"))
	isDM := derr == nil
	if !isDM {
		w.chain = append(w.chain, name)
	} else {
		uuid, err := readAttr(w.s, name, "dm", "uuid")
		if err != nil {
			return false, err
		}
		dmName, _ := readAttr(w.s, name, "dm", "name")
		w.chain = append(w.chain, fmt.Sprintf("%s (%s)", name, dmName))
		for _, p := range luksPrefixes {
			if strings.HasPrefix(uuid, p) {
				w.luks = append(w.luks, fmt.Sprintf("%s dm/name %s, dm/uuid %s…", name, dmName, p))
				return true, nil
			}
		}
		if strings.HasPrefix(uuid, cryptPrefix) {
			typ, _, _ := strings.Cut(uuid[len(cryptPrefix):], "-")
			w.other = append(w.other, fmt.Sprintf("%s dm/uuid %s%s-…", name, cryptPrefix, typ))
		}
	}
	entries, err := os.ReadDir(filepath.Join(dir, "slaves"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && !isDM {
			return false, nil // a partition: no slaves directory
		}
		return false, err
	}
	if len(entries) == 0 {
		return false, nil
	}
	all := true
	for _, e := range entries {
		c, err := w.visit(e.Name(), depth+1)
		if err != nil {
			return false, err
		}
		all = all && c
	}
	return all, nil
}

// btrfsMembers finds the one mounted btrfs whose devices/ holds a link
// named name and returns every member link; the filesystem UUID is not
// returned, so it never reaches a finding. A member without
// a block device has a devinfo/ entry but no devices/ link, so a count
// that differs is an error: pqcheck cannot see that member.
func btrfsMembers(s machine.System, name string) ([]string, error) {
	entries, err := os.ReadDir(s.Path(sysBtrfs))
	if err != nil {
		return nil, err
	}
	var fsids []string
	for _, e := range entries {
		if e.Name() == "features" || !e.IsDir() {
			continue
		}
		if _, err := os.Lstat(s.Path(sysBtrfs, e.Name(), "devices", name)); err == nil {
			fsids = append(fsids, e.Name())
		}
	}
	if len(fsids) != 1 {
		return nil, fmt.Errorf("%d filesystems in %s list %s", len(fsids), sysBtrfs, name)
	}
	dir := s.Path(sysBtrfs, fsids[0])
	links, err := os.ReadDir(filepath.Join(dir, "devices"))
	if err != nil {
		return nil, fmt.Errorf("its devices directory: %w", bare(err))
	}
	ids, err := os.ReadDir(filepath.Join(dir, "devinfo"))
	if err != nil {
		return nil, fmt.Errorf("its devinfo directory: %w", bare(err))
	}
	if len(ids) != len(links) {
		return nil, fmt.Errorf("it has %d devinfo entries but %d devices links", len(ids), len(links))
	}
	var out []string
	for _, l := range links {
		out = append(out, l.Name())
	}
	return out, nil
}

// bare drops the path from a file error, so the filesystem UUID in it
// stays out of the finding.
func bare(err error) error {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}
