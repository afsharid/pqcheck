package diskcheck

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/afsharid/pqcheck/internal/finding"
	"github.com/afsharid/pqcheck/internal/guide"
	"github.com/afsharid/pqcheck/internal/machine"
)

type exitErr int

func (e exitErr) Error() string { return "exit status" }
func (e exitErr) ExitCode() int { return int(e) }

func write(t *testing.T, p, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

type call struct {
	name string
	args []string
}

func newSys(t *testing.T, goos string, env map[string]string, out string, err error, calls *[]call) machine.System {
	return machine.System{
		GOOS: goos, Root: t.TempDir(), Home: "/h",
		Getenv: func(k string) string { return env[k] },
		Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			*calls = append(*calls, call{name, args})
			return []byte(out), err
		},
		// The registry agrees with the environment's SystemRoot when it
		// has one; bitLocker runs manage-bde only when the registry was read.
		RegRead: func(string, string) (string, error) {
			if r := env["SystemRoot"]; r != "" {
				return r, nil
			}
			return "", errors.New("absent")
		},
	}
}

func one(t *testing.T, s machine.System) finding.Finding {
	t.Helper()
	fs := Audit(context.Background(), s)
	if len(fs) != 1 {
		t.Fatalf("%d findings", len(fs))
	}
	f := fs[0]
	if !strings.HasPrefix(f.ID, "disk.") || !strings.Contains(f.Detail, "Only the system volume is reported") {
		t.Fatalf("id %q detail %q", f.ID, f.Detail)
	}
	if f.Status == finding.Protected && f.Evidence == "" {
		t.Fatal("protected without evidence")
	}
	if f.Status != finding.Protected && !strings.HasSuffix(f.Fix, guide.URL("disk")) {
		t.Fatalf("fix %q", f.Fix)
	}
	if f.Status == finding.Unknown && f.Evidence != "" {
		t.Fatalf("unknown with evidence %q", f.Evidence)
	}
	return f
}

func TestFileVault(t *testing.T) {
	cases := []struct {
		name string
		out  string
		err  error
		want finding.Status
	}{
		{"on", "FileVault is On.\n", nil, finding.Protected},
		{"off", "FileVault is Off.\n", exitErr(1), finding.Unprotected},
		{"off with exit 0", "FileVault is Off.\n", nil, finding.Unprotected},
		{"off with exit 2", "FileVault is Off.\n", exitErr(2), finding.Unknown},
		{"on with exit 1", "FileVault is On.\n", exitErr(1), finding.Unknown},
		{"busy", "FileVault is On.\nEncryption in progress: Percent completed = 12\n", exitErr(2), finding.Unknown},
		{"error", "", errors.New("signal: killed"), finding.Unknown},
		{"unparsed", "Error: something\n", exitErr(1), finding.Unknown},
		{"localized", "FileVault est activé.\n", nil, finding.Unknown},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var calls []call
			s := newSys(t, "darwin", nil, c.out, c.err, &calls)
			write(t, s.Path(fdesetup), "")
			f := one(t, s)
			if f.Status != c.want || f.ID != IDFileVault {
				t.Fatalf("%+v", f)
			}
			if len(calls) != 1 || calls[0].name != fdesetup || strings.Join(calls[0].args, " ") != "status" {
				t.Fatalf("calls %+v", calls)
			}
			if f.Status == finding.Unprotected && !strings.Contains(f.Detail, "Apple silicon") {
				t.Fatalf("detail %q", f.Detail)
			}
			if f.Status != finding.Unknown && !strings.Contains(f.Evidence, strings.TrimSpace(c.out)) {
				t.Fatalf("evidence %q", f.Evidence)
			}
		})
	}
	t.Run("missing", func(t *testing.T) {
		var calls []call
		f := one(t, newSys(t, "darwin", nil, "FileVault is On.\n", nil, &calls))
		if f.Status != finding.Unknown || len(calls) != 0 || !strings.Contains(f.Detail, "not found") {
			t.Fatalf("%+v %+v", f, calls)
		}
	})
}

const bdeOn = `BitLocker Drive Encryption: Configuration Tool version 10.0.26100
Copyright (C) 2013 Microsoft Corporation. All rights reserved.

Volume C: [Windows]
[OS Volume]

    Size:                 476.24 GB
    BitLocker Version:    2.0
    Conversion Status:    Fully Encrypted
    Percentage Encrypted: 100.0%
    Encryption Method:    XTS-AES 128
    Protection Status:    Protection On
    Lock Status:          Unlocked
`

func utf16le(s string) string {
	u := utf16.Encode([]rune(s))
	b := []byte{0xff, 0xfe}
	for _, c := range u {
		b = append(b, byte(c), byte(c>>8))
	}
	return string(b)
}

func TestBitLocker(t *testing.T) {
	off := strings.NewReplacer("Fully Encrypted", "Fully Decrypted", "Protection On", "Protection Off", "100.0%", "0.0%").Replace(bdeOn)
	suspended := strings.Replace(bdeOn, "Protection On", "Protection Off", 1)
	env := map[string]string{"SystemRoot": "/win", "SystemDrive": "C:"}
	cases := []struct {
		name string
		out  string
		err  error
		want finding.Status
	}{
		{"on", bdeOn, nil, finding.Protected},
		{"on, CRLF", strings.ReplaceAll(bdeOn, "\n", "\r\n"), nil, finding.Protected},
		{"on, UTF-16", utf16le(strings.ReplaceAll(bdeOn, "\n", "\r\n")), nil, finding.Protected},
		{"off", off, nil, finding.Unprotected},
		{"suspended", suspended, nil, finding.Unknown},
		{"in progress", strings.Replace(bdeOn, "Fully Encrypted", "Encryption in Progress", 1), nil, finding.Unknown},
		{"on but nonzero exit", bdeOn, exitErr(1), finding.Unknown},
		{"access denied", "ERROR: An attempt to access a required resource was denied.\r\nCheck that you have administrative rights on the computer.\r\n", exitErr(-2147024891), finding.Unknown},
		{"localized", strings.NewReplacer("Conversion Status", "Konvertierungsstatus", "Protection Status", "Schutzstatus", "Protection On", "Der Schutz ist aktiviert").Replace(bdeOn), nil, finding.Unknown},
		{"run error", "", errors.New("not found"), finding.Unknown},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var calls []call
			s := newSys(t, "windows", env, c.out, c.err, &calls)
			bin := `/win\System32\manage-bde.exe`
			write(t, s.Path(bin), "")
			f := one(t, s)
			if f.Status != c.want || f.ID != IDBitLocker || f.Client != bin {
				t.Fatalf("%+v", f)
			}
			if len(calls) != 1 || calls[0].name != bin || strings.Join(calls[0].args, " ") != "-status C:" {
				t.Fatalf("calls %+v", calls)
			}
			if f.Status == finding.Protected && !strings.Contains(f.Evidence, "Protection Status: Protection On") {
				t.Fatalf("evidence %q", f.Evidence)
			}
		})
	}
	for name, e := range map[string]map[string]string{
		"relative SystemRoot": {"SystemRoot": `Windows`, "SystemDrive": "C:"},
		"drive-relative":      {"SystemRoot": `C:Windows`, "SystemDrive": "C:"},
		"double slash":        {"SystemRoot": "//win", "SystemDrive": "C:"},
		"odd SystemDrive":     {"SystemRoot": "/win", "SystemDrive": "C: & calc"},
		"no SystemDrive":      {"SystemRoot": "/win"},
		"missing tool":        env,
	} {
		t.Run(name, func(t *testing.T) {
			var calls []call
			f := one(t, newSys(t, "windows", e, bdeOn, nil, &calls))
			if f.Status != finding.Unknown || len(calls) != 0 {
				t.Fatalf("%+v %+v", f, calls)
			}
		})
	}
}

func TestBitLockerSystemRoot(t *testing.T) {
	for name, c := range map[string]struct {
		root, reg string
		regErr    error
		runs      bool
		detail    string
	}{
		"UNC":              {root: `\\srv\share\Windows`, detail: "network path"},
		"forward UNC":      {root: "//srv/share/Windows", detail: "network path"},
		"device":           {root: `\\?\C:\Windows`, detail: "network path"},
		"dot-dot":          {root: `/win\..\x`, detail: "not in a form"},
		"dot-dot slash":    {root: "/win/../x", detail: "not in a form"},
		"registry differs": {root: "/win", reg: `D:\Windows`, detail: "differs from the registry"},
		"registry matches": {root: "/win", reg: `/WIN\`, runs: true},
		"registry unread":  {root: "/win", regErr: errors.New("access denied"), detail: "registry could not be read"},
		"registry not set": {root: "/win", regErr: errors.New("absent"), detail: "registry could not be read"},
	} {
		t.Run(name, func(t *testing.T) {
			var calls []call
			s := newSys(t, "windows", map[string]string{"SystemRoot": c.root, "SystemDrive": "C:"}, bdeOn, nil, &calls)
			var asked []string
			s.RegRead = func(k, v string) (string, error) {
				asked = append(asked, k+" "+v)
				return c.reg, c.regErr
			}
			write(t, s.Path(`/win\System32\manage-bde.exe`), "")
			f := one(t, s)
			if c.runs != (len(calls) == 1) || (c.runs && f.Status != finding.Protected) || (!c.runs && f.Status != finding.Unknown) {
				t.Fatalf("%+v calls %+v", f, calls)
			}
			if !strings.Contains(f.Detail, c.detail) {
				t.Fatalf("detail %q, want %q", f.Detail, c.detail)
			}
			if c.reg != "" && (len(asked) != 1 || asked[0] != regCurrentVersion+" SystemRoot") {
				t.Fatalf("registry reads %q", asked)
			}
		})
	}
}

// Item 13 of review 1: without the registry pqcheck cannot tell the
// machine's SystemRoot from the environment's, so manage-bde is not run.
func TestBitLockerNoRegistryRunsNothing(t *testing.T) {
	var calls []call
	s := newSys(t, "windows", map[string]string{"SystemRoot": "/win", "SystemDrive": "C:"}, bdeOn, nil, &calls)
	s.RegRead = nil
	write(t, s.Path(`/win\System32\manage-bde.exe`), "")
	f := one(t, s)
	if f.Status != finding.Unknown || len(calls) != 0 {
		t.Fatalf("status %s, manage-bde calls %+v; want unknown and none", f.Status, calls)
	}
	if !strings.Contains(f.Detail, "registry could not be read") {
		t.Fatalf("detail %q", f.Detail)
	}
}

func TestDecodeOddUTF16(t *testing.T) {
	even := utf16le("Protection Status: Protection On\r\n")
	if got := decode([]byte(even)); !strings.Contains(got, "Protection On") {
		t.Fatalf("even: %q", got)
	}
	if got := decode([]byte(even + "x")); got != "" {
		t.Fatalf("odd: %q", got)
	}
	var calls []call
	s := newSys(t, "windows", map[string]string{"SystemRoot": "/win", "SystemDrive": "C:"}, utf16le(strings.ReplaceAll(bdeOn, "\n", "\r\n"))+"x", nil, &calls)
	write(t, s.Path(`/win\System32\manage-bde.exe`), "")
	if f := one(t, s); f.Status != finding.Unknown || f.Evidence != "" {
		t.Fatalf("%+v", f)
	}
}

// linuxTree writes mountinfo and the sysfs entries given as
// name -> attributes ("dev", "dm/uuid", "dm/name", "slaves/<x>" as a
// directory).
func linuxTree(t *testing.T, s machine.System, mountinfo string, devs map[string]map[string]string) {
	t.Helper()
	write(t, s.Path("/proc/self/mountinfo"), mountinfo)
	os.MkdirAll(s.Path(sysBlock), 0o755)
	for name, attrs := range devs {
		os.MkdirAll(s.Path(sysBlock, name), 0o755)
		for k, v := range attrs {
			p := s.Path(sysBlock, name, k)
			if strings.HasPrefix(k, "slaves") {
				os.MkdirAll(p, 0o755)
				continue
			}
			write(t, p, v+"\n")
		}
	}
}

const (
	miExt4  = "22 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw\n"
	miDM    = "29 1 252:1 / / rw,relatime shared:1 - ext4 /dev/mapper/vg-root rw\n"
	miBtrfs = "29 1 0:27 /@ / rw,relatime shared:1 - btrfs /dev/mapper/luks-abc rw,subvol=/@\n"
)

func TestLUKS(t *testing.T) {
	luks2 := map[string]string{"dev": "252:0", "dm/uuid": "CRYPT-LUKS2-35443b9097b04222b8d080df555293e8-luks-abc", "dm/name": "luks-abc", "slaves/sda3": ""}
	lvm := map[string]string{"dev": "252:1", "dm/uuid": "LVM-abcdef", "dm/name": "vg-root", "slaves/dm-0": ""}
	part := func(dev string) map[string]string { return map[string]string{"dev": dev} }
	disk := map[string]string{"dev": "8:0", "slaves": ""}
	cases := []struct {
		name      string
		mountinfo string
		devs      map[string]map[string]string
		want      finding.Status
		evidence  []string
	}{
		{"LUKS2 under LVM", miDM, map[string]map[string]string{"dm-1": lvm, "dm-0": luks2, "sda3": part("8:3"), "sda": disk},
			finding.Protected, []string{"dm-0 dm/name luks-abc, dm/uuid CRYPT-LUKS2-…", "dm-1 (vg-root)"}},
		{"LUKS1 directly", "29 1 252:0 / / rw - ext4 /dev/mapper/c rw\n", map[string]map[string]string{
			"dm-0": {"dev": "252:0", "dm/uuid": "CRYPT-LUKS1-e5320421e98e4946b2559d2a6fa05e56-c", "dm/name": "c", "slaves/sda2": ""}, "sda2": part("8:2")},
			finding.Protected, []string{"CRYPT-LUKS1-…"}},
		{"plain partition", miExt4, map[string]map[string]string{"sda2": part("8:2"), "sda": disk},
			finding.Unprotected, []string{"/ is ext4 on /dev/sda2 (8:2)", "chain sda2", "no dm-crypt LUKS layer"}},
		{"LVM without LUKS", miDM, map[string]map[string]string{"dm-1": {"dev": "252:1", "dm/uuid": "LVM-x", "dm/name": "vg-root", "slaves/sda3": ""}, "sda3": part("8:3")},
			finding.Unprotected, nil},
		{"plain dm-crypt", "29 1 252:2 / / rw - ext4 /dev/mapper/pl rw\n", map[string]map[string]string{
			"dm-2": {"dev": "252:2", "dm/uuid": "CRYPT-PLAIN-pl", "dm/name": "pl", "slaves/sda2": ""}, "sda2": part("8:2")},
			finding.Unknown, nil},
		{"LUKS on one leg only", miDM, map[string]map[string]string{
			"dm-1": {"dev": "252:1", "dm/uuid": "LVM-x", "dm/name": "vg-root", "slaves/dm-0": "", "slaves/sdb1": ""},
			"dm-0": luks2, "sda3": part("8:3"), "sdb1": part("8:17")},
			finding.Unknown, nil},
		{"overlay", "100 1 0:52 / / rw - overlay overlay rw,lowerdir=/x\n", map[string]map[string]string{"sda": disk}, finding.Unknown, nil},
		{"tmpfs", "1 1 0:20 / / rw - tmpfs tmpfs rw\n", nil, finding.Unknown, nil},
		{"ZFS", "1 1 0:25 / / rw - zfs rpool/ROOT/ubuntu rw\n", nil, finding.Unknown, nil},
		{"unreadable uuid", miDM, map[string]map[string]string{"dm-1": {"dev": "252:1", "dm/name": "vg-root"}}, finding.Unknown, nil},
		{"dm without slaves directory", miDM, map[string]map[string]string{"dm-1": {"dev": "252:1", "dm/uuid": "LVM-x", "dm/name": "vg-root"}}, finding.Unknown, nil},
		{"slave not in sysfs", miDM, map[string]map[string]string{"dm-1": {"dev": "252:1", "dm/uuid": "LVM-x", "dm/name": "v", "slaves/dm-9": ""}}, finding.Unknown, nil},
		{"no root line", "22 1 8:2 / /home rw - ext4 /dev/sda2 rw\n", map[string]map[string]string{"sda2": part("8:2")}, finding.Unknown, nil},
		{"garbled", "garbage\n", nil, finding.Unknown, nil},
		{"top mount wins", "22 1 8:2 / / rw - ext4 /dev/sda2 rw\n" + miDM, map[string]map[string]string{"dm-1": lvm, "dm-0": luks2, "sda3": part("8:3"), "sda2": part("8:2")},
			finding.Protected, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var calls []call
			s := newSys(t, "linux", nil, "", nil, &calls)
			linuxTree(t, s, c.mountinfo, c.devs)
			f := one(t, s)
			if f.Status != c.want || f.ID != IDLUKS {
				t.Fatalf("%s: %+v", f.Status, f)
			}
			for _, e := range c.evidence {
				if !strings.Contains(f.Evidence, e) {
					t.Errorf("evidence %q lacks %q", f.Evidence, e)
				}
			}
			if strings.Contains(f.Evidence, "35443b90") {
				t.Errorf("evidence carries the UUID: %q", f.Evidence)
			}
			if len(calls) != 0 {
				t.Fatalf("ran %+v", calls)
			}
		})
	}
	t.Run("no mountinfo", func(t *testing.T) {
		var calls []call
		f := one(t, newSys(t, "linux", nil, "", nil, &calls))
		if f.Status != finding.Unknown || !strings.Contains(f.Detail, "mountinfo") {
			t.Fatalf("%+v", f)
		}
	})
}

func TestChainDepth(t *testing.T) {
	var calls []call
	s := newSys(t, "linux", nil, "", nil, &calls)
	devs := map[string]map[string]string{}
	for i := 0; i < 12; i++ {
		devs["dm-"+string(rune('a'+i))] = map[string]string{"dev": "252:" + string(rune('0'+i)), "dm/uuid": "LVM-x", "dm/name": "n", "slaves/dm-" + string(rune('a'+i+1)): ""}
	}
	linuxTree(t, s, "29 1 252:0 / / rw - ext4 /dev/x rw\n", devs)
	if f := one(t, s); f.Status != finding.Unknown || !strings.Contains(f.Detail, "deeper") {
		t.Fatalf("%+v", f)
	}
}

func TestRootMountAndUnescape(t *testing.T) {
	m, ok := rootMount("36 35 98:0 /mnt1 / rw,noatime master:1 shared:2 - ext3 /dev/my\\040disk rw,errors=continue\n")
	if !ok || m.dev != "98:0" || m.fstype != "ext3" || m.source != "/dev/my disk" {
		t.Fatalf("%+v %v", m, ok)
	}
	if _, ok := rootMount("1 1 x:y / / rw - ext4 /dev/a rw\n"); ok {
		t.Fatal("bad major:minor accepted")
	}
	if u := unescape(`a\134b\04`); u != `a\b\04` {
		t.Fatalf("%q", u)
	}
}

func TestOtherSystems(t *testing.T) {
	if fs := Audit(context.Background(), machine.System{GOOS: "freebsd"}); fs != nil {
		t.Fatalf("%+v", fs)
	}
}

func TestRunAllowList(t *testing.T) {
	var calls []call
	s := newSys(t, "darwin", nil, "", nil, &calls)
	bde := `C:\Windows\System32\manage-bde.exe`
	for _, ok := range [][]string{{fdesetup, "status"}, {bde, "-status", "C:"}, {`D:\WINDOWS\system32\Manage-BDE.exe`, "-status", "d:"}} {
		if _, err := run(context.Background(), s, ok[0], ok[1:]...); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range [][]string{
		{fdesetup, "list"}, {fdesetup, "status", "-extended"}, {fdesetup}, {"/tmp/fdesetup", "status"},
		{bde, "-status"}, {bde, "-status", "C:", "-protectors"}, {bde, "-protectors", "-get", "C:"}, {bde, "-off", "C:"},
		{bde, "-status", "C:\\"}, {`C:\x\manage-bde.exe.bak`, "-status", "C:"}, {"/bin/sh", "-c", "true"},
	} {
		if _, err := run(context.Background(), s, bad[0], bad[1:]...); !errors.Is(err, errRefused) {
			t.Errorf("%q not refused: %v", bad, err)
		}
	}
	if len(calls) != 3 {
		t.Fatalf("ran %d commands: %+v", len(calls), calls)
	}
}

// An empty walk is not evidence: protected needs a member device and a
// LUKS layer, else unknown.
func TestLUKSVerdictNeedsLayers(t *testing.T) {
	base := finding.Finding{ID: IDLUKS, Status: finding.Unknown}
	for _, c := range []struct {
		name    string
		members []string
		luks    []string
		want    finding.Status
	}{
		{"no member", nil, []string{"dm-0 dm/name c, dm/uuid CRYPT-LUKS2-…"}, finding.Unknown},
		{"no LUKS layer", []string{"sda2"}, nil, finding.Unknown},
		{"neither", nil, nil, finding.Unknown},
		{"both", []string{"sda2"}, []string{"dm-0 dm/name c, dm/uuid CRYPT-LUKS2-…"}, finding.Protected},
	} {
		f := luksVerdict(base, "/ is btrfs on /dev/x (0:1)", c.members, &walker{luks: c.luks}, true, nil)
		if f.Status != c.want || (c.want == finding.Unknown && (f.Evidence != "" || !strings.Contains(f.Detail, "does not judge"))) {
			t.Errorf("%s: %+v", c.name, f)
		}
	}
}
