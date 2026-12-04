package sshcheck

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// onReplace sets beforeReplace for one test.
func onReplace(t *testing.T, fn func(path string)) {
	t.Helper()
	old := beforeReplace
	beforeReplace = fn
	t.Cleanup(func() { beforeReplace = old })
}

func backupEntries(t *testing.T, home string) []string {
	t.Helper()
	names, _ := filepath.Glob(filepath.Join(home, ".ssh", backupDir, "*"))
	return names
}

// B1. FAKE ssh. The config is edited after pqcheck read it, right before
// the replacement: the edit stays, --apply exits 1 and leaves no backup
// or undo record.
func TestFixFakeEditBeforeReplace(t *testing.T) {
	home, fx, out := oneFake(t)
	cfg := writeCfg(t, home, "KexAlgorithms curve25519-sha256\n")
	const edited = "KexAlgorithms curve25519-sha256\n# the user's edit\n"
	onReplace(t, func(p string) {
		if samePath(p, cfg) {
			if err := os.WriteFile(cfg, []byte(edited), 0o600); err != nil {
				t.Error(err)
			}
		}
	})
	if code := fx.Apply(context.Background()); code != FixExitNotDone {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if got, _ := os.ReadFile(cfg); string(got) != edited {
		t.Fatalf("the edit was overwritten: %q\n%s", got, out)
	}
	if left := backupEntries(t, home); len(left) != 0 || exists(filepath.Join(home, ".ssh", backupDir)) {
		t.Fatalf("left behind: %v\n%s", left, out)
	}
	if !strings.Contains(out.String(), "changed after pqcheck read it") {
		t.Fatalf("output:\n%s", out)
	}
}

// B1. FAKE ssh. There is no config; one appears right before pqcheck
// creates it: it is not overwritten.
func TestFixFakeAppearsBeforeCreate(t *testing.T) {
	home, fx, out := oneFake(t)
	cfg := filepath.Join(home, ".ssh", "config")
	const theirs = "# theirs\n"
	onReplace(t, func(p string) {
		if samePath(p, cfg) {
			if err := os.WriteFile(cfg, []byte(theirs), 0o600); err != nil {
				t.Error(err)
			}
		}
	})
	if code := fx.Apply(context.Background()); code != FixExitNotDone {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if got, _ := os.ReadFile(cfg); string(got) != theirs {
		t.Fatalf("overwritten: %q\n%s", got, out)
	}
	if left := backupEntries(t, home); len(left) != 0 {
		t.Fatalf("left behind: %v\n%s", left, out)
	}
	if !strings.Contains(out.String(), "appeared") {
		t.Fatalf("output:\n%s", out)
	}
}

// B2. FAKE ssh. The client rejects the change, and the file is edited
// while pqcheck confirms: the rollback leaves the file, the backup and
// the record alone and exits 3.
func TestFixFakeEditDuringConfirm(t *testing.T) {
	home, fx, out := oneFake(t)
	cfg := writeCfg(t, home, "Match all\n    KexAlgorithms curve25519-sha256\n")
	inner := runSSH
	edited := ""
	runSSH = func(ctx context.Context, path string, args ...string) ([]byte, []byte, error) {
		if b, err := os.ReadFile(cfg); err == nil && edited == "" && strings.Contains(string(b), "^mlkem") {
			edited = string(b) + "# edited during confirm\n"
			os.WriteFile(cfg, []byte(edited), 0o600)
		}
		return inner(ctx, path, args...)
	}
	t.Cleanup(func() { runSSH = inner })
	if code := fx.Apply(context.Background()); code != FixExitFileOp {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if edited == "" {
		t.Fatal("the file was never written")
	}
	if got, _ := os.ReadFile(cfg); string(got) != edited {
		t.Fatalf("the edit was overwritten: %q\n%s", got, out)
	}
	if n := len(backupEntries(t, home)); n != 2 {
		t.Fatalf("want the backup and the record kept, have %d\n%s", n, out)
	}
	for _, want := range []string{"changed while pqcheck was confirming", "backup: ", ".bak", "the line pqcheck wrote may still be in it"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("output lacks %q:\n%s", want, out)
		}
	}
}

// B3. FAKE ssh. A tampered undo record or backup changes nothing: --undo
// exits 1, names the record, and the home, the config and a neighbouring
// victim file stay byte for byte.
func TestFixFakeUndoRejectsTamperedRecord(t *testing.T) {
	cases := []struct {
		name   string
		tamper func(t *testing.T, rec map[string]any, bak, victim string)
	}{
		{"relative backup", func(t *testing.T, rec map[string]any, bak, victim string) {
			rel, _ := filepath.Rel(filepath.Dir(bak), victim)
			rec["backup"] = rel
		}},
		{"absolute backup", func(t *testing.T, rec map[string]any, bak, victim string) { rec["backup"] = victim }},
		{"symlink backup", func(t *testing.T, rec map[string]any, bak, victim string) {
			os.Remove(bak)
			symlinkOrSkip(t, victim, bak)
		}},
		{"backup sha", func(t *testing.T, rec map[string]any, bak, victim string) {
			os.WriteFile(bak, []byte("KexAlgorithms none-of-yours\n"), 0o600)
		}},
		{"odd mode", func(t *testing.T, rec map[string]any, bak, victim string) { rec["mode"] = 0o4755 }},
		{"version 1", func(t *testing.T, rec map[string]any, bak, victim string) { rec["version"] = 1 }},
		{"backup for a created file", func(t *testing.T, rec map[string]any, bak, victim string) { rec["existed"] = false }},
		// O8(c), D9.
		{"mode 0", func(t *testing.T, rec map[string]any, bak, victim string) { rec["mode"] = 0 }},
		{"other target", func(t *testing.T, rec map[string]any, bak, victim string) { rec["target"] = victim }},
		{"upper-case original sha", func(t *testing.T, rec map[string]any, bak, victim string) {
			rec["original_sha256"] = strings.ToUpper(rec["original_sha256"].(string))
		}},
		{"no original sha", func(t *testing.T, rec map[string]any, bak, victim string) { delete(rec, "original_sha256") }},
		{"written sha not hex", func(t *testing.T, rec map[string]any, bak, victim string) { rec["written_sha256"] = "x" }},
		{"another backup name", func(t *testing.T, rec map[string]any, bak, victim string) {
			rec["backup"] = "config.20000101T000000.000000000Z.bak"
		}},
		// Round 4, C4.
		{"no owner read bit", func(t *testing.T, rec map[string]any, bak, victim string) { rec["mode"] = 0o200 }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			home, fx, out := oneFake(t)
			const orig = "KexAlgorithms curve25519-sha256\n"
			writeCfg(t, home, orig)
			// The victim has the original's content, so its digest matches
			// the record: only the name and file-type checks keep it out.
			victim := writeFile(t, filepath.Join(home, "victim"), orig)
			if code := fx.Apply(context.Background()); code != FixExitOK {
				t.Fatalf("apply exit %d\n%s", code, out)
			}
			recs, _ := filepath.Glob(filepath.Join(home, ".ssh", backupDir, "config.*.json"))
			if len(recs) != 1 {
				t.Fatalf("records %v", recs)
			}
			data, _ := os.ReadFile(recs[0])
			rec := map[string]any{}
			if err := json.Unmarshal(data, &rec); err != nil {
				t.Fatal(err)
			}
			c.tamper(t, rec, filepath.Join(home, ".ssh", backupDir, rec["backup"].(string)), victim)
			data, _ = json.Marshal(rec)
			if err := os.WriteFile(recs[0], data, 0o600); err != nil {
				t.Fatal(err)
			}
			before := tree(t, home)
			out.Reset()
			if code := fx.Undo(context.Background()); code != FixExitNotDone {
				t.Fatalf("undo exit %d\n%s", code, out)
			}
			if after := tree(t, home); after != before {
				t.Fatalf("undo changed something\nbefore:\n%s\nafter:\n%s\n%s", before, after, out)
			}
			if !strings.Contains(out.String(), recs[0]) {
				t.Fatalf("output does not name the record %s:\n%s", recs[0], out)
			}
		})
	}
}

// B3. FAKE ssh, POSIX. A backup directory others can write is refused by
// --apply and by --undo.
func TestFixFakeLooseBackupDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes; Windows ownership and ACLs are not checked (README)")
	}
	home, fx, out := oneFake(t)
	writeCfg(t, home, "KexAlgorithms curve25519-sha256\n")
	bdir := filepath.Join(home, ".ssh", backupDir)
	if err := os.Mkdir(bdir, 0o700); err != nil {
		t.Fatal(err)
	}
	os.Chmod(bdir, 0o777)
	before := tree(t, home)
	if code := fx.Apply(context.Background()); code != FixExitNotDone || tree(t, home) != before || !strings.Contains(out.String(), "writable by group or others") {
		t.Fatalf("apply: exit %d\n%s", code, out)
	}
	os.Chmod(bdir, 0o700)
	if code := fx.Apply(context.Background()); code != FixExitOK {
		t.Fatalf("apply: exit %d\n%s", code, out)
	}
	os.Chmod(bdir, 0o777)
	before = tree(t, home)
	out.Reset()
	if code := fx.Undo(context.Background()); code != FixExitNotDone || tree(t, home) != before || !strings.Contains(out.String(), "writable by group or others") {
		t.Fatalf("undo: exit %d\n%s", code, out)
	}
}

// B4. FAKE ssh. After --apply the client no longer accepts the config (it
// lost the hybrid names): --undo still finds the file and restores it.
func TestFixFakeUndoWhenClientRejectsConfig(t *testing.T) {
	fc := &fakeClient{list: withHybrid, deflt: classicalFirst}
	home := fakeHome(t, map[string]*fakeClient{"/fake/bin/ssh": fc})
	out := &strings.Builder{}
	fx := Fixer{Clients: []string{"/fake/bin/ssh"}, Out: out}
	const orig = "KexAlgorithms curve25519-sha256\n"
	cfg := writeCfg(t, home, orig)
	before := tree(t, home)
	if code := fx.Apply(context.Background()); code != FixExitOK {
		t.Fatalf("apply exit %d\n%s", code, out)
	}
	fc.list = noHybrid
	if _, err := UserConfig(context.Background(), "/fake/bin/ssh"); err == nil {
		t.Fatal("the client still reads the config")
	}
	if code := fx.Undo(context.Background()); code != FixExitOK {
		t.Fatalf("undo exit %d\n%s", code, out)
	}
	if got, _ := os.ReadFile(cfg); string(got) != orig || tree(t, home) != before {
		t.Fatalf("not restored: %q\n%s", got, out)
	}
}

// B5. Two names of a file that does not exist, one through a symlinked
// parent, are the same path; different names below the same parent are
// not.
func TestSamePathMissing(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	symlinkOrSkip(t, dir, link)
	a, b := filepath.Join(dir, ".ssh", "config"), filepath.Join(link, ".ssh", "config")
	if !samePath(a, b) {
		t.Errorf("%s and %s should be the same", a, b)
	}
	if samePath(a, filepath.Join(link, ".ssh", "other")) || samePath(a, filepath.Join(link, "x", ".ssh", "config")) {
		t.Error("different names below the same directory are not the same path")
	}
}

// B5. FAKE ssh. Two clients report the same not-yet-existing file, one
// through a symlinked home: one plan, with the hybrids both list.
func TestFixFakeSameMissingFileTwoSpellings(t *testing.T) {
	a := &fakeClient{list: withHybrid, deflt: classicalFirst}
	b := &fakeClient{list: []string{"curve25519-sha256", "mlkem768x25519-sha256"}, deflt: classicalFirst}
	home := fakeHome(t, map[string]*fakeClient{"/fake/bin/ssh": a, "/fake/other/ssh": b})
	link := filepath.Join(t.TempDir(), "home")
	symlinkOrSkip(t, home, link)
	b.home = link
	out := &strings.Builder{}
	fx := Fixer{Clients: []string{"/fake/bin/ssh", "/fake/other/ssh"}, Out: out}
	plans, err := fx.Plan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(plans) != 1 || len(plans[0].Clients) != 2 || !slices.Equal(plans[0].Hybrids, []string{"mlkem768x25519-sha256"}) {
		for _, p := range plans {
			fx.printPlan(p)
		}
		t.Fatalf("want one plan for both clients with the common hybrid\n%s", out)
	}
}

// B5. FAKE ssh. One client cannot read the config, and --ssh names the
// other: nothing is written, the reason names the broken client, and the
// line to add by hand has the hybrids both list.
func TestFixFakeBrokenClientRefusesAll(t *testing.T) {
	a := &fakeClient{list: withHybrid, deflt: classicalFirst}
	b := &fakeClient{list: []string{"curve25519-sha256", "ecdh-sha2-nistp256", "mlkem768x25519-sha256"}, deflt: classicalFirst}
	home := fakeHome(t, map[string]*fakeClient{"/fake/bin/ssh": a, "/fake/broken/ssh": b})
	writeCfg(t, home, "KexAlgorithms curve25519-sha256,sntrup761x25519-sha512\n")
	out := &strings.Builder{}
	fx := Fixer{Clients: []string{"/fake/bin/ssh", "/fake/broken/ssh"}, SSH: "/fake/bin/ssh", Out: out}
	before := tree(t, home)
	if code := fx.Apply(context.Background()); code != FixExitNotDone {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if tree(t, home) != before {
		t.Fatalf("something was written\n%s", out)
	}
	for _, want := range []string{"/fake/broken/ssh", "changes no file", "KexAlgorithms ^mlkem768x25519-sha256\n"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("output lacks %q:\n%s", want, out)
		}
	}
}

// B6. Every system: the rule on Windows paths.
func TestInSystemTree(t *testing.T) {
	roots := []string{`C:\Windows`, `c:/ProgramData/`, `C:\Program Files`, "", "relative"}
	for p, want := range map[string]bool{
		`C:\Windows`:                  true,
		`c:\windows\System32\config`:  true,
		`\\?\C:\Windows\x`:            true,
		`C:\ProgramData\ssh`:          true,
		`C:\Program Files\Git`:        true,
		`C:\Program Files (x86)\Git`:  false,
		`C:\WindowsApps`:              false,
		`C:\Users\me`:                 false,
		`D:\Windows`:                  false,
		`C:\Windows\..\Users\me\.ssh`: false,
		`relative\x`:                  false,
	} {
		if got := inSystemTree(p, roots); got != want {
			t.Errorf("inSystemTree(%q) = %v, want %v", p, got, want)
		}
	}
}

// B6. FAKE ssh, every system. The client's home is a system directory
// (systemRoots is replaced) and not the account's: --apply refuses and
// writes nothing; the plan says where the home comes from.
func TestFixFakeHomeInSystemTree(t *testing.T) {
	sys := t.TempDir()
	cfg := writeFile(t, filepath.Join(sys, ".ssh", "config"), "KexAlgorithms curve25519-sha256\n")
	fc := &fakeClient{list: withHybrid, deflt: classicalFirst}
	fakeHome(t, map[string]*fakeClient{"/fake/bin/ssh": fc})
	fc.home, fc.cfg = sys, cfg
	setEnvHome(t, sys)
	old := systemRoots
	systemRoots = func() []string { return []string{sys} }
	t.Cleanup(func() { systemRoots = old })
	out := &strings.Builder{}
	fx := Fixer{Clients: []string{"/fake/bin/ssh"}, Out: out}
	before := tree(t, sys)
	if code := fx.Apply(context.Background()); code != FixExitNotDone {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if tree(t, sys) != before {
		t.Fatalf("written\n%s", out)
	}
	for _, want := range []string{"is not this account's home", "Windows system directory"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("output lacks %q:\n%s", want, out)
		}
	}
}

// B6. Windows only (CI). A FAKE client reports %SystemRoot% as its home:
// --apply exits 1 and creates no %SystemRoot%\.ssh.
func TestFixFakeSystemRootHomeWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows")
	}
	t.Logf("system roots: %q", systemRoots())
	root := os.Getenv("SystemRoot")
	if root == "" {
		t.Skip("no SystemRoot")
	}
	sshDir := filepath.Join(root, ".ssh")
	if exists(sshDir) {
		t.Skipf("%s exists already", sshDir)
	}
	t.Cleanup(func() { os.RemoveAll(sshDir) })
	fc := &fakeClient{list: withHybrid, deflt: classicalFirst}
	fakeHome(t, map[string]*fakeClient{"/fake/bin/ssh": fc})
	fc.home = root
	setEnvHome(t, root) // past the environment home check, to systemHome
	out := &strings.Builder{}
	fx := Fixer{Clients: []string{"/fake/bin/ssh"}, Out: out}
	code := fx.Apply(context.Background())
	t.Logf("output:\n%s", out)
	if code != FixExitNotDone || exists(sshDir) {
		t.Fatalf("exit %d, %s exists: %v", code, sshDir, exists(sshDir))
	}
}

// B7. Every system: how each case is written.
func TestWriteStyle(t *testing.T) {
	for _, c := range []struct {
		goos   string
		exists bool
		want   string
	}{
		{"windows", true, styleInPlace}, {"windows", false, styleCreate},
		{"linux", true, styleRename}, {"darwin", true, styleRename}, {"linux", false, styleCreate},
	} {
		if got := writeStyle(c.goos, c.exists); got != c.want {
			t.Errorf("writeStyle(%s, %v) = %s, want %s", c.goos, c.exists, got, c.want)
		}
	}
}

// B7. Every system: writeInPlace keeps the file (a hard link sees the new
// bytes) and refuses a file whose sha256 differs.
func TestWriteInPlace(t *testing.T) {
	dir := t.TempDir()
	p := writeFile(t, filepath.Join(dir, "config"), "old\n")
	link := filepath.Join(dir, "link")
	if err := os.Link(p, link); err != nil {
		t.Skipf("no hard link: %v", err)
	}
	if err := writeInPlace(p, sum([]byte("other\n")), nil, []byte("new\n")); !errors.Is(err, errChanged) {
		t.Fatalf("sha mismatch: %v", err)
	}
	if got, _ := os.ReadFile(p); string(got) != "old\n" {
		t.Fatalf("written after a mismatch: %q", got)
	}
	if err := writeInPlace(p, sum([]byte("old\n")), nil, []byte("new, longer\n")); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(link); string(got) != "new, longer\n" {
		t.Fatalf("the link reads %q: not the same file", got)
	}
	if err := writeInPlace(p, sum([]byte("new, longer\n")), nil, []byte("x\n")); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(p); string(got) != "x\n" {
		t.Fatalf("not truncated: %q", got)
	}
}
