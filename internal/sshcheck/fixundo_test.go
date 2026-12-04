package sshcheck

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// setRoots replaces systemRoots for one test.
func setRoots(t *testing.T, roots ...string) {
	t.Helper()
	old := systemRoots
	systemRoots = func() []string { return roots }
	t.Cleanup(func() { systemRoots = old })
}

// inPlaceEverywhere makes replaceFile take the Windows write styles on
// this system.
func inPlaceEverywhere(t *testing.T) {
	t.Helper()
	old := styleFor
	styleFor = func(exists bool) string { return writeStyle("windows", exists) }
	t.Cleanup(func() { styleFor = old })
}

// onInPlace replaces the steps of writeInPlace for one test.
func onInPlace(t *testing.T, overwrite func(n int, f *os.File, data []byte) error, close func(f *os.File) error) {
	t.Helper()
	old := inPlaceOps
	n := 0
	if overwrite != nil {
		inPlaceOps.overwrite = func(f *os.File, data []byte) error { n++; return overwrite(n, f, data) }
	}
	if close != nil {
		inPlaceOps.close = close
	}
	t.Cleanup(func() { inPlaceOps = old })
}

// halfWrite truncates f and writes half of data, as a failing disk might.
func halfWrite(f *os.File, data []byte) error {
	f.Truncate(0)
	f.WriteAt(data[:len(data)/2], 0)
	return errors.New("injected write failure")
}

// rewriteRecord applies edit to the only undo record under home.
func rewriteRecord(t *testing.T, home string, edit func(rec map[string]any)) string {
	t.Helper()
	recs, _ := filepath.Glob(filepath.Join(home, ".ssh", backupDir, "config.*.json"))
	if len(recs) != 1 {
		t.Fatalf("records %v", recs)
	}
	data, _ := os.ReadFile(recs[0])
	rec := map[string]any{}
	if err := json.Unmarshal(data, &rec); err != nil {
		t.Fatal(err)
	}
	edit(rec)
	data, _ = json.Marshal(rec)
	if err := os.WriteFile(recs[0], data, 0o600); err != nil {
		t.Fatal(err)
	}
	return recs[0]
}

// Y1. FAKE ssh. A tampered record names a target other than the config
// --undo checked: restore works on the checked path only, and the other
// directory, which holds a backup that would pass, stays byte for byte.
func TestFixFakeUndoRecordTargetElsewhere(t *testing.T) {
	const orig = "KexAlgorithms curve25519-sha256\n"
	setup := func(t *testing.T) (home, cfg string, fx Fixer, out *strings.Builder, written []byte, bak string) {
		home, fx, out = oneFake(t)
		cfg = writeCfg(t, home, orig)
		if code := fx.Apply(context.Background()); code != FixExitOK {
			t.Fatalf("apply exit %d\n%s", code, out)
		}
		written, _ = os.ReadFile(cfg)
		baks, _ := filepath.Glob(filepath.Join(home, ".ssh", backupDir, "config.*.bak"))
		if len(baks) != 1 {
			t.Fatalf("backups %v", baks)
		}
		return home, cfg, fx, out, written, filepath.Base(baks[0])
	}
	// plant puts, under dir, a .ssh/config and a backup that the record
	// would accept, so only the target rule keeps restore out of dir.
	plant := func(t *testing.T, dir, bak string) {
		writeFile(t, filepath.Join(dir, ".ssh", backupDir, bak), orig)
	}

	t.Run("hard link", func(t *testing.T) {
		home, cfg, fx, out, _, bak := setup(t)
		other := t.TempDir()
		os.MkdirAll(filepath.Join(other, ".ssh"), 0o700)
		link := filepath.Join(other, ".ssh", "config")
		if err := os.Link(cfg, link); err != nil {
			t.Skipf("no hard link: %v", err)
		}
		plant(t, other, bak)
		rewriteRecord(t, home, func(rec map[string]any) { rec["target"] = link })
		otherBackups := tree(t, filepath.Join(other, ".ssh", backupDir))
		out.Reset()
		code := fx.Undo(context.Background())
		if got := tree(t, filepath.Join(other, ".ssh", backupDir)); got != otherBackups {
			t.Fatalf("the other directory's backup changed (exit %d)\nbefore:\n%s\nafter:\n%s\n%s", code, otherBackups, got, out)
		}
		if !exists(link) {
			t.Fatalf("the hard link was removed or replaced\n%s", out)
		}
		if got, _ := os.ReadFile(cfg); code == FixExitOK && string(got) != orig {
			t.Fatalf("exit 0 but the checked config is %q\n%s", got, out)
		}
	})

	t.Run("dotdot through a symlink", func(t *testing.T) {
		home, cfg, fx, out, written, bak := setup(t)
		other := t.TempDir()
		os.MkdirAll(filepath.Join(other, "sub"), 0o700)
		symlinkOrSkip(t, filepath.Join(other, "sub"), filepath.Join(home, "work"))
		// <home>/work/.. is <other> to the system and <home> to filepath.Clean.
		writeFile(t, filepath.Join(other, ".ssh", "config"), string(written))
		plant(t, other, bak)
		rec := rewriteRecord(t, home, func(rec map[string]any) {
			rec["target"] = filepath.Join(home, "work") + string(filepath.Separator) + ".." + string(filepath.Separator) + filepath.Join(".ssh", "config")
		})
		beforeHome, beforeOther := tree(t, home), tree(t, other)
		out.Reset()
		code := fx.Undo(context.Background())
		if runtime.GOOS == "windows" {
			// Windows removes ".." and the element before it as text
			// before it opens a path (docs/FACTS.md): the target names the
			// checked config, which is restored; <other> is not touched.
			if code != FixExitOK {
				t.Fatalf("Windows: exit %d\n%s", code, out)
			}
			if got, _ := os.ReadFile(cfg); string(got) != orig {
				t.Fatalf("Windows: the checked config is %q\n%s", got, out)
			}
			if tree(t, other) != beforeOther {
				t.Fatalf("Windows: the other directory changed\n%s", out)
			}
			return
		}
		// POSIX resolves ".." after following work: the target is
		// <other>/.ssh/config, another file, so the record is refused.
		if code != FixExitNotDone {
			t.Fatalf("exit %d\n%s", code, out)
		}
		if tree(t, home) != beforeHome || tree(t, other) != beforeOther || !strings.Contains(out.String(), rec) {
			t.Fatalf("something changed, or the record is not named\n%s", out)
		}
	})

	t.Run("dotdot through a plain directory", func(t *testing.T) {
		home, cfg, fx, out, _, _ := setup(t)
		rewriteRecord(t, home, func(rec map[string]any) {
			rec["target"] = filepath.Join(home, ".ssh") + string(filepath.Separator) + ".." + string(filepath.Separator) + filepath.Join(".ssh", "config")
		})
		if code := fx.Undo(context.Background()); code != FixExitOK {
			t.Fatalf("exit %d\n%s", code, out)
		}
		if got, _ := os.ReadFile(cfg); string(got) != orig {
			t.Fatalf("got %q", got)
		}
	})
}

// Y1. A name with ".." through a symlink: on POSIX it is not the name
// filepath.Clean makes of it, whether the file exists or not; on Windows,
// which removes ".." as text, an existing file is the same.
func TestSamePathDotDot(t *testing.T) {
	home, other := t.TempDir(), t.TempDir()
	os.MkdirAll(filepath.Join(other, "sub"), 0o700)
	symlinkOrSkip(t, filepath.Join(other, "sub"), filepath.Join(home, "work"))
	sep := string(filepath.Separator)
	viaLink := filepath.Join(home, "work") + sep + ".." + sep + filepath.Join(".ssh", "config")
	direct := filepath.Join(home, ".ssh", "config")
	if samePath(viaLink, direct) {
		t.Error("missing files: the same")
	}
	writeFile(t, direct, "a\n")
	writeFile(t, filepath.Join(other, ".ssh", "config"), "a\n")
	if got, want := samePath(viaLink, direct), runtime.GOOS == "windows"; got != want {
		t.Errorf("existing files: samePath %v, want %v on %s", got, want, runtime.GOOS)
	}
	if !samePath(filepath.Join(home, ".ssh")+sep+".."+sep+filepath.Join(".ssh", "config"), direct) {
		t.Error(".. through a plain directory: not the same")
	}
}

// Y2. FAKE ssh, every system, the Windows in-place write. Each failure
// after the truncation: --apply keeps the backup and record unless the old
// bytes were put back and read back.
func TestFixFakeInPlaceFailures(t *testing.T) {
	const orig = "KexAlgorithms curve25519-sha256\n"
	cases := []struct {
		name      string
		overwrite func(n int, f *os.File, data []byte) error
		close     func(f *os.File) error
		code      int
		kept      bool // backup and record
		want      string
	}{
		{"write fails, old bytes back", func(n int, f *os.File, data []byte) error {
			if n == 1 {
				return halfWrite(f, data)
			}
			return overwrite(f, data)
		}, nil, FixExitNotDone, false, "not written: injected write failure"},
		{"write fails, putting back fails", func(n int, f *os.File, data []byte) error {
			return halfWrite(f, data)
		}, nil, FixExitFileOp, true, "putting the old bytes back failed"},
		{"write fails, put back reads back wrong", func(n int, f *os.File, data []byte) error {
			if n == 1 {
				return halfWrite(f, data)
			}
			f.Truncate(0)
			_, err := f.WriteAt([]byte("# not the old bytes\n"), 0)
			return err
		}, nil, FixExitFileOp, true, "does not read back as before"},
		{"close fails after the write", nil, func(f *os.File) error {
			f.Close()
			return errors.New("injected close failure")
		}, FixExitFileOp, true, "closing"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			inPlaceEverywhere(t)
			home, fx, out := oneFake(t)
			cfg := writeCfg(t, home, orig)
			onInPlace(t, c.overwrite, c.close)
			if code := fx.Apply(context.Background()); code != c.code {
				t.Fatalf("exit %d, want %d\n%s", code, c.code, out)
			}
			if !strings.Contains(out.String(), c.want) {
				t.Fatalf("output lacks %q:\n%s", c.want, out)
			}
			n := len(backupEntries(t, home))
			if c.kept != (n == 2) || (!c.kept && n != 0) {
				t.Fatalf("%d backup entries, kept=%v\n%s", n, c.kept, out)
			}
			if !c.kept {
				if got, _ := os.ReadFile(cfg); string(got) != orig {
					t.Fatalf("not the old bytes: %q", got)
				}
				return
			}
			if !strings.Contains(out.String(), "CHECK") || !strings.Contains(out.String(), ".bak") {
				t.Fatalf("no CHECK line with the backup\n%s", out)
			}
			if c.name == "close fails after the write" {
				inPlaceOps.close = (*os.File).Close
				out.Reset()
				if code := fx.Undo(context.Background()); code != FixExitOK {
					t.Fatalf("undo exit %d\n%s", code, out)
				}
				if got, _ := os.ReadFile(cfg); string(got) != orig {
					t.Fatalf("undo gave %q\n%s", got, out)
				}
			}
		})
	}
}

// Y3. FAKE ssh. A backup or undo record with this run's name exists
// already: --apply writes nothing and removes nothing it did not create.
func TestFixFakeBackupNameTaken(t *testing.T) {
	stamp := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	ts := stamp.Format(stampLayout)
	for _, name := range []string{"config." + ts + ".bak", "config." + ts + ".json"} {
		t.Run(name, func(t *testing.T) {
			home, fx, out := oneFake(t)
			fx.Now = func() time.Time { return stamp }
			const orig = "KexAlgorithms curve25519-sha256\n"
			cfg := writeCfg(t, home, orig)
			theirs := writeFile(t, filepath.Join(home, ".ssh", backupDir, name), "# someone else's\n")
			if code := fx.Apply(context.Background()); code != FixExitNotDone || !strings.Contains(out.String(), "not written") {
				t.Fatalf("exit %d\n%s", code, out)
			}
			if got, err := os.ReadFile(theirs); err != nil || string(got) != "# someone else's\n" {
				t.Fatalf("their file: %q %v\n%s", got, err, out)
			}
			if got, _ := os.ReadFile(cfg); string(got) != orig {
				t.Fatalf("config %q", got)
			}
			if left := backupEntries(t, home); len(left) != 1 {
				t.Fatalf("left %v\n%s", left, out)
			}
		})
	}
}

// Y3. FAKE ssh. Writing the backup or the record fails after the file
// was created: createExcl removes its own half-written file, --apply exits
// 1 and the config is unchanged.
func TestFixFakeBackupWriteFails(t *testing.T) {
	for _, which := range []string{".bak", ".json"} {
		t.Run(which, func(t *testing.T) {
			home, fx, out := oneFake(t)
			const orig = "KexAlgorithms curve25519-sha256\n"
			cfg := writeCfg(t, home, orig)
			old := exclWrite
			exclWrite = func(f *os.File, data []byte) (int, error) {
				if strings.HasSuffix(f.Name(), which) {
					f.Write(data[:len(data)/2])
					return 0, errors.New("injected write failure")
				}
				return old(f, data)
			}
			t.Cleanup(func() { exclWrite = old })
			if code := fx.Apply(context.Background()); code != FixExitNotDone || !strings.Contains(out.String(), "injected write failure") {
				t.Fatalf("exit %d\n%s", code, out)
			}
			if got, _ := os.ReadFile(cfg); string(got) != orig {
				t.Fatalf("config %q", got)
			}
			if left := backupEntries(t, home); len(left) != 0 {
				t.Fatalf("left %v\n%s", left, out)
			}
		})
	}
}

// O4. FAKE ssh, POSIX. The directory rules come before the record: with a
// loose backup directory the record, broken here, is not read.
func TestFixFakeUndoChecksDirsFirst(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes")
	}
	home, fx, out := oneFake(t)
	writeCfg(t, home, "KexAlgorithms curve25519-sha256\n")
	if code := fx.Apply(context.Background()); code != FixExitOK {
		t.Fatalf("apply exit %d\n%s", code, out)
	}
	recs, _ := filepath.Glob(filepath.Join(home, ".ssh", backupDir, "config.*.json"))
	os.WriteFile(recs[0], []byte("not json"), 0o600)
	os.Chmod(filepath.Join(home, ".ssh", backupDir), 0o777)
	t.Cleanup(func() { os.Chmod(filepath.Join(home, ".ssh", backupDir), 0o700) })
	out.Reset()
	if code := fx.Undo(context.Background()); code != FixExitNotDone {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if !strings.Contains(out.String(), "writable by group or others") || strings.Contains(out.String(), "not one pqcheck wrote") {
		t.Fatalf("the record was read before the directory was checked\n%s", out)
	}
}

// O4, O8(e). FAKE ssh. --undo refuses a home in a system directory, by
// its own name or by the name it resolves to, before reading the record.
func TestFixFakeUndoHomeInSystemTree(t *testing.T) {
	for _, viaLink := range []bool{false, true} {
		t.Run(map[bool]string{false: "home", true: "resolved home"}[viaLink], func(t *testing.T) {
			sys, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			home := sys
			if viaLink {
				home = filepath.Join(t.TempDir(), "link")
				symlinkOrSkip(t, sys, home)
			}
			cfg := writeFile(t, filepath.Join(sys, ".ssh", "config"), "KexAlgorithms curve25519-sha256\n")
			fc := &fakeClient{list: withHybrid, deflt: classicalFirst}
			fakeHome(t, map[string]*fakeClient{"/fake/bin/ssh": fc})
			fc.home, fc.cfg = home, filepath.Join(home, ".ssh", "config")
			setEnvHome(t, home)
			out := &strings.Builder{}
			fx := Fixer{Clients: []string{"/fake/bin/ssh"}, Out: out}
			if code := fx.Apply(context.Background()); code != FixExitOK {
				t.Fatalf("apply exit %d\n%s", code, out)
			}
			setRoots(t, sys)
			before := tree(t, sys)
			out.Reset()
			// --ssh: only the client's home is a target. Without it the
			// account database's home, which is not HOME, is one too, and
			// the environment home check would refuse first.
			fx.SSH = "/fake/bin/ssh"
			if code := fx.Undo(context.Background()); code != FixExitNotDone {
				t.Fatalf("undo exit %d\n%s", code, out)
			}
			if tree(t, sys) != before || !strings.Contains(out.String(), "Windows system directory") {
				t.Fatalf("restored or no reason\n%s", out)
			}
			_ = cfg
		})
	}
}

// O6, O8(d). FAKE ssh. --undo --ssh restores what that client's home
// holds; when the client reports no home, nothing is restored and the
// message says what to run instead. Without --ssh, a client that reports
// no home gets a note.
func TestFixFakeUndoWithSSH(t *testing.T) {
	const orig = "KexAlgorithms curve25519-sha256\n"
	a := &fakeClient{list: withHybrid, deflt: classicalFirst}
	b := &fakeClient{list: withHybrid, deflt: classicalFirst}
	home := fakeHome(t, map[string]*fakeClient{"/fake/bin/ssh": a, "/fake/other/ssh": b})
	cfg := writeCfg(t, home, orig)
	out := &strings.Builder{}
	both := Fixer{Clients: []string{"/fake/bin/ssh", "/fake/other/ssh"}, Out: out}
	apply := func() {
		t.Helper()
		if code := both.Apply(context.Background()); code != FixExitOK {
			t.Fatalf("apply exit %d\n%s", code, out)
		}
	}

	apply()
	fx := both
	fx.SSH = "/fake/other/ssh"
	out.Reset()
	if code := fx.Undo(context.Background()); code != FixExitOK {
		t.Fatalf("undo --ssh exit %d\n%s", code, out)
	}
	if got, _ := os.ReadFile(cfg); string(got) != orig {
		t.Fatalf("undo --ssh gave %q", got)
	}

	apply()
	b.fnone = "fail"
	before := tree(t, home)
	out.Reset()
	if code := fx.Undo(context.Background()); code != FixExitNotDone {
		t.Fatalf("undo --ssh without a home: exit %d\n%s", code, out)
	}
	if tree(t, home) != before {
		t.Fatalf("restored a guessed file\n%s", out)
	}
	for _, want := range []string{"/fake/other/ssh does not report its home directory", "restores nothing",
		"pqcheck fix --undo without --ssh looks in the home each client reports, and in your account's home only when no client reports one"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("output lacks %q:\n%s", want, out)
		}
	}
	// The hint promises no file: without --ssh the account's home is
	// looked at only when no client reports one.
	if strings.Contains(out.String(), filepath.Join(home, ".ssh", "config")) {
		t.Fatalf("the hint names the account's config:\n%s", out)
	}

	out.Reset()
	if code := both.Undo(context.Background()); code != FixExitOK {
		t.Fatalf("undo exit %d\n%s", code, out)
	}
	if got, _ := os.ReadFile(cfg); string(got) != orig || !strings.Contains(out.String(), "note: /fake/other/ssh does not report its home directory") {
		t.Fatalf("got %q\n%s", got, out)
	}
}

// FAKE ssh. When the environment home is elsewhere, --undo prints the
// refusal alone: no note about a client that reports no home, since it
// looks at no home at all. With the home back, the note is printed.
func TestFixFakeUndoRefusalHasNoNotes(t *testing.T) {
	const orig = "KexAlgorithms curve25519-sha256\n"
	a := &fakeClient{list: withHybrid, deflt: classicalFirst}
	b := &fakeClient{list: withHybrid, deflt: classicalFirst}
	home := fakeHome(t, map[string]*fakeClient{"/fake/bin/ssh": a, "/fake/other/ssh": b})
	cfg := writeCfg(t, home, orig)
	out := &strings.Builder{}
	both := Fixer{Clients: []string{"/fake/bin/ssh", "/fake/other/ssh"}, Out: out}
	if code := both.Apply(context.Background()); code != FixExitOK {
		t.Fatalf("apply exit %d\n%s", code, out)
	}
	b.fnone = "fail"
	setEnvHome(t, t.TempDir())
	before := tree(t, home)
	out.Reset()
	if code := both.Undo(context.Background()); code != FixExitNotDone {
		t.Fatalf("undo with HOME elsewhere: exit %d\n%s", code, out)
	}
	if tree(t, home) != before {
		t.Fatalf("undo changed the home while refusing\n%s", out)
	}
	if !strings.Contains(out.String(), "refused:") || strings.Contains(out.String(), "note:") {
		t.Fatalf("want the refusal alone:\n%s", out)
	}

	setEnvHome(t, home)
	out.Reset()
	if code := both.Undo(context.Background()); code != FixExitOK {
		t.Fatalf("undo exit %d\n%s", code, out)
	}
	if got, _ := os.ReadFile(cfg); string(got) != orig || !strings.Contains(out.String(), "note: /fake/other/ssh does not report its home directory") {
		t.Fatalf("got %q\n%s", got, out)
	}
}

// O7. FAKE ssh. A home whose path has glob characters: --undo finds the
// record.
func TestFixFakeUndoGlobCharsInHome(t *testing.T) {
	fc := &fakeClient{list: withHybrid, deflt: classicalFirst}
	fakeHome(t, map[string]*fakeClient{"/fake/bin/ssh": fc})
	home := filepath.Join(t.TempDir(), "h[x]*?")
	if runtime.GOOS == "windows" {
		home = filepath.Join(t.TempDir(), "h[x]") // * and ? are not allowed in Windows names
	}
	os.MkdirAll(home, 0o700)
	fakeAccountHome(t, home)
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	fc.home = home
	const orig = "KexAlgorithms curve25519-sha256\n"
	cfg := writeCfg(t, home, orig)
	out := &strings.Builder{}
	fx := Fixer{Clients: []string{"/fake/bin/ssh"}, Out: out}
	if code := fx.Apply(context.Background()); code != FixExitOK {
		t.Fatalf("apply exit %d\n%s", code, out)
	}
	if code := fx.Undo(context.Background()); code != FixExitOK {
		t.Fatalf("undo exit %d\n%s", code, out)
	}
	if got, _ := os.ReadFile(cfg); string(got) != orig {
		t.Fatalf("undo gave %q", got)
	}
}

// O7. Only names pqcheck writes count as undo records.
func TestIsStamp(t *testing.T) {
	for s, want := range map[string]bool{
		"20261203T120000.000000000Z": true,
		"20261203T120000.000000001Z": true,
		"20261203T120000Z":           false,
		"2026-12-03":                 false,
		"*":                          false,
		"20261303T120000.000000000Z": false,
	} {
		if got := isStamp(s); got != want {
			t.Errorf("isStamp(%q) = %v", s, got)
		}
	}
}

// O8(a). FAKE ssh, both write styles. Right before the replacement the
// config becomes a symlink or a hard link to another file with the same
// content: nothing is written through it, --apply exits 1.
func TestFixFakeSwapBeforeReplace(t *testing.T) {
	const orig = "KexAlgorithms curve25519-sha256\n"
	for _, style := range []string{"this system", "in place"} {
		for _, kind := range []string{"symlink", "hard link"} {
			t.Run(style+"/"+kind, func(t *testing.T) {
				if style == "in place" {
					inPlaceEverywhere(t)
				}
				home, fx, out := oneFake(t)
				cfg := writeCfg(t, home, orig)
				other := writeFile(t, filepath.Join(home, "other"), orig)
				onReplace(t, func(p string) {
					if !samePath(p, cfg) {
						return
					}
					os.Remove(cfg)
					if kind == "symlink" {
						symlinkOrSkip(t, other, cfg)
					} else if err := os.Link(other, cfg); err != nil {
						t.Skipf("no hard link: %v", err)
					}
				})
				code := fx.Apply(context.Background())
				if got, _ := os.ReadFile(other); string(got) != orig {
					t.Fatalf("written through the %s: %q (exit %d)\n%s", kind, got, code, out)
				}
				if code != FixExitNotDone || !strings.Contains(out.String(), "changed after pqcheck read it") {
					t.Fatalf("exit %d\n%s", code, out)
				}
				if left := backupEntries(t, home); len(left) != 0 {
					t.Fatalf("left %v", left)
				}
			})
		}
	}
}

// O8(b). FAKE ssh. pqcheck created the config, the client rejects it, and
// the file is edited while pqcheck confirms: it stays, exit 3.
func TestFixFakeCreatedFileEditedDuringConfirm(t *testing.T) {
	home, fx, out := oneFake(t)
	cfg := filepath.Join(home, ".ssh", "config")
	inner := runSSH
	edited := ""
	runSSH = func(ctx context.Context, path string, args ...string) ([]byte, []byte, error) {
		if b, err := os.ReadFile(cfg); err == nil && edited == "" && strings.Contains(string(b), "^mlkem") {
			edited = "KexAlgorithms curve25519-sha256\n" + string(b)
			os.WriteFile(cfg, []byte(edited), 0o600)
		}
		return inner(ctx, path, args...)
	}
	t.Cleanup(func() { runSSH = inner })
	if code := fx.Apply(context.Background()); code != FixExitFileOp {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if got, _ := os.ReadFile(cfg); edited == "" || string(got) != edited {
		t.Fatalf("the edit was not kept: %q\n%s", got, out)
	}
	if !strings.Contains(out.String(), "pqcheck had created it, so there is no backup") {
		t.Fatalf("output:\n%s", out)
	}
}

// O8(c). FAKE ssh. Undo records that are not JSON or not a regular file
// are refused, named, and nothing changes.
func TestFixFakeUndoRejectsRawRecord(t *testing.T) {
	for _, name := range []string{"not json", "symlink record"} {
		t.Run(name, func(t *testing.T) {
			home, fx, out := oneFake(t)
			writeCfg(t, home, "KexAlgorithms curve25519-sha256\n")
			if code := fx.Apply(context.Background()); code != FixExitOK {
				t.Fatalf("apply exit %d\n%s", code, out)
			}
			recs, _ := filepath.Glob(filepath.Join(home, ".ssh", backupDir, "config.*.json"))
			if name == "not json" {
				os.WriteFile(recs[0], []byte("{"), 0o600)
			} else {
				copyOf := writeFile(t, filepath.Join(t.TempDir(), "rec.json"), string(must(os.ReadFile(recs[0]))))
				os.Remove(recs[0])
				symlinkOrSkip(t, copyOf, recs[0])
			}
			before := tree(t, home)
			out.Reset()
			if code := fx.Undo(context.Background()); code != FixExitNotDone || tree(t, home) != before || !strings.Contains(out.String(), recs[0]) {
				t.Fatalf("exit %d\n%s", code, out)
			}
		})
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// D9. write refuses a plan without permission bits, so pqcheck never
// writes a record with mode 0.
func TestWriteRefusesModeZero(t *testing.T) {
	// 0: no permission bits; 0o200: an existing file without the owner's
	// read bit (round 4, C4), a record --undo refuses.
	for _, mode := range []os.FileMode{0, 0o200} {
		home, fx, _ := oneFake(t)
		cfg := writeCfg(t, home, "x\n")
		before := tree(t, home)
		_, _, _, err := fx.write(FixPlan{Target: cfg, exists: true, mode: mode, old: []byte("x\n"), new: []byte("y\n")})
		if !errors.Is(err, errUnsafe) || tree(t, home) != before {
			t.Fatalf("mode %#o: err %v", mode, err)
		}
	}
}

// D10. FAKE ssh. A temporary file pqcheck cannot remove is named in a
// note; the result stands.
func TestFixFakeTempLeftNoted(t *testing.T) {
	home, fx, out := oneFake(t)
	old := removeTemp
	var left string
	removeTemp = func(p string) error {
		if strings.Contains(filepath.Base(p), ".pqcheck-") {
			left = p
			return errors.New("injected remove failure")
		}
		return old(p)
	}
	t.Cleanup(func() { removeTemp = old; os.Remove(left) })
	if code := fx.Apply(context.Background()); code != FixExitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if left == "" || !strings.Contains(out.String(), "could not remove its temporary file "+left) {
		t.Fatalf("no note for %q\n%s", left, out)
	}
	_ = home
}

// O5. Every system: the Windows path forms.
func TestWinNorm(t *testing.T) {
	for _, c := range []struct {
		in    string
		norm  string
		known bool
	}{
		{`C:\Windows`, "c:/windows", true},
		{`C:\Windows.`, "c:/windows", true},
		{`C:\Windows. . \System32 `, "c:/windows/system32", true},
		{`\\?\C:\Windows\x`, "c:/windows/x", true},
		{`\\.\C:\Windows`, "c:/windows", true},
		{`\??\C:\Windows`, "c:/windows", true},
		{`\\?\UNC\srv\share\x`, "//srv/share/x", true},
		{`\\.\UNC\srv\share`, "//srv/share", true},
		{`\\srv\share\..\..\x`, "//srv/share/x", true},
		{`C:\Users\me\..\..\Windows`, "c:/windows", true},
		{`C:Windows`, "c:windows", false},
		{`\Windows`, "/windows", false},
		{`\\?\Volume{0b1c}\Windows`, "/volume{0b1c}/windows", false},
		{`\\?\GLOBALROOT\Device\HarddiskVolume1\Windows`, "/globalroot/device/harddiskvolume1/windows", false},
		{`\\.\pipe\x`, "/pipe/x", false},
		{`relative\x`, "relative/x", false},
		{``, "", false},
	} {
		norm, known := winNorm(c.in)
		if norm != c.norm || known != c.known {
			t.Errorf("winNorm(%q) = %q, %v; want %q, %v", c.in, norm, known, c.norm, c.known)
		}
	}
}

// O5. Every system: the system tree rule with the prefixed, dotted and
// UNC forms.
func TestInSystemTreeForms(t *testing.T) {
	roots := []string{`C:\Windows`, `\\srv\share\Programs`}
	for p, want := range map[string]bool{
		`\\.\C:\Windows\x`:             true,
		`\??\C:\Windows`:               true,
		`C:\Windows.\x`:                true,
		`C:\Windows \x`:                true,
		`\\?\UNC\srv\share\Programs\x`: true,
		`\\srv\share\Programs`:         true,
		`\\srv\share\ProgramsX`:        false,
		`C:Windows`:                    false,
		`\\?\Volume{0b1c}\Windows\x`:   false,
		`C:\Users\me\..\..\Windows\x`:  true,
		`C:\Users\me\Windows.backup\x`: false,
		`\\?\UNC\other\share\Programs`: false,
		`C:\Windows\..\Users\me\.ssh`:  false,
		`c:/WINDOWS/system32/config/x`: true,
	} {
		if got := inSystemTree(p, roots); got != want {
			t.Errorf("inSystemTree(%q) = %v, want %v", p, got, want)
		}
	}
}

// Every system: forms the rules above do not place in a system root
// today. These rows record the current result, not the wanted one; the
// limits are in docs/FACTS.md. A loopback administrative share names the
// local drive by another server name, and winNorm drops a ".. " or "..."
// element, which Windows may treat otherwise.
func TestSystemTreeKnownLimits(t *testing.T) {
	roots := []string{`C:\Windows`}
	for p, want := range map[string]bool{
		`\\localhost\C$\Windows`:         false,
		`\\127.0.0.1\C$\Windows`:         false,
		`\\?\UNC\localhost\C$\Windows\x`: false,
		`C:\Users\.. \.. \Windows`:       false,
	} {
		if got := inSystemTree(p, roots); got != want {
			t.Errorf("inSystemTree(%q) = %v; the recorded current result is %v", p, got, want)
		}
	}
	for in, want := range map[string]string{
		`C:\Users\me\.. \Windows`: "c:/users/me/windows",
		`C:\Users\me\...\Windows`: "c:/users/me/windows",
	} {
		if got, _ := winNorm(in); got != want {
			t.Errorf("winNorm(%q) = %q; the recorded current result is %q", in, got, want)
		}
	}
}

// O5. Every system, with the Windows rules: a home whose form pqcheck
// cannot place is refused unless it is the account's; a home elsewhere is
// not.
func TestSystemHomeForms(t *testing.T) {
	old := scanGOOS
	scanGOOS = "windows"
	t.Cleanup(func() { scanGOOS = old })
	fakeAccountHome(t, `C:\Users\me`)
	setRoots(t, `C:\Windows`, `C:\ProgramData`)
	for home, want := range map[string]string{
		`\\?\Volume{0b1c}\Users\x`: "cannot tell whether",
		`\\?\GLOBALROOT\Device\x`:  "cannot tell whether",
		`C:Users\x`:                "cannot tell whether",
		`\Users\x`:                 "cannot tell whether",
		`C:\Windows.`:              "Windows system directory",
		`\\.\C:\ProgramData\x`:     "Windows system directory",
		`D:\home\x`:                "",
		`\\srv\share\home\x`:       "",
	} {
		err := systemHome(home)
		if (want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), want)) {
			t.Errorf("systemHome(%q) = %v, want %q", home, err, want)
		}
	}
}

// O5. Every system: an unexpanded %SystemDrive% takes the drive of the
// Windows directory.
func TestFillSystemDrive(t *testing.T) {
	for _, c := range [][3]string{
		{`%SystemDrive%\ProgramData`, `D:\Windows`, `D:\ProgramData`},
		{`%systemdrive%\ProgramData`, `C:\Windows`, `C:\ProgramData`},
		{`C:\ProgramData`, `D:\Windows`, `C:\ProgramData`},
		{`%SystemDrive%\ProgramData`, ``, `%SystemDrive%\ProgramData`},
	} {
		if got := fillSystemDrive(c[0], c[1]); got != c[2] {
			t.Errorf("fillSystemDrive(%q, %q) = %q", c[0], c[1], got)
		}
	}
}

// Round 4, A. FAKE ssh. Right before --undo replaces the config, it becomes
// a hard link (or symlink) to another file with the bytes --apply wrote.
// restore pins the file it checked (pinFile), so the other file is not
// written: exit 1, the backup and the record stay. On POSIX os.Lstat
// already pins the inode; on Windows only a handle does (docs/FACTS.md).
func TestFixFakeUndoSwapBeforeReplace(t *testing.T) {
	const orig = "KexAlgorithms curve25519-sha256\n"
	for _, style := range []string{"this system", "in place"} {
		for _, kind := range []string{"symlink", "hard link"} {
			t.Run(style+"/"+kind, func(t *testing.T) {
				if style == "in place" {
					inPlaceEverywhere(t)
				}
				home, fx, out := oneFake(t)
				cfg := writeCfg(t, home, orig)
				if code := fx.Apply(context.Background()); code != FixExitOK {
					t.Fatalf("apply exit %d\n%s", code, out)
				}
				written, _ := os.ReadFile(cfg)
				other := writeFile(t, filepath.Join(home, "other"), string(written))
				entries := backupEntries(t, home)
				onReplace(t, func(p string) {
					if !samePath(p, cfg) {
						return
					}
					os.Remove(cfg)
					if kind == "symlink" {
						symlinkOrSkip(t, other, cfg)
					} else if err := os.Link(other, cfg); err != nil {
						t.Skipf("no hard link: %v", err)
					}
				})
				out.Reset()
				code := fx.Undo(context.Background())
				if got, _ := os.ReadFile(other); string(got) != string(written) {
					t.Fatalf("written through the %s: %q (exit %d)\n%s", kind, got, code, out)
				}
				if code != FixExitNotDone || !strings.Contains(out.String(), "changed after pqcheck wrote it") {
					t.Fatalf("exit %d\n%s", code, out)
				}
				if left := backupEntries(t, home); strings.Join(left, "\n") != strings.Join(entries, "\n") {
					t.Fatalf("backup directory: before %v, after %v", entries, left)
				}
			})
		}
	}
}

// Round 4, C1. A record name without the "config." prefix is not a
// record: --undo finds none and changes nothing.
func TestFixFakeUndoIgnoresUnprefixedRecord(t *testing.T) {
	home, fx, out := oneFake(t)
	writeCfg(t, home, "KexAlgorithms curve25519-sha256\n")
	if code := fx.Apply(context.Background()); code != FixExitOK {
		t.Fatalf("apply exit %d\n%s", code, out)
	}
	recs, _ := filepath.Glob(filepath.Join(home, ".ssh", backupDir, "config.*.json"))
	if len(recs) != 1 {
		t.Fatalf("records %v", recs)
	}
	bare := filepath.Join(filepath.Dir(recs[0]), strings.TrimPrefix(filepath.Base(recs[0]), "config."))
	if err := os.Rename(recs[0], bare); err != nil {
		t.Fatal(err)
	}
	before := tree(t, home)
	out.Reset()
	if code := fx.Undo(context.Background()); code != FixExitNotDone || !strings.Contains(out.String(), "no pqcheck backup found") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if tree(t, home) != before {
		t.Fatalf("undo changed something\n%s", out)
	}
}

// Round 4, C2. A backup directory pqcheck cannot list is not "no record":
// --undo names it and the error, changes nothing and exits 1.
func TestFixFakeUndoUnlistableBackupDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("chmod 000 on Windows sets only the read-only attribute, which does not stop listing a directory")
	}
	if os.Geteuid() == 0 {
		t.Skip("root lists a mode 000 directory")
	}
	home, fx, out := oneFake(t)
	cfg := writeCfg(t, home, "KexAlgorithms curve25519-sha256\n")
	if code := fx.Apply(context.Background()); code != FixExitOK {
		t.Fatalf("apply exit %d\n%s", code, out)
	}
	written, _ := os.ReadFile(cfg)
	bdir := filepath.Join(home, ".ssh", backupDir)
	before := tree(t, bdir)
	if err := os.Chmod(bdir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(bdir, 0o700) })
	out.Reset()
	code := fx.Undo(context.Background())
	os.Chmod(bdir, 0o700)
	if code != FixExitNotDone || !strings.Contains(out.String(), "cannot list "+bdir) {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if got, _ := os.ReadFile(cfg); string(got) != string(written) || tree(t, bdir) != before {
		t.Fatalf("undo changed something\n%s", out)
	}
}

// Round 4, C3. A temporary file whose write failed and that pqcheck cannot
// remove is named in a note line; the result stays "not written", exit 1.
func TestFixFakeFailedTempLeftNoted(t *testing.T) {
	home, fx, out := oneFake(t)
	oldWrite, oldRemove := tempWrite, removeTemp
	var left string
	tempWrite = func(f *os.File, data []byte) (int, error) { return 0, errors.New("injected write failure") }
	removeTemp = func(p string) error {
		if strings.Contains(filepath.Base(p), ".pqcheck-") {
			left = p
			return errors.New("injected remove failure")
		}
		return oldRemove(p)
	}
	t.Cleanup(func() { tempWrite, removeTemp = oldWrite, oldRemove; os.Remove(left) })
	code := fx.Apply(context.Background())
	if code != FixExitNotDone || !strings.Contains(out.String(), "not written") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if left == "" || !strings.Contains(out.String(), "could not remove its temporary file "+left) {
		t.Fatalf("no note for %q\n%s", left, out)
	}
	if exists(filepath.Join(home, ".ssh", "config")) {
		t.Fatalf("config created\n%s", out)
	}
}

// Round 4, A. pinFile: a symlink swapped in between its os.Lstat and its
// open is refused, on every system (on Windows os.SameFile loads the
// Lstat side then, with FILE_FLAG_OPEN_REPARSE_POINT, so it gets the
// link, not its target). The plain case returns the file's bytes.
func TestPinFile(t *testing.T) {
	dir := t.TempDir()
	p := writeFile(t, filepath.Join(dir, "config"), "a\n")
	other := writeFile(t, filepath.Join(dir, "other"), "a\n")
	if _, data, err := pinFile(p); err != nil || string(data) != "a\n" {
		t.Fatalf("plain file: %q, %v", data, err)
	}
	old := pinOpen
	t.Cleanup(func() { pinOpen = old })
	pinOpen = func(name string) (*os.File, error) {
		os.Remove(name)
		symlinkOrSkip(t, other, name)
		return old(name)
	}
	if _, _, err := pinFile(p); !errors.Is(err, errChanged) {
		t.Fatalf("symlink swapped in before the open: %v", err)
	}
}
