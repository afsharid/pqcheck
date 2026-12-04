package sshcheck

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// snapshot lists every entry under each dir with its mode and the sha256
// of its content: the before/after evidence that nothing was created,
// changed or removed.
func snapshot(t *testing.T, dirs ...string) string {
	t.Helper()
	var b strings.Builder
	for _, dir := range dirs {
		err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			fi, err := d.Info()
			if err != nil {
				return err
			}
			h := "-"
			if fi.Mode().IsRegular() {
				data, err := os.ReadFile(p)
				if err != nil {
					return err
				}
				h = fmt.Sprintf("%x", sha256.Sum256(data))
			}
			fmt.Fprintf(&b, "%s %v %d %s\n", p, fi.Mode(), fi.Size(), h)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return b.String()
}

type fixRun struct {
	name string
	run  func(Fixer) int
}

var fixRuns = []fixRun{
	{"show", func(fx Fixer) int { return fx.Show(context.Background()) }},
	{"apply", func(fx Fixer) int { return fx.Apply(context.Background()) }},
	{"undo", func(fx Fixer) int { return fx.Undo(context.Background()) }},
}

// checkRefused asserts the environment home refusal: exit 1, the warning
// with each of names, no diff or file content, nothing changed in dirs.
func checkRefused(t *testing.T, r fixRun, fx Fixer, out *strings.Builder, names []string, dirs ...string) {
	t.Helper()
	before := snapshot(t, dirs...)
	out.Reset()
	code := r.run(fx)
	if code == FixExitOK {
		t.Fatalf("%s: exit 0, want a refusal\n%s", r.name, out)
	}
	if code != FixExitNotDone {
		t.Errorf("%s: exit %d, want %d", r.name, code, FixExitNotDone)
	}
	got := out.String()
	for _, n := range append([]string{"refused:", "HOME"}, names...) {
		if !strings.Contains(got, n) {
			t.Errorf("%s: output lacks %q:\n%s", r.name, n, got)
		}
	}
	for _, bad := range []string{"KexAlgorithms", "+++", "planned change", "restored", "written"} {
		if strings.Contains(got, bad) {
			t.Errorf("%s: output has %q:\n%s", r.name, bad, got)
		}
	}
	if after := snapshot(t, dirs...); after != before {
		t.Fatalf("%s changed files\nbefore:\n%s\nafter:\n%s\noutput:\n%s", r.name, before, after, got)
	}
}

// FAKE ssh reports home A; HOME and USERPROFILE are B. Show, Apply and
// Undo exit 1, name both homes and leave A and B as they were. Undo finds
// a valid backup and undo record under A and still restores nothing and
// removes nothing.
func TestFixFakeEnvHomeElsewhere(t *testing.T) {
	a, fx, out := oneFake(t)
	b := t.TempDir()
	envHomeCase(t, fx, out, a, func() { setEnvHome(t, b) }, []string{a, b}, a, b)
}

// envHomeCase makes a backup and an undo record under the home a with HOME
// set to a, then calls env and checks that Undo, Show and Apply refuse and
// change nothing in dirs. Undo runs while the record is valid; Show and
// Apply run with a classical config again, so each would have a change to
// make. Last, with HOME back at a, Undo restores: the record was valid.
func envHomeCase(t *testing.T, fx Fixer, out *strings.Builder, a string, env func(), names []string, dirs ...string) {
	t.Helper()
	const classical = "KexAlgorithms curve25519-sha256\n"
	writeCfg(t, a, classical)
	if code := fx.Apply(context.Background()); code != FixExitOK {
		t.Fatalf("setup apply exit %d\n%s", code, out)
	}
	if recs, _ := filepath.Glob(filepath.Join(a, ".ssh", backupDir, "config.*.json")); len(recs) != 1 {
		t.Fatalf("setup: want one undo record, have %v", recs)
	}
	env()
	checkRefused(t, fixRuns[2], fx, out, names, dirs...)
	cfg := filepath.Join(a, ".ssh", "config")
	written, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	writeCfg(t, a, classical)
	for _, r := range fixRuns[:2] {
		checkRefused(t, r, fx, out, names, dirs...)
	}
	if err := os.WriteFile(cfg, written, 0o600); err != nil {
		t.Fatal(err)
	}
	setEnvHome(t, a)
	out.Reset()
	if code := fx.Undo(context.Background()); code != FixExitOK || !strings.Contains(out.String(), "restored") {
		t.Fatalf("undo with HOME at the client's home: exit %d\n%s", code, out)
	}
	if got, _ := os.ReadFile(cfg); string(got) != classical {
		t.Fatalf("after undo the config is %q", got)
	}
}

// HOME unset (USERPROFILE too) or relative gives the same refusal.
func TestFixFakeEnvHomeUnsetOrRelative(t *testing.T) {
	for _, tc := range []struct{ name, home, want string }{
		{"unset", "", "not set"},
		{"relative", filepath.Join("rel", "home"), "relative path " + filepath.Join("rel", "home")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, fx, out := oneFake(t)
			envHomeCase(t, fx, out, a, func() {
				// An empty directory, so a relative HOME cannot name a.
				t.Chdir(t.TempDir())
				t.Setenv("HOME", tc.home)
				t.Setenv("USERPROFILE", "")
			}, []string{a, tc.want}, a)
		})
	}
}

// ConfigFile does not bypass the check: a test config outside HOME is
// refused like any other.
func TestFixFakeEnvHomeConfigFile(t *testing.T) {
	_, fx, out := oneFake(t)
	dir := t.TempDir()
	fx.ConfigFile = writeFile(t, filepath.Join(dir, ".ssh", "config"), "KexAlgorithms curve25519-sha256\n")
	for _, r := range fixRuns {
		t.Run(r.name, func(t *testing.T) {
			checkRefused(t, r, fx, out, []string{dir}, dir)
		})
	}
}

// envHome: HOME first; USERPROFILE only on Windows and only when HOME is
// empty.
func TestEnvHome(t *testing.T) {
	old := scanGOOS
	t.Cleanup(func() { scanGOOS = old })
	for _, tc := range []struct{ goos, home, profile, want, name string }{
		{"linux", "/h", "/p", "/h", "HOME"},
		{"linux", "", "/p", "", ""},
		{"windows", `C:\h`, `C:\p`, `C:\h`, "HOME"},
		{"windows", "", `C:\p`, `C:\p`, "USERPROFILE"},
		{"windows", "", "", "", ""},
	} {
		scanGOOS = tc.goos
		t.Setenv("HOME", tc.home)
		t.Setenv("USERPROFILE", tc.profile)
		if h, n := envHome(); h != tc.want || n != tc.name {
			t.Errorf("%s HOME=%q USERPROFILE=%q: got %q %q, want %q %q", tc.goos, tc.home, tc.profile, h, n, tc.want, tc.name)
		}
	}
}

// The refusal for an empty environment home, in both wordings: the
// Windows text runs here too, not only on a Windows runner.
func TestHomeMismatchUnsetWording(t *testing.T) {
	old := scanGOOS
	t.Cleanup(func() { scanGOOS = old })
	cfg := filepath.Join(t.TempDir(), ".ssh", "config")
	for _, tc := range []struct{ goos, what, vars string }{
		{"linux", "refused: HOME is not set, but ssh reports", "not from HOME. "},
		{"darwin", "refused: HOME is not set, but ssh reports", "not from HOME. "},
		{"windows", "refused: HOME and USERPROFILE are not set, but ssh reports", "not from HOME and USERPROFILE. "},
	} {
		scanGOOS = tc.goos
		t.Setenv("HOME", "")
		t.Setenv("USERPROFILE", "")
		got := homeMismatch([]string{cfg})
		for _, want := range []string{tc.what, "not set", tc.vars, filepath.Dir(filepath.Dir(cfg))} {
			if !strings.Contains(got, want) {
				t.Errorf("%s: message lacks %q:\n%s", tc.goos, want, got)
			}
		}
	}
}
