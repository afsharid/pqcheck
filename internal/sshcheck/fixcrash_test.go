package sshcheck

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Item 3 of review 1: pqcheck may die at any step of a write. Whatever
// step it dies at, the config is the old file or the new one, never a
// mix, and --undo, --apply and --undo again work after it.

type crashed struct{ step string }

// crashSteps returns the crash points one run of fn passes, in order.
func crashSteps(fn func()) []string {
	old := crashPoint
	defer func() { crashPoint = old }()
	var steps []string
	crashPoint = func(step string) { steps = append(steps, step) }
	fn()
	return steps
}

// crashAt runs fn and ends it, as a crash would, at the nth crash point
// it passes (counting from 0). It reports whether fn got there.
func crashAt(n int, fn func()) (hit bool) {
	old := crashPoint
	defer func() {
		crashPoint = old
		if r := recover(); r != nil {
			if _, ok := r.(crashed); !ok {
				panic(r)
			}
			hit = true
		}
	}()
	i := 0
	crashPoint = func(step string) {
		if i == n {
			panic(crashed{step})
		}
		i++
	}
	fn()
	return false
}

// FAKE ssh, every system, both write styles: this system's, and the
// Windows style (which tests on POSIX run through styleFor). --apply or
// --undo dies at each crash point in turn.
func TestFixFakeCrashEveryStep(t *testing.T) {
	ctx := context.Background()
	for _, style := range []string{"this system", "windows"} {
		for _, phase := range []string{"apply", "undo"} {
			t.Run(style+"/"+phase, func(t *testing.T) {
				if style == "windows" {
					windowsStyle(t)
				}
				// One run without a crash lists the steps and gives the
				// new bytes.
				home, fx, out := oneFake(t)
				cfg := writeCfg(t, home, recOrig)
				var steps []string
				if phase == "apply" {
					steps = crashSteps(func() { fx.Apply(ctx) })
				} else if fx.Apply(ctx) == FixExitOK {
					steps = crashSteps(func() { fx.Undo(ctx) })
				}
				if len(steps) == 0 {
					t.Fatalf("no crash point passed\n%s", out)
				}
				if phase == "undo" {
					writeCfg(t, home, recOrig)
					fx.Apply(ctx)
				}
				newBytes := readStr(t, cfg)
				if newBytes == recOrig {
					t.Fatalf("--apply wrote nothing\n%s", out)
				}
				for i, step := range steps {
					t.Run(fmt.Sprintf("%d %s", i, step), func(t *testing.T) {
						home, fx, out := oneFake(t)
						cfg := writeCfg(t, home, recOrig)
						run := fx.Apply
						if phase == "undo" {
							if code := fx.Apply(ctx); code != FixExitOK {
								t.Fatalf("apply exit %d\n%s", code, out)
							}
							run = fx.Undo
						}
						if !crashAt(i, func() { run(ctx) }) {
							t.Fatalf("the run did not reach %s\n%s", step, out)
						}
						if got := readStr(t, cfg); got != recOrig && got != newBytes {
							t.Errorf("crash at %s: config is %q, neither the old nor the new bytes", step, got)
						}
						out.Reset()
						if code := fx.Undo(ctx); code != FixExitOK || readStr(t, cfg) != recOrig {
							t.Fatalf("crash at %s, then --undo: exit %d, config %q\n%s", step, code, readStr(t, cfg), out)
						}
						out.Reset()
						if code := fx.Apply(ctx); code != FixExitOK {
							t.Fatalf("crash at %s, then --apply: exit %d\n%s", step, code, out)
						}
						if code := fx.Undo(ctx); code != FixExitOK || readStr(t, cfg) != recOrig {
							t.Fatalf("crash at %s, then --apply and --undo: exit %d, config %q\n%s", step, code, readStr(t, cfg), out)
						}
						left, _ := filepath.Glob(filepath.Join(home, ".ssh", ".pqcheck-*"))
						t.Logf("crash at %s left %d temporary files", step, len(left))
						for _, l := range left {
							os.Remove(l)
						}
					})
				}
			})
		}
	}
}

// onReplaceWith replaces the ReplaceFileW call for one test.
func onReplaceWith(t *testing.T, fn func(replaced, replacement, backup string) error) {
	t.Helper()
	old := replaceWith
	replaceWith = fn
	t.Cleanup(func() { replaceWith = old })
}

// FAKE ssh, every system, the Windows style. ReplaceFileW fails in each
// documented way: the config is put back or named, never lost, and no
// temporary file stays.
func TestFixFakeReplaceFailures(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		fn   func(replaced, replacement, backup string) error
		code int
		want string
	}{
		{"both keep their names (1175, 1176)", func(string, string, string) error {
			return errors.New("injected ERROR_UNABLE_TO_REMOVE_REPLACED")
		}, FixExitNotDone, "the file is as it was"},
		{"the old file at the backup name (1177)", func(replaced, _, backup string) error {
			if err := os.Rename(replaced, backup); err != nil {
				return err
			}
			return errors.New("injected ERROR_UNABLE_TO_MOVE_REPLACEMENT_2")
		}, FixExitNotDone, "pqcheck put the file back as it was"},
		{"the old file at the backup name, another at the config's", func(replaced, _, backup string) error {
			if err := os.Rename(replaced, backup); err != nil {
				return err
			}
			os.WriteFile(replaced, []byte("# appeared\n"), 0o600)
			return errors.New("injected ERROR_UNABLE_TO_MOVE_REPLACEMENT_2")
		}, FixExitFileOp, "the file as it was may be"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			windowsStyle(t)
			home, fx, out := oneFake(t)
			cfg := writeCfg(t, home, recOrig)
			onReplaceWith(t, c.fn)
			code := fx.Apply(ctx)
			if code != c.code || !strings.Contains(out.String(), c.want) {
				t.Fatalf("exit %d, want %d and %q\n%s", code, c.code, c.want, out)
			}
			temps, _ := filepath.Glob(filepath.Join(home, ".ssh", ".pqcheck-*"))
			if c.code == FixExitNotDone {
				if got := readStr(t, cfg); got != recOrig {
					t.Fatalf("config %q", got)
				}
				if left := backupEntries(t, home); len(left) != 0 || len(temps) != 0 {
					t.Fatalf("left %v and %v", left, temps)
				}
				return
			}
			// The old file stays at the backup name, which the message names.
			if len(temps) != 1 || readStr(t, temps[0]) != recOrig || !strings.Contains(out.String(), temps[0]) || !strings.Contains(out.String(), "CHECK") {
				t.Fatalf("temporary files %q\n%s", temps, out)
			}
			if left := backupEntries(t, home); len(left) != 2 {
				t.Fatalf("backup and record not kept: %v", left)
			}
		})
	}
}

// FAKE ssh, every system, the Windows style. ReplaceFileW fails during
// --undo: the written file and the record stay, and a later --undo works.
func TestFixFakeReplaceFailsOnUndo(t *testing.T) {
	ctx := context.Background()
	windowsStyle(t)
	home, fx, out := oneFake(t)
	cfg := writeCfg(t, home, recOrig)
	if code := fx.Apply(ctx); code != FixExitOK {
		t.Fatalf("apply exit %d\n%s", code, out)
	}
	written := readStr(t, cfg)
	old := replaceWith
	replaceWith = func(string, string, string) error { return errors.New("injected failure") }
	code := fx.Undo(ctx)
	replaceWith = old
	if code != FixExitFileOp || readStr(t, cfg) != written || !strings.Contains(out.String(), "the file is as it was") {
		t.Fatalf("exit %d, config %q\n%s", code, readStr(t, cfg), out)
	}
	if left := backupEntries(t, home); len(left) != 2 {
		t.Fatalf("backup and record not kept: %v", left)
	}
	out.Reset()
	if code := fx.Undo(ctx); code != FixExitOK || readStr(t, cfg) != recOrig {
		t.Fatalf("undo again: exit %d, config %q\n%s", code, readStr(t, cfg), out)
	}
}
