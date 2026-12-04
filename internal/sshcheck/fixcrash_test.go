package sshcheck

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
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
					inPlaceEverywhere(t)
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
