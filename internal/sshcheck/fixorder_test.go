package sshcheck

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// dyingWriter stands for output whose write ends the process: it panics
// on the first write that holds "after:" (the audit pqcheck runs after the
// write), before or after the rollback, depending on Apply's order.
type dyingWriter struct{ b *strings.Builder }

type died struct{}

func (w dyingWriter) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("after:")) {
		panic(died{})
	}
	return w.b.Write(p)
}

func applyDying(t *testing.T, fx Fixer) (died_ bool) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(died); !ok {
				panic(r)
			}
			died_ = true
		}
	}()
	fx.Apply(context.Background())
	return false
}

// FAKE ssh. Item 1b: confirm fails, and printing its result ends the
// process. The rollback must already be done: the file's final state does
// not depend on any print.
func TestFixFakeRollbackBeforeOutput(t *testing.T) {
	home, fx, _ := oneFake(t)
	cfg := writeCfg(t, home, "Match all\n    KexAlgorithms curve25519-sha256\n")
	before := tree(t, home)
	out := &strings.Builder{}
	fx.Out = dyingWriter{out}
	if !applyDying(t, fx) {
		t.Fatalf("output never reached after:\n%s", out)
	}
	if tree(t, home) != before {
		b, _ := os.ReadFile(cfg)
		t.Fatalf("the file was not rolled back before the output:\n%s", b)
	}
}

// FAKE ssh. Item 1b: confirm succeeds and printing its result ends the
// process. The new file and its undo record stay, and --undo restores.
func TestFixFakeConfirmedBeforeOutput(t *testing.T) {
	home, fx, out := oneFake(t)
	cfg := writeCfg(t, home, "KexAlgorithms curve25519-sha256\n")
	old, _ := os.ReadFile(cfg)
	dying := fx
	dying.Out = dyingWriter{&strings.Builder{}}
	if !applyDying(t, dying) {
		t.Fatal("output never reached after:")
	}
	if got, _ := os.ReadFile(cfg); bytes.Equal(got, old) {
		t.Fatalf("the confirmed write was undone:\n%s", got)
	}
	recs, _ := filepath.Glob(filepath.Join(home, ".ssh", backupDir, "config.*.json"))
	if len(recs) != 1 {
		t.Fatalf("records: %q", recs)
	}
	if code := fx.Undo(context.Background()); code != FixExitOK {
		t.Fatalf("undo exit %d\n%s", code, out)
	}
	if got, _ := os.ReadFile(cfg); !bytes.Equal(got, old) {
		t.Fatalf("undo did not restore:\n%s", got)
	}
}
