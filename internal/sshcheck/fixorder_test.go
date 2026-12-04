package sshcheck

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

// dyingOn is a dyingWriter that dies on the first write holding word.
type dyingOn struct {
	b    *strings.Builder
	word string
}

func (w dyingOn) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte(w.word)) {
		panic(died{})
	}
	return w.b.Write(p)
}

// FAKE ssh. S6 of round S: the note about a temporary file pqcheck could
// not remove is output too, so it comes after the confirm and rollback;
// a write of it that ends the process leaves the file rolled back.
func TestFixFakeLeftoverNoteAfterRollback(t *testing.T) {
	// The FAKE ssh reads a config that sets the classical order for
	// every host, so the new ~/.ssh/config pqcheck creates (a hard link
	// from a temporary file) changes nothing and is rolled back.
	other := filepath.Join(t.TempDir(), "other_config")
	if err := os.WriteFile(other, []byte("Match all\n    KexAlgorithms curve25519-sha256\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	home := fakeHome(t, map[string]*fakeClient{"/fake/bin/ssh": {cfg: other, list: withHybrid, deflt: classicalFirst}})
	fx := Fixer{Clients: []string{"/fake/bin/ssh"}, Now: time.Now}
	cfg := filepath.Join(home, ".ssh", "config")
	old := removeTemp
	var left []string
	removeTemp = func(p string) error {
		if strings.Contains(filepath.Base(p), ".pqcheck-") {
			left = append(left, p)
			return errors.New("injected remove failure")
		}
		return old(p)
	}
	t.Cleanup(func() {
		removeTemp = old
		for _, l := range left {
			os.Remove(l)
		}
	})
	out := &strings.Builder{}
	fx.Out = dyingOn{out, "could not remove its temporary file"}
	if !applyDying(t, fx) {
		t.Fatalf("output never reached the note (left %q):\n%s", left, out)
	}
	if _, err := os.Lstat(cfg); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("%s was not removed again before the note was printed (%v):\n%s", cfg, err, out)
	}
	if recs, _ := filepath.Glob(filepath.Join(home, ".ssh", backupDir, "config.*.json")); len(recs) != 0 {
		t.Errorf("records left: %q", recs)
	}
}
