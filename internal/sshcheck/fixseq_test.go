package sshcheck

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Item 2 of pre-rc4: an undo record's name is the time --apply ran, and a
// clock that went back names the newest run with an older name. The
// record must therefore carry its own order (seq and prior), and --undo
// must refuse, suggesting no backup to copy, when several records do not
// order provably.

// twoAppliesBack runs --apply twice with a clock that goes back: the
// first run is stamped 11:00:06, the second 11:00:05, so the newest
// record's name sorts before the older one's. recs and baks come back in
// name order: recs[0]/baks[0] are the second run's, recs[1]/baks[1] the
// first's. w1 is what the first --apply wrote.
func twoAppliesBack(t *testing.T) (home, cfg, bdir string, fx Fixer, out *strings.Builder, recs, baks []string, w1 []byte) {
	t.Helper()
	home, fx, out = oneFake(t)
	stamps := []time.Time{
		time.Date(2026, 12, 3, 11, 0, 6, 0, time.UTC),
		time.Date(2026, 12, 3, 11, 0, 5, 0, time.UTC),
	}
	n := 0
	fx.Now = func() time.Time {
		if n >= len(stamps) {
			return stamps[len(stamps)-1]
		}
		s := stamps[n]
		n++
		return s
	}
	cfg = writeCfg(t, home, recOrig)
	ctx := context.Background()
	if code := fx.Apply(ctx); code != FixExitOK {
		t.Fatalf("first apply: exit %d\n%s", code, out)
	}
	w1, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, cfg, "KexAlgorithms curve25519-sha256,mlkem768x25519-sha256\n")
	if code := fx.Apply(ctx); code != FixExitOK {
		t.Fatalf("second apply: exit %d\n%s", code, out)
	}
	bdir = filepath.Join(home, ".ssh", backupDir)
	recs, baks = records(t, bdir)
	if len(recs) != 2 || len(baks) != 2 {
		t.Fatalf("records %q, backups %q", recs, baks)
	}
	if filepath.Base(recs[0]) != "config.20261203T110005.000000000Z.json" {
		t.Fatalf("the second run's record is %s, want the 110005 stamp", recs[0])
	}
	return home, cfg, bdir, fx, out, recs, baks, w1
}

// editRecord applies edit to the undo record at rec.
func editRecord(t *testing.T, rec string, edit func(m map[string]any)) {
	t.Helper()
	data, err := os.ReadFile(rec)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]any{}
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	edit(m)
	if data, err = json.Marshal(m); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rec, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// FAKE ssh. The clock went back between two --apply runs, then the config
// changed by hand or is gone: --undo must stop at the second run's record
// and name only the second run's backup, never the first's — sorting the
// names would pick the first run.
func TestFixFakeUndoClockWentBack(t *testing.T) {
	t.Run("restores newest then oldest", func(t *testing.T) {
		_, cfg, bdir, fx, out, recs, _, w1 := twoAppliesBack(t)
		out.Reset()
		ctx := context.Background()
		if code := fx.Undo(ctx); code != FixExitOK {
			t.Fatalf("first undo: exit %d\n%s", code, out)
		}
		if got := readStr(t, cfg); got != "KexAlgorithms curve25519-sha256,mlkem768x25519-sha256\n" {
			t.Fatalf("first undo restored %q, want the second run's backup\n%s", got, out)
		}
		if !exists(recs[1]) {
			t.Fatalf("the older record %s went with the newest", recs[1])
		}
		writeFile(t, cfg, string(w1))
		out.Reset()
		if code := fx.Undo(ctx); code != FixExitOK {
			t.Fatalf("second undo: exit %d\n%s", code, out)
		}
		if got := readStr(t, cfg); got != recOrig {
			t.Fatalf("second undo restored %q, want the original\n%s", got, out)
		}
		if exists(bdir) {
			t.Fatalf("%s was left behind", bdir)
		}
	})
	t.Run("edited", func(t *testing.T) {
		_, cfg, _, fx, out, _, baks, _ := twoAppliesBack(t)
		writeFile(t, cfg, "# mine\n")
		out.Reset()
		code := fx.Undo(context.Background())
		if code != FixExitNotDone {
			t.Fatalf("exit %d\n%s", code, out)
		}
		if !strings.Contains(out.String(), baks[0]) {
			t.Errorf("the second run's backup %s is not named:\n%s", baks[0], out)
		}
		if strings.Contains(out.String(), baks[1]) {
			t.Errorf("the first run's backup %s is named:\n%s", baks[1], out)
		}
	})
	t.Run("removed", func(t *testing.T) {
		_, cfg, _, fx, out, _, baks, _ := twoAppliesBack(t)
		if err := os.Remove(cfg); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		code := fx.Undo(context.Background())
		if code != FixExitNotDone {
			t.Fatalf("exit %d\n%s", code, out)
		}
		if !strings.Contains(out.String(), baks[0]) {
			t.Errorf("the second run's backup %s is not named:\n%s", baks[0], out)
		}
		if strings.Contains(out.String(), baks[1]) {
			t.Errorf("the first run's backup %s is named:\n%s", baks[1], out)
		}
	})
}

// FAKE ssh. The clock went back and the second run's record — the newest,
// whatever its name sorts as — cannot be used (cut short, or a planted
// partial body). --undo stops there, names its record and backup, and
// never falls back to the first run's backup.
func TestFixFakeUndoClockBackCutNewest(t *testing.T) {
	for name, spoil := range map[string]func(t *testing.T, rec string){
		"cut short": func(t *testing.T, rec string) { cutShort(t, rec) },
		"partial":   func(t *testing.T, rec string) { writeFile(t, rec, "{") },
	} {
		t.Run(name, func(t *testing.T) {
			_, cfg, _, fx, out, recs, baks, _ := twoAppliesBack(t)
			written := readStr(t, cfg)
			spoil(t, recs[0])
			out.Reset()
			code := fx.Undo(context.Background())
			if code != FixExitNotDone {
				t.Fatalf("exit %d\n%s", code, out)
			}
			if got := readStr(t, cfg); got != written {
				t.Errorf("config changed to %q\n%s", got, out)
			}
			for _, want := range []string{recs[0], baks[0], recs[1]} {
				if !strings.Contains(out.String(), want) {
					t.Errorf("output lacks %q:\n%s", want, out)
				}
			}
			if strings.Contains(out.String(), baks[1]) {
				t.Errorf("the first run's backup %s is named:\n%s", baks[1], out)
			}
		})
	}
}

// FAKE ssh. Two records whose order cannot be proven — both partial, both
// without a sequence, or naming each other in prior — must make --undo
// stop without suggesting any backup to copy: guessing which run was
// newest would restore bytes from before the wrong --apply.
func TestFixFakeUndoOrderUnprovable(t *testing.T) {
	t.Run("two partial records", func(t *testing.T) {
		_, cfg, bdir, fx, out, written := appliedOnce(t)
		rec, _ := onlyRecord(t, bdir)
		writeFile(t, rec, "{")
		bad := plantLater(t, bdir, written, "{")
		os.Remove(cfg)
		out.Reset()
		code := fx.Undo(context.Background())
		if code != FixExitNotDone {
			t.Fatalf("exit %d\n%s", code, out)
		}
		if strings.Contains(out.String(), "copy ") {
			t.Errorf("a backup copy is suggested though the order is unprovable:\n%s", out)
		}
		if !exists(bad) {
			t.Errorf("the partial record %s was removed", bad)
		}
	})
	t.Run("two records without a sequence", func(t *testing.T) {
		_, cfg, _, fx, out, recs, _, _ := twoAppliesBack(t)
		for _, rec := range recs {
			editRecord(t, rec, func(m map[string]any) {
				delete(m, "seq")
				delete(m, "prior")
			})
		}
		os.Remove(cfg)
		out.Reset()
		code := fx.Undo(context.Background())
		if code != FixExitNotDone {
			t.Fatalf("exit %d\n%s", code, out)
		}
		if strings.Contains(out.String(), "copy ") {
			t.Errorf("a backup copy is suggested though the order is unprovable:\n%s", out)
		}
	})
	t.Run("seq without prior", func(t *testing.T) {
		// A record carrying seq 999 and no prior must not outrank the
		// older one: with only a number to go on, which run was newest is
		// a guess.
		_, cfg, _, fx, out, recs, _, _ := twoAppliesBack(t)
		editRecord(t, recs[0], func(m map[string]any) {
			delete(m, "prior")
			m["seq"] = 999
		})
		os.Remove(cfg)
		out.Reset()
		code := fx.Undo(context.Background())
		if code != FixExitNotDone {
			t.Fatalf("exit %d\n%s", code, out)
		}
		if strings.Contains(out.String(), "copy ") {
			t.Errorf("a backup copy is suggested though the order is unprovable:\n%s", out)
		}
	})
	t.Run("records naming each other", func(t *testing.T) {
		_, cfg, _, fx, out, recs, _, _ := twoAppliesBack(t)
		editRecord(t, recs[1], func(m map[string]any) {
			m["prior"] = []string{filepath.Base(recs[0])}
		})
		os.Remove(cfg)
		out.Reset()
		code := fx.Undo(context.Background())
		if code != FixExitNotDone {
			t.Fatalf("exit %d\n%s", code, out)
		}
		if strings.Contains(out.String(), "copy ") {
			t.Errorf("a backup copy is suggested though the order is unprovable:\n%s", out)
		}
	})
}
