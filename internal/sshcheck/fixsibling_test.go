package sshcheck

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// R1 of the review-1 audit: an undo record --undo cannot use is skipped
// only when the backup with its time stamp is missing or holds the bytes
// the target has now (that --apply stopped before it changed the file).
// When that backup differs from the target, the newer --apply may have
// changed it: --undo stops, changes nothing and names the backup.

// records returns the undo records and backups in bdir, oldest first.
func records(t *testing.T, bdir string) (recs, baks []string) {
	t.Helper()
	named := func(suffix string) func(string) bool {
		// config.*.json and config.*.bak as Glob read them.
		return func(n string) bool {
			return len(n) >= len("config.")+len(suffix) && strings.HasPrefix(n, "config.") && strings.HasSuffix(n, suffix)
		}
	}
	return listDir(t, bdir, named(".json")), listDir(t, bdir, named(".bak"))
}

// cutShort leaves the first half of rec, as a crash would.
func cutShort(t *testing.T, rec string) {
	t.Helper()
	data := readStr(t, rec)
	if err := os.WriteFile(rec, []byte(data[:len(data)/2]), 0o600); err != nil {
		t.Fatal(err)
	}
}

// checkStopped asserts that --undo stopped on the unusable newest record:
// exit 1, every record and backup still there, no "already undone", and a
// message naming the record, its backup, the copy by hand and, when there
// is one, the older record it did not fall back to.
func checkStopped(t *testing.T, code int, out string, recs, baks []string, cfg, older string) {
	t.Helper()
	if code != FixExitNotDone {
		t.Errorf("exit %d, want %d", code, FixExitNotDone)
	}
	for _, p := range append(append([]string{}, recs...), baks...) {
		if !exists(p) {
			t.Errorf("%s was removed", p)
		}
	}
	if strings.Contains(out, "already undone") {
		t.Errorf("output says already undone")
	}
	newest := recs[len(recs)-1]
	stamp, _ := recordStamp(filepath.Base(newest))
	bak := filepath.Join(filepath.Dir(newest), "config."+stamp+".bak")
	wants := []string{newest, bak, "copy " + bak + " over " + cfg}
	if older != "" {
		wants = append(wants, older)
	}
	for _, w := range wants {
		if !strings.Contains(out, w) {
			t.Errorf("output lacks %q", w)
		}
	}
	if t.Failed() {
		t.Logf("output:\n%s", out)
	}
}

// FAKE ssh. Scenario A: --apply created the file (T1), the user edited it,
// a second --apply backed it up (T2.bak) and its record is cut short, then
// the file was removed. Falling back to T1 says "already undone" and
// removes T1's record; T2.bak, the user's file, is never named.
func TestFixFakeUndoStopsAtBadRecordCreatedThenEdited(t *testing.T) {
	home, fx, out := oneFake(t)
	cfg := filepath.Join(home, ".ssh", "config")
	if code := fx.Apply(context.Background()); code != FixExitOK {
		t.Fatalf("first apply: exit %d\n%s", code, out)
	}
	writeFile(t, cfg, recOrig)
	if code := fx.Apply(context.Background()); code != FixExitOK {
		t.Fatalf("second apply: exit %d\n%s", code, out)
	}
	bdir := filepath.Join(home, ".ssh", backupDir)
	recs, baks := records(t, bdir)
	if len(recs) != 2 || len(baks) != 1 {
		t.Fatalf("records %q, backups %q", recs, baks)
	}
	cutShort(t, recs[1])
	if err := os.Remove(cfg); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	code := fx.Undo(context.Background())
	if exists(cfg) {
		t.Errorf("config created")
	}
	checkStopped(t, code, out.String(), recs, baks, cfg, recs[0])
}

// FAKE ssh. Scenario B: --apply wrote B over A (T1), the user changed the
// file to X, a second --apply wrote the same B over X (T2.bak = X) and its
// record is cut short. T1's record matches the file, so falling back puts
// back A, older than X.
func TestFixFakeUndoStopsAtBadRecordSameBytesWritten(t *testing.T) {
	home, fx, out := oneFake(t)
	cfg := writeCfg(t, home, recOrig)
	if code := fx.Apply(context.Background()); code != FixExitOK {
		t.Fatalf("first apply: exit %d\n%s", code, out)
	}
	written := readStr(t, cfg)
	const x = "KexAlgorithms curve25519-sha256,mlkem768x25519-sha256\n"
	writeFile(t, cfg, x)
	if code := fx.Apply(context.Background()); code != FixExitOK {
		t.Fatalf("second apply: exit %d\n%s", code, out)
	}
	if got := readStr(t, cfg); got != written {
		t.Fatalf("the second apply wrote %q, not the bytes of the first %q", got, written)
	}
	bdir := filepath.Join(home, ".ssh", backupDir)
	recs, baks := records(t, bdir)
	if len(recs) != 2 || len(baks) != 2 || readStr(t, baks[1]) != x {
		t.Fatalf("records %q, backups %q", recs, baks)
	}
	cutShort(t, recs[1])
	out.Reset()
	code := fx.Undo(context.Background())
	if got := readStr(t, cfg); got != written {
		t.Errorf("config is %q, want it left as %q", got, written)
	}
	checkStopped(t, code, out.String(), recs, baks, cfg, recs[0])
}

// FAKE ssh. Guard: the bad newest record's backup cannot be read as a
// regular file (here a directory): pqcheck cannot compare it, so it stops.
func TestFixFakeUndoStopsWhenSiblingUnreadable(t *testing.T) {
	_, cfg, bdir, fx, out, written := appliedOnce(t)
	good, _ := onlyRecord(t, bdir)
	bad := plantLater(t, bdir, written, "{")
	bak := filepath.Join(bdir, "config."+laterStamp+".bak")
	os.Remove(bak)
	if err := os.Mkdir(bak, 0o700); err != nil {
		t.Fatal(err)
	}
	code := fx.Undo(context.Background())
	if got := readStr(t, cfg); got != string(written) {
		t.Errorf("config %q, want it left as written", got)
	}
	if code != FixExitNotDone || !exists(good) || !exists(bad) {
		t.Errorf("exit %d, good record there %v, bad record there %v\n%s", code, exists(good), exists(bad), out)
	}
}

// FAKE ssh. Guard: the bad newest record has no backup beside it (that
// --apply stopped before it made one, created the file, or lost the
// backup): --undo cannot tell what that --apply wrote, so it stops,
// changes nothing and suggests no backup to copy.
func TestFixFakeUndoStopsAtBadRecordWithoutBackup(t *testing.T) {
	_, cfg, bdir, fx, out, written := appliedOnce(t)
	good, bak := onlyRecord(t, bdir)
	bad := plantLater(t, bdir, written, "{")
	os.Remove(filepath.Join(bdir, "config."+laterStamp+".bak"))
	code := fx.Undo(context.Background())
	if got := readStr(t, cfg); got != string(written) || code != FixExitNotDone {
		t.Fatalf("exit %d, config %q, want 1 and the file --apply left\n%s", code, got, out)
	}
	for _, p := range []string{good, bad, bak} {
		if !exists(p) {
			t.Errorf("%s was removed", p)
		}
	}
	if strings.Contains(out.String(), "looks at the one before it") || strings.Contains(out.String(), "copy ") || strings.Contains(out.String(), bak) {
		t.Errorf("output suggests falling back or copying a backup:\n%s", out)
	}
}

// twoAppliesBackCreated applies twice with a clock that goes back: the
// first run (110006) backs up the existing config to B1 and writes W1;
// the config is then removed, and the second run (110005) creates it
// (Existed: false, so no backup is made) and its record R2 is cut short.
// recs/baks come back in name order: recs[0] is R2, recs[1] is R1;
// baks[0] is B1.
func twoAppliesBackCreated(t *testing.T, first string) (home, cfg, bdir string, fx Fixer, out *strings.Builder, recs, baks []string, w2 []byte) {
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
	cfg = writeCfg(t, home, first)
	ctx := context.Background()
	if code := fx.Apply(ctx); code != FixExitOK {
		t.Fatalf("first apply: exit %d\n%s", code, out)
	}
	if err := os.Remove(cfg); err != nil {
		t.Fatal(err)
	}
	if code := fx.Apply(ctx); code != FixExitOK {
		t.Fatalf("second apply: exit %d\n%s", code, out)
	}
	var err error
	if w2, err = os.ReadFile(cfg); err != nil {
		t.Fatal(err)
	}
	bdir = filepath.Join(home, ".ssh", backupDir)
	recs, baks = records(t, bdir)
	if len(recs) != 2 || len(baks) != 1 {
		t.Fatalf("records %q, backups %q", recs, baks)
	}
	if filepath.Base(recs[0]) != "config.20261203T110005.000000000Z.json" {
		t.Fatalf("the second run's record is %s, want the 110005 stamp", recs[0])
	}
	writeFile(t, recs[0], "{")
	out.Reset()
	return home, cfg, bdir, fx, out, recs, baks, w2
}

// FAKE ssh. The second --apply created the config after it was removed
// (Existed: false, no backup) at an earlier clock stamp, and its record
// is unreadable: --undo stops, leaves the config and the first run's
// record and backup in place, and never suggests copying that backup —
// whether or not the two runs wrote the same bytes.
func TestFixFakeUndoClockBackCreatedNoBackup(t *testing.T) {
	for name, first := range map[string]string{
		"different bytes": recOrig,    // W2 (a created file) differs from W1
		"same bytes":      "Host *\n", // W1 = W2 = a created file's content
	} {
		t.Run(name, func(t *testing.T) {
			_, cfg, _, fx, out, recs, baks, w2 := twoAppliesBackCreated(t, first)
			code := fx.Undo(context.Background())
			if code != FixExitNotDone {
				t.Fatalf("exit %d\n%s", code, out)
			}
			if got := readStr(t, cfg); got != string(w2) {
				t.Errorf("config changed to %q\n%s", got, out)
			}
			for _, p := range append(append([]string{}, recs...), baks...) {
				if !exists(p) {
					t.Errorf("%s was removed", p)
				}
			}
			if strings.Contains(out.String(), "copy ") || strings.Contains(out.String(), baks[0]) {
				t.Errorf("the first run's backup is named or a copy is suggested:\n%s", out)
			}
		})
	}
}
