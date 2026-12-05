package sshcheck

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
// --apply stopped before it made one, or the file did not exist): --undo
// warns and goes back to the record before it.
func TestFixFakeUndoSkipsBadRecordWithoutBackup(t *testing.T) {
	_, cfg, bdir, fx, out, written := appliedOnce(t)
	good, _ := onlyRecord(t, bdir)
	bad := plantLater(t, bdir, written, "{")
	os.Remove(filepath.Join(bdir, "config."+laterStamp+".bak"))
	code := fx.Undo(context.Background())
	if got := readStr(t, cfg); got != recOrig || code != FixExitOK {
		t.Fatalf("exit %d, config %q, want 0 and the original\n%s", code, got, out)
	}
	if exists(good) || !exists(bad) {
		t.Errorf("good record there %v, bad record there %v", exists(good), exists(bad))
	}
	if !strings.Contains(out.String(), "looks at the one before it") {
		t.Errorf("output:\n%s", out)
	}
}
