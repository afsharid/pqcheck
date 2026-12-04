package sshcheck

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Item 2 of review 1: a partial, empty or otherwise unusable undo record
// must not lock --undo, and each way --undo stops has its own message.

const recOrig = "KexAlgorithms curve25519-sha256\n"

// appliedOnce runs one --apply on a config holding recOrig.
func appliedOnce(t *testing.T) (home, cfg, bdir string, fx Fixer, out *strings.Builder, written []byte) {
	t.Helper()
	home, fx, out = oneFake(t)
	cfg = writeCfg(t, home, recOrig)
	if code := fx.Apply(context.Background()); code != FixExitOK {
		t.Fatalf("apply exit %d\n%s", code, out)
	}
	written, _ = os.ReadFile(cfg)
	out.Reset()
	return home, cfg, filepath.Join(home, ".ssh", backupDir), fx, out, written
}

// onlyRecord returns the one undo record in bdir and its backup.
func onlyRecord(t *testing.T, bdir string) (rec, bak string) {
	t.Helper()
	recs, _ := filepath.Glob(filepath.Join(bdir, "config.*.json"))
	baks, _ := filepath.Glob(filepath.Join(bdir, "config.*.bak"))
	if len(recs) != 1 || len(baks) != 1 {
		t.Fatalf("records %q, backups %q", recs, baks)
	}
	return recs[0], baks[0]
}

// laterStamp is later than every stamp oneFake's clock gives in a test.
const laterStamp = "20261203T120059.000000000Z"

// plantLater puts what an interrupted later --apply would leave: its
// backup (of the file as it is) and an undo record with body.
func plantLater(t *testing.T, bdir string, backup []byte, body string) string {
	t.Helper()
	if err := os.WriteFile(filepath.Join(bdir, "config."+laterStamp+".bak"), backup, 0o600); err != nil {
		t.Fatal(err)
	}
	rec := filepath.Join(bdir, "config."+laterStamp+".json")
	if err := os.WriteFile(rec, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return rec
}

func readStr(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		return "<" + err.Error() + ">"
	}
	return string(b)
}

// FAKE ssh. The newest record is partial, empty or not one this pqcheck
// accepts, and the file is still what the record before it wrote: --undo
// warns about the bad record, leaves it, and restores from the good one.
func TestFixFakeUndoSkipsBadNewestRecord(t *testing.T) {
	for name, body := range map[string]func(good []byte) string{
		"partial": func(good []byte) string { return string(good[:len(good)/2]) },
		"empty":   func([]byte) string { return "" },
		"version": func(good []byte) string {
			m := map[string]any{}
			json.Unmarshal(good, &m)
			m["version"] = 99
			b, _ := json.Marshal(m)
			return string(b)
		},
		"field": func(good []byte) string {
			m := map[string]any{}
			json.Unmarshal(good, &m)
			delete(m, "written_sha256")
			b, _ := json.Marshal(m)
			return string(b)
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, cfg, bdir, fx, out, written := appliedOnce(t)
			good, _ := onlyRecord(t, bdir)
			bad := plantLater(t, bdir, written, body([]byte(readStr(t, good))))
			code := fx.Undo(context.Background())
			if got := readStr(t, cfg); got != recOrig {
				t.Errorf("config %q, want the original (exit %d)\n%s", got, code, out)
			}
			if code != FixExitOK {
				t.Errorf("exit %d, want 0\n%s", code, out)
			}
			if !exists(bad) {
				t.Errorf("the bad record was removed")
			}
			if !strings.Contains(out.String(), "warning: undo record "+bad) || !strings.Contains(out.String(), "leaves it in place") {
				t.Errorf("no warning naming %s:\n%s", bad, out)
			}
		})
	}
}

// FAKE ssh. Guard: the newest record is bad and the file holds bytes no
// record explains (that later run did write). The older record does not
// apply: the file stays.
func TestFixFakeUndoBadRecordUnexplainedFile(t *testing.T) {
	_, cfg, bdir, fx, out, written := appliedOnce(t)
	bad := plantLater(t, bdir, written, "{")
	writeFile(t, cfg, "KexAlgorithms mlkem768x25519-sha256\n")
	code := fx.Undo(context.Background())
	if got := readStr(t, cfg); got != "KexAlgorithms mlkem768x25519-sha256\n" {
		t.Fatalf("config overwritten: %q\n%s", got, out)
	}
	if code != FixExitNotDone || !exists(bad) {
		t.Fatalf("exit %d, bad record there %v\n%s", code, exists(bad), out)
	}
}

// FAKE ssh. The only record is partial and its backup differs from the
// file: --undo restores nothing, leaves the record, and names the backup
// of that run for a restore by hand.
func TestFixFakeUndoOnlyRecordPartial(t *testing.T) {
	_, cfg, bdir, fx, out, written := appliedOnce(t)
	rec, bak := onlyRecord(t, bdir)
	data := readStr(t, rec)
	os.WriteFile(rec, []byte(data[:len(data)/2]), 0o600)
	code := fx.Undo(context.Background())
	if got := readStr(t, cfg); got != string(written) {
		t.Fatalf("config changed: %q\n%s", got, out)
	}
	if code != FixExitNotDone || !exists(rec) {
		t.Fatalf("exit %d, record there %v\n%s", code, exists(rec), out)
	}
	for _, want := range []string{"warning: undo record " + rec, "pqcheck changes nothing", bak, "by hand"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

// FAKE ssh. An undo that put the original back and stopped before it
// removed the backup and the record: --undo finishes it.
func TestFixFakeUndoAlreadyOriginal(t *testing.T) {
	_, cfg, bdir, fx, out, _ := appliedOnce(t)
	rec, bak := onlyRecord(t, bdir)
	writeFile(t, cfg, recOrig)
	code := fx.Undo(context.Background())
	if code != FixExitOK {
		t.Errorf("exit %d, want 0\n%s", code, out)
	}
	if exists(rec) || exists(bak) {
		t.Errorf("record there %v, backup there %v", exists(rec), exists(bak))
	}
	if got := readStr(t, cfg); got != recOrig {
		t.Errorf("config %q", got)
	}
	if !strings.Contains(out.String(), "already undone: "+cfg+" has the content it had before --apply") {
		t.Errorf("output:\n%s", out)
	}
}

// FAKE ssh. --apply created the file (Existed=false) and it is gone:
// --undo removes the record and the directories --apply created.
func TestFixFakeUndoCreatedAndGone(t *testing.T) {
	home, fx, out := oneFake(t)
	before := tree(t, home)
	if code := fx.Apply(context.Background()); code != FixExitOK {
		t.Fatalf("apply exit %d\n%s", code, out)
	}
	cfg := filepath.Join(home, ".ssh", "config")
	if err := os.Remove(cfg); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	code := fx.Undo(context.Background())
	if code != FixExitOK {
		t.Errorf("exit %d, want 0\n%s", code, out)
	}
	if got := tree(t, home); got != before {
		t.Errorf("home differs\nbefore:\n%s\nafter:\n%s", before, got)
	}
	if !strings.Contains(out.String(), "already undone: "+cfg+" does not exist") {
		t.Errorf("output:\n%s", out)
	}
}

// FAKE ssh. The file --apply changed is gone: --undo creates nothing and
// names the backup to copy by hand.
func TestFixFakeUndoTargetMissing(t *testing.T) {
	_, cfg, bdir, fx, out, _ := appliedOnce(t)
	rec, bak := onlyRecord(t, bdir)
	os.Remove(cfg)
	code := fx.Undo(context.Background())
	if exists(cfg) {
		t.Errorf("config created")
	}
	if code != FixExitNotDone || !exists(rec) || !exists(bak) {
		t.Errorf("exit %d, record %v, backup %v\n%s", code, exists(rec), exists(bak), out)
	}
	for _, want := range []string{cfg + " is missing", "copy " + bak + " to " + cfg + " by hand"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

// FAKE ssh. The file was edited after --apply: the message keeps its
// words and says what to do by hand.
func TestFixFakeUndoEditedMessage(t *testing.T) {
	_, cfg, bdir, fx, out, _ := appliedOnce(t)
	_, bak := onlyRecord(t, bdir)
	writeFile(t, cfg, "# mine\n")
	if code := fx.Undo(context.Background()); code != FixExitNotDone {
		t.Fatalf("exit %d\n%s", code, out)
	}
	for _, want := range []string{"changed after pqcheck wrote it", bak, "to restore it by hand, copy the backup over it"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

// FAKE ssh. The backup is missing, or is not the file --apply backed up:
// distinct messages, the file left as it is.
func TestFixFakeUndoBackupProblems(t *testing.T) {
	t.Run("missing", func(t *testing.T) {
		_, cfg, bdir, fx, out, written := appliedOnce(t)
		_, bak := onlyRecord(t, bdir)
		os.Remove(bak)
		code := fx.Undo(context.Background())
		if code != FixExitNotDone || readStr(t, cfg) != string(written) {
			t.Fatalf("exit %d, config %q\n%s", code, readStr(t, cfg), out)
		}
		if want := "the backup " + bak + " is missing"; !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	})
	t.Run("digest", func(t *testing.T) {
		_, cfg, bdir, fx, out, written := appliedOnce(t)
		_, bak := onlyRecord(t, bdir)
		writeFile(t, bak, "# another file\n")
		code := fx.Undo(context.Background())
		if code != FixExitNotDone || readStr(t, cfg) != string(written) {
			t.Fatalf("exit %d, config %q\n%s", code, readStr(t, cfg), out)
		}
		for _, want := range []string{"the backup " + bak + " does not have the sha256 the undo record names", "compare them by hand"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("output lacks %q:\n%s", want, out)
			}
		}
	})
}

// FAKE ssh. pqcheck dies while it writes the undo record (before the
// record gets its name). What it leaves must not stand in for a record:
// --undo finds none, and a later --apply and --undo work.
func TestFixFakeRecordCrashBeforeRename(t *testing.T) {
	home, fx, out := oneFake(t)
	cfg := writeCfg(t, home, recOrig)
	type crash struct{}
	old := exclWrite
	exclWrite = func(f *os.File, data []byte) (int, error) {
		if strings.HasSuffix(f.Name(), ".json") {
			f.Write(data[:len(data)/2])
			// A crash closes the handle; an open one keeps Windows from
			// removing the file, and the test's directory, afterwards.
			f.Close()
			panic(crash{})
		}
		return old(f, data)
	}
	func() {
		defer func() {
			if r := recover(); r != nil {
				if _, ok := r.(crash); !ok {
					panic(r)
				}
			}
		}()
		fx.Apply(context.Background())
		t.Fatal("the record write did not crash")
	}()
	exclWrite = old
	if got := readStr(t, cfg); got != recOrig {
		t.Fatalf("config %q", got)
	}
	out.Reset()
	code := fx.Undo(context.Background())
	if code != FixExitNotDone || !strings.Contains(out.String(), "no pqcheck backup found") || strings.Contains(out.String(), "refused") {
		t.Errorf("undo after the crash: exit %d\n%s", code, out)
	}
	out.Reset()
	if code := fx.Apply(context.Background()); code != FixExitOK {
		t.Fatalf("apply after the crash: exit %d\n%s", code, out)
	}
	if code := fx.Undo(context.Background()); code != FixExitOK || readStr(t, cfg) != recOrig {
		t.Fatalf("undo: exit %d, config %q\n%s", code, readStr(t, cfg), out)
	}
}

// FAKE ssh. S7 of round S: the file is as it was and its backup is
// already gone: --undo removes the record and does not say it removed a
// backup.
func TestFixFakeUndoAlreadyOriginalBackupGone(t *testing.T) {
	_, cfg, bdir, fx, out, _ := appliedOnce(t)
	rec, bak := onlyRecord(t, bdir)
	writeFile(t, cfg, recOrig)
	if err := os.Remove(bak); err != nil {
		t.Fatal(err)
	}
	code := fx.Undo(context.Background())
	t.Logf("exit %d\n%s", code, out)
	if strings.Contains(out.String(), "removed the backup") {
		t.Errorf("output says it removed the backup %s, which was already gone:\n%s", bak, out)
	}
	if code == FixExitOK && exists(rec) {
		t.Errorf("exit 0 and the record %s is still there", rec)
	}
	if !strings.Contains(out.String(), "pqcheck removed the undo record") {
		t.Errorf("output does not say the record went:\n%s", out)
	}
}

// FAKE ssh. D2 of round S: the only record is partial and its backup is
// not a file pqcheck can read (a directory everywhere; on POSIX also mode
// 0000). --undo does not tell the user to copy it over the config; it
// says what the backup is.
func TestFixFakeUndoOnlyRecordPartialBackupUnusable(t *testing.T) {
	for _, c := range []struct {
		name  string
		spoil func(t *testing.T, bak string)
		state string
	}{
		{"directory", func(t *testing.T, bak string) {
			if err := os.Remove(bak); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(bak, 0o700); err != nil {
				t.Fatal(err)
			}
		}, "is not a regular file"},
		{"mode 0000", func(t *testing.T, bak string) {
			if runtime.GOOS == "windows" || os.Geteuid() == 0 {
				t.Skip("mode 0000 does not stop reading here")
			}
			if err := os.Chmod(bak, 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Chmod(bak, 0o600) })
		}, "cannot be read"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, cfg, bdir, fx, out, _ := appliedOnce(t)
			rec, bak := onlyRecord(t, bdir)
			data := readStr(t, rec)
			os.WriteFile(rec, []byte(data[:len(data)/2]), 0o600)
			c.spoil(t, bak)
			out.Reset()
			if code := fx.Undo(context.Background()); code != FixExitNotDone {
				t.Errorf("exit %d", code)
			}
			if strings.Contains(out.String(), "copy "+bak+" over "+cfg) {
				t.Errorf("output tells the user to copy %s over the config", bak)
			}
			if !strings.Contains(out.String(), bak+" "+c.state) {
				t.Errorf("output lacks %q", bak+" "+c.state)
			}
			if t.Failed() {
				t.Logf("output:\n%s", out)
			}
		})
	}
}

// FAKE ssh. D2 of round S, the accepted record: the config is gone or
// changed and the backup is gone too. --undo does not tell the user to
// copy the backup; it says it does not exist.
func TestFixFakeUndoBackupGoneNoCopyHint(t *testing.T) {
	for _, c := range []struct {
		name   string
		config func(t *testing.T, cfg string)
		hint   string
	}{
		{"config missing", func(t *testing.T, cfg string) { os.Remove(cfg) }, "copy "},
		{"config changed", func(t *testing.T, cfg string) { writeFile(t, cfg, "Host x\n") }, "copy the backup over it"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, cfg, bdir, fx, out, _ := appliedOnce(t)
			_, bak := onlyRecord(t, bdir)
			c.config(t, cfg)
			if err := os.Remove(bak); err != nil {
				t.Fatal(err)
			}
			out.Reset()
			if code := fx.Undo(context.Background()); code != FixExitNotDone {
				t.Errorf("exit %d", code)
			}
			if strings.Contains(out.String(), c.hint) {
				t.Errorf("output holds %q though %s is gone", c.hint, bak)
			}
			if !strings.Contains(out.String(), bak+" does not exist") {
				t.Errorf("output lacks %q", bak+" does not exist")
			}
			if t.Failed() {
				t.Logf("output:\n%s", out)
			}
		})
	}
}
