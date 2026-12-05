package sshcheck

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// listDir returns the paths of the entries of dir whose names keep,
// sorted. It reads the directory instead of matching a pattern: a Glob
// pattern built from a path reads "[", "*" or "?" in it as syntax.
func listDir(t *testing.T, dir string, keep func(name string) bool) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	var l []string
	for _, e := range entries {
		if keep(e.Name()) {
			l = append(l, filepath.Join(dir, e.Name()))
		}
	}
	return l
}

// G4 of round S: the helpers that list backups, records and partial
// records read the directory and filter names, so a home whose name holds
// a Glob metacharacter such as "[" is listed like any other.
func TestListHelpersHomeWithBracket(t *testing.T) {
	home := filepath.Join(t.TempDir(), "a[b")
	bdir := filepath.Join(home, ".ssh", backupDir)
	if err := os.MkdirAll(bdir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"config.1.json", "config.1.bak", ".partial-config.2.json", "other"} {
		writeFile(t, filepath.Join(bdir, n), "x")
	}
	recs, baks := records(t, bdir)
	if len(recs) != 1 || recs[0] != filepath.Join(bdir, "config.1.json") {
		t.Errorf("records: %q", recs)
	}
	if len(baks) != 1 || baks[0] != filepath.Join(bdir, "config.1.bak") {
		t.Errorf("backups: %q", baks)
	}
	if p := partials(t, bdir); len(p) != 1 || p[0] != filepath.Join(bdir, ".partial-config.2.json") {
		t.Errorf("partials: %q", p)
	}
	if e := backupEntries(t, home); len(e) != 4 {
		t.Errorf("backupEntries: %q", e)
	}
}

// pqTemps lists the temporary files pqcheck creates beside a config.
func pqTemps(t *testing.T, dir string) []string {
	t.Helper()
	return listDir(t, dir, func(n string) bool { return strings.HasPrefix(n, ".pqcheck-") })
}
