package sshcheck

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// U5 of round U. A Glob pattern built from a home or backup directory
// reads "[", "*" or "?" in the path as syntax (G4 of round S), so the
// tests list those directories with listDir, records, partials or
// backupEntries. The one Glob left tests a prescan pattern on a directory
// of the test's own (prescan_test.go). userconfig_test.go compares paths
// with samePath, as fix.go does, not with "!=". fix.go no longer says the
// diff's lines are the file's own: unifiedDiff escapes them (S11).
func TestTestsListDirectoriesWithoutGlob(t *testing.T) {
	if b, err := os.ReadFile("fix.go"); err != nil || strings.Contains(strings.Join(strings.Fields(string(b)), " "), "lines are the file's own") {
		t.Errorf("fix.go still says the diff's lines are the file's own (%v)", err)
	}
	glob := "filepath." + "Glob("
	files, err := filepath.Glob("*_test.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("test sources: %q, %v", files, err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			if strings.Contains(line, glob) && !strings.Contains(line, "*_test.go") &&
				!(f == "prescan_test.go" && strings.Contains(line, "foldCase(filepath.Join(e.dir")) {
				t.Errorf("%s:%d: %s", f, i+1, strings.TrimSpace(line))
			}
			if f == "userconfig_test.go" && strings.Contains(line, ".Path != ") {
				t.Errorf("%s:%d compares paths with !=: %s", f, i+1, strings.TrimSpace(line))
			}
		}
	}
}
