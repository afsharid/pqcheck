package release

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"unicode/utf8"
)

// hiddenRune reports the characters a tracked text file must not hold
// raw: the bidirectional controls U+202A to U+202E and U+2066 to U+2069,
// the marks U+200E and U+200F, ESC and BEL. Each can make a file read
// differently from what it holds; source writes them as escapes.
func hiddenRune(r rune) bool {
	switch {
	case r >= 0x202a && r <= 0x202e,
		r >= 0x2066 && r <= 0x2069,
		r == 0x200e, r == 0x200f,
		r == 0x1b, r == 0x07:
		return true
	}
	return false
}

// hiddenIn returns "line:column U+XXXX" for every hidden character in b.
func hiddenIn(b []byte) []string {
	var found []string
	line, col := 1, 1
	for i := 0; i < len(b); {
		r, n := utf8.DecodeRune(b[i:])
		if hiddenRune(r) {
			found = append(found, fmt.Sprintf("%d:%d %U", line, col, r))
		}
		if r == '\n' {
			line, col = line+1, 0
		}
		col++
		i += n
	}
	return found
}

func TestHiddenIn(t *testing.T) {
	got := hiddenIn([]byte("a\u202eb\nc\x1bd\x07\u2066\u200e\u200f\u200d"))
	want := []string{"1:2 U+202E", "2:2 U+001B", "2:4 U+0007", "2:5 U+2066", "2:6 U+200E", "2:7 U+200F"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("hiddenIn = %q, want %q", got, want)
	}
}

// trackedFiles returns the files of the tree at root, relative and
// slash-separated. In a checkout they are the files git tracks, so build
// output is not scanned. A copy without .git, such as git archive gives
// and the release source tarball is, holds only tracked files: there, or
// when git cannot list them, the tree is walked and only regular files
// listed. The walk skips every entry named .git, directory or file, and
// at the root the build output: out/ (the release scripts' directory)
// and each directory the root's .gitignore names as /<name>/ (/bin/,
// /dist/).
func trackedFiles(root string) ([]string, error) {
	if _, err := os.Lstat(filepath.Join(root, ".git")); err == nil {
		if out, err := exec.Command("git", "-C", root, "ls-files", "-z").Output(); err == nil {
			return strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00"), nil
		}
	}
	skip := map[string]bool{"out": true}
	if b, err := os.ReadFile(filepath.Join(root, ".gitignore")); err == nil {
		for _, l := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
			if m := rootDirEntry.FindStringSubmatch(l); m != nil {
				skip[m[1]] = true
			}
		}
	}
	var names []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		if d.Name() == ".git" || (d.IsDir() && skip[filepath.ToSlash(rel)]) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		names = append(names, filepath.ToSlash(rel))
		return nil
	})
	return names, err
}

// rootDirEntry is a .gitignore line for one directory at the root, such
// as /bin/, without wildcards.
var rootDirEntry = regexp.MustCompile(`^/([^/*?\[\\!]+)/$`)

// H1 of round T: a source copy without .git, such as git archive gives,
// still lists its files. A .git directory that git cannot read is skipped
// like any other .git. V5 of round V: so is a .git file (a worktree whose
// git directory is gone), and the walk skips the build output that a
// checkout's .gitignore keeps out of git: the root's /bin/ and /dist/
// entries, and out/.
func TestTrackedFilesWithoutGit(t *testing.T) {
	for _, dotgit := range []string{"none", "directory", "file"} {
		root := t.TempDir()
		files := map[string]string{
			"a.txt":         "x\n",
			"sub/b.txt":     "x\n",
			"sub/.git/HEAD": "x\n",
			"sub/bin/c.txt": "x\n",
			"other/.git":    "gitdir: /nonexistent/pqcheck-test\n",
			"bin/x":         "x\n",
			"dist/y":        "x\n",
			"out/dist/z":    "x\n",
			".gitignore":    "/bin/\n/dist/\n*.test\n",
		}
		switch dotgit {
		case "directory":
			files[".git/config"] = "x\n"
		case "file":
			files[".git"] = "gitdir: /nonexistent/pqcheck-test\n"
		}
		for f, body := range files {
			p := filepath.Join(root, filepath.FromSlash(f))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		got, err := trackedFiles(root)
		if err != nil {
			t.Errorf(".git %s: %v", dotgit, err)
			continue
		}
		sort.Strings(got)
		if want := []string{".gitignore", "a.txt", "sub/b.txt", "sub/bin/c.txt"}; strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf(".git %s: trackedFiles = %q, want %q", dotgit, got, want)
		}
	}
}

// S12 of round S: no tracked text file (one without a NUL byte) holds a
// hidden character raw.
func TestTrackedFilesNoHiddenCharacters(t *testing.T) {
	root := repoFile(t, ".")
	names, err := trackedFiles(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(names) < 10 {
		t.Fatalf("trackedFiles found %d files in %s (git ls-files, or the walk without git), want at least 10", len(names), root)
	}
	for _, n := range names {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(n)))
		if err != nil {
			t.Errorf("%s: %v", n, err)
			continue
		}
		if bytes.IndexByte(b, 0) >= 0 {
			continue
		}
		if f := hiddenIn(b); len(f) > 0 {
			t.Errorf("%s holds a hidden character raw at %s; write it as an escape", n, strings.Join(f, ", "))
		}
	}
}
