package guide_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/afsharid/pqcheck/internal/agecheck"
	"github.com/afsharid/pqcheck/internal/browsercheck"
	"github.com/afsharid/pqcheck/internal/diskcheck"
	"github.com/afsharid/pqcheck/internal/finding"
	"github.com/afsharid/pqcheck/internal/gpgcheck"
	"github.com/afsharid/pqcheck/internal/guide"
	"github.com/afsharid/pqcheck/internal/machine"
	"github.com/afsharid/pqcheck/internal/msgcheck"
	"github.com/afsharid/pqcheck/internal/opensslcheck"
	"github.com/afsharid/pqcheck/internal/wgcheck"
)

func TestFix(t *testing.T) {
	if got := guide.Fix("do x", "disk"); got != "do x; see https://github.com/afsharid/pqcheck/blob/main/docs/guides/disk.md" {
		t.Fatal(got)
	}
}

// fake is an empty machine of goos: every finding the audits return on it
// is one without an automatic fix.
func fake(t *testing.T, goos string) machine.System {
	return machine.System{
		GOOS: goos, Root: t.TempDir(), Home: "/home/u",
		Getenv: func(string) string { return "" },
		Run: func(context.Context, string, ...string) ([]byte, error) {
			return nil, errors.New("not run")
		},
		RegRead: func(string, string) (string, error) { return "", errors.New("absent") },
	}
}

var linkRe = regexp.MustCompile(regexp.QuoteMeta(guide.Base) + `([a-z0-9-]+)\.md`)

// Every audit finding except ssh.kex, which has an automatic fix, ends its
// Fix with a guide link, and every linked guide exists in docs/guides.
func TestEveryFindingLinksAGuide(t *testing.T) {
	seen := map[string]bool{}
	for _, goos := range []string{"darwin", "linux", "windows"} {
		s := fake(t, goos)
		var fs []finding.Finding
		fs = append(fs, browsercheck.Audit(context.Background(), browsercheck.System(s))...)
		fs = append(fs, opensslcheck.Audit(context.Background(), s)...)
		fs = append(fs, agecheck.Audit(context.Background(), s)...)
		fs = append(fs, gpgcheck.Audit(context.Background(), s)...)
		fs = append(fs, wgcheck.Audit(context.Background(), s)...)
		fs = append(fs, diskcheck.Audit(context.Background(), s)...)
		fs = append(fs, msgcheck.Audit(context.Background(), s)...)
		for _, f := range fs {
			m := linkRe.FindStringSubmatch(f.Fix)
			if m == nil || !strings.HasSuffix(f.Fix, m[0]) {
				t.Errorf("%s on %s: Fix %q does not end with a guide link", f.ID, goos, f.Fix)
				continue
			}
			seen[strings.SplitN(f.ID, ".", 2)[0]+" "+m[1]] = true
		}
	}
	for _, want := range []string{"browser browsers", "openssl openssl", "disk disk", "messaging messaging", "files age", "files gnupg", "vpn wireguard"} {
		if !seen[want] {
			t.Errorf("no finding linked %q; seen %v", want, seen)
		}
	}
	for k := range seen {
		name := strings.Fields(k)[1]
		if _, err := os.Stat(filepath.Join("..", "..", "docs", "guides", name+".md")); err != nil {
			t.Errorf("linked guide missing: %v", err)
		}
	}
}

// Every link to a guide written anywhere in the Go sources names a file
// that exists.
func TestGuideNamesInSourcesExist(t *testing.T) {
	re := regexp.MustCompile(`guide\.(?:Fix|URL)\([^;\n]*?"([a-z0-9-]+)"\)|guideName = "([a-z0-9-]+)"`)
	err := filepath.WalkDir(filepath.Join("..", ".."), func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		for _, m := range re.FindAllStringSubmatch(string(data), -1) {
			name := m[1] + m[2]
			if _, err := os.Stat(filepath.Join("..", "..", "docs", "guides", name+".md")); err != nil {
				t.Errorf("%s links guide %q: %v", p, name, err)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Shell blocks in the guides, the README and docs/RELEASING.md hold no
// # comments:
// interactive zsh, the macOS default, runs a pasted "#" as a command
// unless INTERACTIVE_COMMENTS is set (docs/FACTS.md, "age").
func TestNoCommentsInShellBlocks(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join("..", "..", "docs", "guides", "*.md"))
	files = append(files, filepath.Join("..", "..", "README.md"), filepath.Join("..", "..", "docs", "RELEASING.md"))
	shell := map[string]bool{"": true, "sh": true, "bash": true, "shell": true, "zsh": true, "console": true}
	comment := regexp.MustCompile(`(^|\s)#`)
	for _, name := range files {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		in, check := false, false
		for i, line := range strings.Split(string(data), "\n") {
			if l := strings.TrimSpace(line); strings.HasPrefix(l, "```") {
				in, check = !in, !in && shell[strings.TrimPrefix(l, "```")]
				continue
			}
			if check && comment.MatchString(line) {
				t.Errorf("%s:%d: a # comment in a shell block: %s", filepath.Base(name), i+1, line)
			}
		}
	}
	if len(files) < 9 {
		t.Fatalf("only %d files checked", len(files))
	}
}
