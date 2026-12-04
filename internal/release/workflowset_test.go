package release

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Y8 of round Y. The workflow tests check ci.yml and release.yml line by
// line; a third workflow would run unchecked. .github/workflows must hold
// exactly these two regular files, and nothing else.
var workflowNames = []string{"ci.yml", "release.yml"}

// workflowAdded is the message for anything else in the directory, and
// workflowMissing the one for a workflow that is not a regular file there.
const (
	workflowAdded   = "a new workflow must be added to the checks"
	workflowMissing = "is not a regular file in .github/workflows"
)

// workflowDirProblems lists what in dir differs from workflowNames.
func workflowDirProblems(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return []string{err.Error()}
	}
	var p []string
	found := map[string]bool{}
	for _, e := range entries {
		n := e.Name()
		if slices.Contains(workflowNames, n) {
			found[n] = e.Type().IsRegular()
			continue
		}
		p = append(p, fmt.Sprintf("%q is there: %s", n, workflowAdded))
	}
	for _, n := range workflowNames {
		if !found[n] {
			p = append(p, fmt.Sprintf("%q %s", n, workflowMissing))
		}
	}
	return p
}

func TestWorkflowDirHoldsExactlyTwoFiles(t *testing.T) {
	if p := workflowDirProblems(repoFile(t, filepath.Join(".github", "workflows"))); len(p) != 0 {
		t.Errorf(".github/workflows: %s", strings.Join(p, "; "))
	}
}

// copyWorkflows copies the two workflows to a new directory.
func copyWorkflows(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, n := range workflowNames {
		data, err := os.ReadFile(repoFile(t, filepath.Join(".github", "workflows", n)))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, n), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestWorkflowDirProblems(t *testing.T) {
	if p := workflowDirProblems(copyWorkflows(t)); len(p) != 0 {
		t.Errorf("a copy of the two workflows: %q; want none", p)
	}
	for _, tc := range []struct {
		name, want, msg string
		change          func(t *testing.T, dir string)
	}{
		{"a third file", "deploy.yml", workflowAdded, func(t *testing.T, dir string) {
			write(t, filepath.Join(dir, "deploy.yml"), "on: push\n")
		}},
		{"a hidden file", ".extra.yaml", workflowAdded, func(t *testing.T, dir string) {
			write(t, filepath.Join(dir, ".extra.yaml"), "on: push\n")
		}},
		{"a subdirectory", "sub", workflowAdded, func(t *testing.T, dir string) {
			if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
				t.Fatal(err)
			}
		}},
		{"release.yml missing", "release.yml", workflowMissing, func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, "release.yml")); err != nil {
				t.Fatal(err)
			}
		}},
		{"ci.yml a directory", "ci.yml", workflowMissing, func(t *testing.T, dir string) {
			p := filepath.Join(dir, "ci.yml")
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(p, 0o755); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		dir := copyWorkflows(t)
		tc.change(t, dir)
		p := strings.Join(workflowDirProblems(dir), "; ")
		if !strings.Contains(p, tc.want) || !strings.Contains(p, tc.msg) {
			t.Errorf("%s: problems %q; want %q named with %q", tc.name, p, tc.want, tc.msg)
		}
	}
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}
