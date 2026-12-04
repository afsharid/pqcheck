package release

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// T6 of round T: the "Verified" claims about winget schema 1.12.0 and
// Homebrew commit 683ae7ad cite files of other repositories; each item
// links the file at a pinned commit, so a reader can open the lines.
var pinnedBlob = regexp.MustCompile(`https://github\.com/[^/\s]+/[^/\s]+/blob/[0-9a-f]{40}/\S+`)

// factsGroup returns the sub-items ("  - ") of the top-level item of
// docs/FACTS.md that starts with head, each with its continuation lines.
func factsGroup(t *testing.T, facts, head string) []string {
	t.Helper()
	lines := strings.Split(facts, "\n")
	start := -1
	for i, l := range lines {
		if strings.HasPrefix(l, head) {
			if start >= 0 {
				t.Fatalf("docs/FACTS.md: more than one item starts with %q", head)
			}
			start = i
		}
	}
	if start < 0 {
		t.Fatalf("docs/FACTS.md: no item starts with %q", head)
	}
	var items []string
	for _, l := range lines[start+1:] {
		if l == "" || strings.HasPrefix(l, "- ") || strings.HasPrefix(l, "#") {
			break
		}
		switch {
		case strings.HasPrefix(l, "  - "):
			items = append(items, l)
		case strings.HasPrefix(l, "    ") && len(items) > 0:
			items[len(items)-1] += "\n" + l
		}
	}
	return items
}

func TestFactsPackagingLinks(t *testing.T) {
	facts := readText(t, repoFile(t, filepath.Join("docs", "FACTS.md")))
	for _, g := range []struct {
		head string
		n    int
	}{
		{"- winget manifest schema 1.12.0, which the templates use", 3},
		{"- Homebrew/brew commit 683ae7ad0065337df60ab7cfea3de3244e91dba4", 3},
	} {
		items := factsGroup(t, facts, g.head)
		if len(items) != g.n {
			t.Errorf("%q: %d items, want %d", g.head, len(items), g.n)
		}
		for _, it := range items {
			if !pinnedBlob.MatchString(it) {
				t.Errorf("%q: an item has no link to a file at a pinned commit:\n%s", g.head, it)
			}
		}
	}
}
