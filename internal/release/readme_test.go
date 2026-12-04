package release

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// README describes installing from a release and neither denies nor claims
// that one exists; RELEASING.md no longer asks for a README paragraph to go.
func TestReadmeReleaseState(t *testing.T) {
	read := func(name string) string {
		b, err := os.ReadFile(repoFile(t, name))
		if err != nil {
			t.Fatal(err)
		}
		// Paragraphs wrap at any space; compare with single spaces.
		return strings.Join(strings.Fields(string(b)), " ")
	}
	readme, releasing := read("README.md"), read("docs/RELEASING.md")
	const gone = "No release of pqcheck is published yet"
	if strings.Contains(readme, gone) {
		t.Errorf("README.md keeps the paragraph %q", gone)
	}
	if strings.Contains(releasing, gone) {
		t.Errorf("docs/RELEASING.md still refers to the paragraph %q", gone)
	}
	claim := regexp.MustCompile(`(?i)(release|pqcheck) (is|has been|was) (now )?(published|released)|is (now )?(in|on) (homebrew|winget)`)
	if m := claim.FindString(readme); m != "" {
		t.Errorf("README.md claims a published release: %q", m)
	}
}
