package agecheck

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// S3 of round S. The SOPS release that started trying ~/.ssh/id_ed25519
// and ~/.ssh/id_rsa is stated only with a pinned source: keysource.go at
// the v3.10.0 tag has them, at v3.9.4, the last v3.9 tag, it does not.
func TestFactsSOPSDefaultKeysSourced(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "docs", "FACTS.md"))
	if err != nil {
		t.Fatal(err)
	}
	facts := strings.Join(strings.Fields(string(b)), " ")
	if strings.Contains(facts, "not re-read here") {
		t.Error("docs/FACTS.md keeps a release claim it did not re-read")
	}
	for _, w := range []string{
		"https://github.com/getsops/sops/blob/4ed7060298fbcd00cafa359121ca62091b85bb6f/age/keysource.go#L252-L273",
		"https://github.com/getsops/sops/blob/e794c79e2fda8b4932cf74aded946868295e291b/age/keysource.go",
	} {
		if !strings.Contains(facts, w) {
			t.Errorf("docs/FACTS.md lacks the source %s", w)
		}
	}
}
