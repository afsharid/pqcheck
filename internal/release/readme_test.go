package release

import (
	"regexp"
	"strings"
	"testing"
)

// README describes installing from a release and neither denies nor claims
// that one exists; RELEASING.md no longer asks for a README paragraph to go.
func TestReadmeReleaseState(t *testing.T) {
	read := func(name string) string {
		// Paragraphs wrap at any space; compare with single spaces.
		return strings.Join(strings.Fields(readText(t, repoFile(t, name))), " ")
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

// T5 of round T: README's Windows check of install.ps1 downloads it
// first, in the same block, as the POSIX example does with install.sh.
func TestReadmeWindowsInstallScriptDownload(t *testing.T) {
	r := readText(t, repoFile(t, "README.md"))
	const hash = "Get-FileHash install.ps1 -Algorithm SHA256"
	i := strings.Index(r, hash)
	if i < 0 {
		t.Fatalf("README lacks %q", hash)
	}
	start := strings.LastIndex(r[:i], "```powershell\n")
	if start < 0 {
		t.Fatalf("%q is not in a PowerShell block", hash)
	}
	inOrder(t, "README, Windows install script check", r[start:i+len(hash)],
		"Invoke-WebRequest -UseBasicParsing -OutFile install.ps1 https://github.com/afsharid/pqcheck/releases/download/v0.1.0/install.ps1\n",
		hash,
	)
}
