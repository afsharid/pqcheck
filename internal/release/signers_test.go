package release

import (
	"strings"
	"testing"
)

// T2 of round T: the signature is checked against the committed
// release/allowed_signers, never only against the copy the artifact
// carries. The release job (tag only) verifies with the checkout's file;
// the install job, in a tag run, requires the artifact's copy to equal
// it, on Linux, macOS and Windows. A dry run keeps the throwaway key's
// file, and a mode that is neither is refused.
func TestReleaseVerifiesWithCommittedSigners(t *testing.T) {
	wf := workflowFile(t, "release.yml")

	rel := job(t, wf, "release")
	inOrder(t, "release job", rel,
		"sh scripts/release-sign.sh verify release/allowed_signers art/dist",
		"cd art/dist",
		"gh release create",
	)
	if strings.Contains(rel, "../allowed_signers") || strings.Contains(rel, "art/allowed_signers") {
		t.Error("the release job verifies with the artifact's allowed_signers")
	}

	install := job(t, wf, "install")
	if !strings.Contains(install, "    env:\n      VERSION: ${{ needs.build.outputs.version }}\n      MODE: ${{ needs.build.outputs.mode }}\n") {
		t.Error("the install job does not know the build's mode")
	}
	inOrder(t, "install, POSIX check", step(t, install, "check SHA256SUMS and its signature"),
		"case $MODE in",
		"tag) cmp ../allowed_signers ../../release/allowed_signers ;;",
		"dry-run) ;;",
		`*) echo "unknown mode $MODE"; exit 1 ;;`,
		"esac",
		"ssh-keygen -Y verify -f ../allowed_signers",
	)
	inOrder(t, "install, Windows check", step(t, install, "README's signature check, Windows form (Windows PowerShell 5.1)"),
		"switch ($env:MODE) {",
		"'tag' { if ((Get-FileHash ..\\allowed_signers).Hash -ne (Get-FileHash ..\\..\\release\\allowed_signers).Hash) {",
		"exit 1 } }",
		"'dry-run' { }",
		`default { Write-Output "unknown mode $env:MODE"; exit 1 }`,
		"Copy-Item ..\\allowed_signers allowed_signers",
		"ssh-keygen.exe -Y verify -f allowed_signers",
	)
}
