package release

import (
	"strings"
	"testing"
)

// V4 of round V: a fingerprint in README's install section cut to 42
// characters or grown to 44 (or padded with =) is still a fingerprint
// there, compared whole with the one release/allowed_signers gives.
func TestReadmeFingerprintLength(t *testing.T) {
	r := readText(t, repoFile(t, "README.md"))
	const fp = "SHA256:ysIwykapdfm0d9/e3PYnEZQitlsEflUIALTW8CRpnA8"
	if p := readmeFingerprintProblems(r, fp); len(p) != 0 {
		t.Fatalf("README itself: %v", p)
	}
	for name, other := range map[string]string{
		"42 characters": fp[:len(fp)-1],
		"44 characters": fp + "A",
		"padded":        fp + "=",
	} {
		i := strings.Index(r, fp)
		c := r[:i] + other + r[i+len(fp):]
		if p := readmeFingerprintProblems(c, fp); len(p) == 0 {
			t.Errorf("%s: no problem reported", name)
		}
		// All of them changed: the section names no right one at all.
		if p := readmeFingerprintProblems(strings.ReplaceAll(r, fp, other), fp); len(p) == 0 {
			t.Errorf("%s, every one: no problem reported", name)
		}
	}
}
