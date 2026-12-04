package release

import (
	"strings"
	"testing"
)

// uncomment drops comments from workflow text, YAML and shell alike: a
// line whose first non-blank character is # goes whole, and a # after a
// blank outside quotes ends its line. A # inside a word, such as
// ${VERSION#v} or $#, stays.
func uncomment(s string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.HasPrefix(strings.TrimLeft(l, " \t"), "#") {
			continue
		}
		out = append(out, cutComment(l))
	}
	return strings.Join(out, "\n")
}

// cutComment returns l up to a # that follows a blank outside quotes.
// A backslash outside single quotes escapes the next byte, as in shell:
// don\'t opens no quote and an escaped blank starts no comment.
func cutComment(l string) string {
	var q byte
	blank := false
	for i := 0; i < len(l); i++ {
		c := l[i]
		wasBlank := blank
		blank = false
		switch {
		case q == '"' && c == '\\':
			i++
		case q != 0:
			if c == q {
				q = 0
			}
		case c == '\\':
			i++
		case c == '\'' || c == '"':
			q = c
		case c == '#' && wasBlank:
			return strings.TrimRight(l[:i], " \t")
		case c == ' ' || c == '\t':
			blank = true
		}
	}
	return l
}

// T3 of round T: a check written out as a comment, YAML or shell, does
// not count. Each case comments out or bends one line of release.yml and
// the helpers must no longer find what the tests look for.
func TestWorkflowHelpersDropComments(t *testing.T) {
	wf := workflowFile(t, "release.yml")
	edit := func(t *testing.T, old, new string) string {
		t.Helper()
		if strings.Count(wf, old) != 1 {
			t.Fatalf("release.yml holds %q %d times, want once", old, strings.Count(wf, old))
		}
		return strings.Replace(wf, old, new, 1)
	}

	// A YAML comment after a value: the ancestor check reads as a no-op.
	w := edit(t, `        run: sh scripts/release-ancestor.sh "$GITHUB_SHA" origin/main`,
		`        run: true # sh scripts/release-ancestor.sh "$GITHUB_SHA" origin/main`)
	if _, _, ok := findInOrder(job(t, w, "sign"), `sh scripts/release-ancestor.sh "$GITHUB_SHA" origin/main`); ok {
		t.Error("a check behind a trailing # still counts in job()")
	}
	if _, _, ok := findInOrder(w, `sh scripts/release-ancestor.sh "$GITHUB_SHA" origin/main`); ok {
		t.Error("a check behind a trailing # still counts in findInOrder")
	}

	// A shell comment line in a run: body.
	w = edit(t, `          sh scripts/release-check.sh out/dist . "$SUMS_SHA256"`,
		`          # sh scripts/release-check.sh out/dist . "$SUMS_SHA256"`)
	if strings.Contains(step(t, job(t, w, "sign"), "check the build's digests"), "release-check.sh") {
		t.Error("a shell comment line still counts in step()")
	}

	// A YAML comment line: the build checkout keeps git credentials.
	w = edit(t, "      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0\n        with:\n          persist-credentials: false\n      - uses: actions/setup-go",
		"      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0\n        with:\n          # persist-credentials: false\n          fetch-depth: 1\n      - uses: actions/setup-go")
	if n := strings.Count(job(t, w, "build"), "persist-credentials: false"); n != 0 {
		t.Errorf("a commented persist-credentials: false still counts %d times in job()", n)
	}

	// The key removal step without its if: always().
	w = edit(t, "        if: always()\n        run: rm -f", "        # if: always()\n        run: rm -f")
	if strings.Contains(step(t, job(t, w, "sign"), "remove the signing key file"), "if: always()") {
		t.Error("a commented if: always() still counts in step()")
	}

	// The install job's if: bent behind a comment.
	w = edit(t, installIf+"\n", "    if: ${{ always() }} # "+strings.TrimPrefix(installIf, "    if: ")+"\n")
	if got := jobIf(job(t, w, "install")); strings.HasPrefix(got, installIf+"\n") {
		t.Errorf("a commented-out if: still matches: %q", got)
	}

	// A shell escape outside quotes opens no quote: the comment after
	// don\'t still ends the line (V2 of round V).
	w = edit(t, "          test ! -e out/dist/SHA256SUMS.sig\n", "          echo don\\'t # test ! -e out/dist/SHA256SUMS.sig\n")
	if strings.Contains(step(t, job(t, w, "sign"), "check the build's digests"), "SHA256SUMS.sig") {
		t.Error("a comment after \\' outside quotes still counts in step()")
	}
	w = edit(t, "          test ! -e out/dist/SHA256SUMS.sig\n", "          echo a\\\"b # test ! -e out/dist/SHA256SUMS.sig\n")
	if strings.Contains(step(t, job(t, w, "sign"), "check the build's digests"), "SHA256SUMS.sig") {
		t.Error("a comment after \\\" outside quotes still counts in step()")
	}
	for l, want := range map[string]string{
		`          echo don\'t # x`:     `          echo don\'t`,
		`          echo a\"b # x`:       `          echo a\"b`,
		`          echo 'a\' # x`:       `          echo 'a\'`,
		`          echo "a\" # x" # y`:  `          echo "a\" # x"`,
		`          echo don\'t "#" # x`: `          echo don\'t "#"`,
	} {
		if got := uncomment(l); got != want {
			t.Errorf("uncomment(%q) = %q, want %q", l, got, want)
		}
	}

	// A secret through the index form is a secret reference.
	w = edit(t, "${{ secrets.RELEASE_SIGNING_KEY }}", "${{ secrets['RELEASE_SIGNING_KEY'] }}")
	if n := secretRefs(job(t, w, "sign")); n != 1 {
		t.Errorf("secrets['…'] counts %d times, want 1", n)
	}
	// A secret named only in a comment is no reference.
	w = edit(t, "  sign:\n", "  sign:\n    # ${{ secrets.OTHER }}\n")
	if n := secretRefs(job(t, w, "sign")); n != 1 {
		t.Errorf("a secret in a comment counts: %d references, want 1", n)
	}
}

// What is not a comment stays: # inside a word or inside quotes.
func TestUncommentKeeps(t *testing.T) {
	for _, l := range []string{
		`          git archive --prefix="pqcheck-${VERSION#v}/" HEAD`,
		`          if [ "${REF#refs/tags/}" != "$REF" ]; then`,
		`          echo "a # b"`,
		`          echo 'a # b'`,
		`          [ $# -eq 2 ]`,
		`          printf '%s\n' "x \" # y"`,
	} {
		if got := uncomment(l); got != l {
			t.Errorf("uncomment(%q) = %q", l, got)
		}
	}
	for l, want := range map[string]string{
		"      - uses: actions/checkout@abc # v4.4.0": "      - uses: actions/checkout@abc",
		"          run: true # sh x":                  "          run: true",
		"    # a comment line":                        "",
		"a\n  # b\nc":                                 "a\nc",
	} {
		if got := uncomment(l); got != want {
			t.Errorf("uncomment(%q) = %q, want %q", l, got, want)
		}
	}
}
