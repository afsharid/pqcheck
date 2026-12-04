package release

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
)

// signJobWant is the sign job of release.yml, line for line, with its
// comment lines and blank lines left out and nothing else changed. A
// change to the sign job is a change to this text (X4 of round X).
const signJobWant = `  sign:
    if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')
    needs: build
    runs-on: ubuntu-latest
    timeout-minutes: 10
    environment: release
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with:
          fetch-depth: 0
          persist-credentials: false
      - name: the tagged commit is on main
        run: sh scripts/release-ancestor.sh "$GITHUB_SHA" origin/main
      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2
        with:
          name: unsigned
          path: out
      - name: check the build's digests
        env:
          SUMS_SHA256: ${{ needs.build.outputs.sums }}
        run: |
          sh scripts/release-check.sh out/dist . "$SUMS_SHA256"
          test ! -e out/dist/SHA256SUMS.sig
      - name: release/allowed_signers is committed
        run: |
          if [ ! -s release/allowed_signers ]; then
            echo "::error::release/allowed_signers is not committed; no release is drafted"
            exit 1
          fi
      - name: sign SHA256SUMS (release key)
        env:
          RELEASE_SIGNING_KEY: ${{ secrets.RELEASE_SIGNING_KEY }}
        run: |
          if [ -z "$RELEASE_SIGNING_KEY" ]; then
            echo "::error::the RELEASE_SIGNING_KEY secret is not set; no release is drafted"
            exit 1
          fi
          key="$RUNNER_TEMP/release-signing-key"
          trap 'rm -f "$key"' EXIT
          (umask 077 && printf '%s\n' "$RELEASE_SIGNING_KEY" | tr -d '\r' > "$key")
          sh scripts/release-sign.sh sign "$key" out/dist
          rm -f "$key"
      - name: remove the signing key file
        if: always()
        run: rm -f "$RUNNER_TEMP/release-signing-key"
      - name: verify with release/allowed_signers
        run: |
          sh scripts/release-sign.sh verify release/allowed_signers out/dist
          cp release/allowed_signers out/allowed_signers
          ls -l out out/dist
      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: release
          path: out/
          retention-days: 3
          if-no-files-found: error`

// onCI and onRelease are the on: blocks of ci.yml and release.yml, with
// no comment or blank line: the events that run each workflow (Z2 of
// round Z). A change to the events is a change to this text.
const (
	onCI      = "on:\n  push:\n    branches: [main]\n  pull_request:"
	onRelease = `on:
  pull_request:
    paths:
      - .github/workflows/release.yml
      - .gitattributes
      - go.mod
      - install.sh
      - install.ps1
      - internal/release/**
      - packaging/**
      - release/**
      - scripts/install-e2e.sh
      - scripts/release-*.sh
  workflow_dispatch:
  push:
    tags: ["v*"]`
)

// Keys allowed at the top of a workflow and in a job other than sign. A
// key not listed here, environment and defaults among them, is a problem,
// in whatever form it is written.
var (
	topKeys = map[string]bool{"name": true, "on": true, "permissions": true, "concurrency": true, "jobs": true}
	jobKeys = map[string]bool{"if": true, "needs": true, "runs-on": true, "timeout-minutes": true,
		"outputs": true, "steps": true, "strategy": true, "env": true, "permissions": true}
	plainKey = regexp.MustCompile(`^([a-z][a-z-]*):( |$)`)
	// yamlEscape is a double-quoted escape that names a character by its
	// code, and lineJoin a \ at a line end with the next line's indent,
	// which a double-quoted scalar drops (Z2 of round Z).
	yamlEscape = regexp.MustCompile(`\\[xuU]`)
	lineJoin   = regexp.MustCompile(`\\\n[ \t]*`)
	jobHeader  = regexp.MustCompile(`^  ([A-Za-z_][A-Za-z0-9_-]*):$`)
)

// workflowProblems reads workflow text wf as written in this repository,
// without a YAML parser, and says where it leaves the allow-list:
//
//   - the top-level keys are plain keys from topKeys, jobs last;
//   - under jobs:, a line at two spaces is a job id, plain and unique, and
//     a job's keys are at four spaces;
//   - a job other than sign has only plain keys from jobKeys;
//   - when sign is true, the job sign is signJobWant without its comment
//     and blank lines, and a comment line in it holds no ${{;
//   - the word secrets, in any case and comments included, appears only
//     in the sign job, as often as in signJobWant;
//   - no line holds a CR: readText has turned CRLF into LF, and YAML
//     reads a CR on its own as a line break;
//   - no line holds a \x, \u or \U escape, and joining the lines that
//     end in \ spells no more secrets or ${{ than the text shows;
//   - the on: block, without its comment and blank lines, is onWant for
//     the workflow (onRelease when sign is true, else onCI).
//
// A # line inside a run: | block is script text that Actions expands, so
// the secrets count reads every line.
func workflowProblems(wf string, sign bool) []string {
	var p []string
	bad := func(format string, a ...any) { p = append(p, fmt.Sprintf(format, a...)) }
	commentOrBlank := func(l string) bool {
		t := strings.TrimLeft(l, " \t")
		return t == "" || t[0] == '#'
	}
	indent := func(l string) int { return len(l) - len(strings.TrimLeft(l, " ")) }

	var signLines, signRaw, onLines []string
	inOn := false
	outside := 0
	inJobs, job, first := false, "", false
	seen := map[string]bool{}
	for i, l := range strings.Split(wf, "\n") {
		n := i + 1
		// YAML reads a CR on its own as a line break; these checks split
		// at LF only, so a CR could hide a line from them (Z1 of round Z).
		if strings.Contains(l, "\r") {
			bad("line %d: a CR that does not end a line, which YAML reads as a line break: %q", n, l)
		}
		if yamlEscape.MatchString(l) {
			bad("line %d: a YAML escape (\\x, \\u or \\U) can hide a name from these checks; if one is really needed, the checks must be updated: %q", n, l)
		}
		if !commentOrBlank(l) && indent(l) == 0 {
			inOn = strings.HasPrefix(l, "on:")
		}
		if inOn && !commentOrBlank(l) {
			onLines = append(onLines, l)
		}
		inSign := job == "sign"
		if !commentOrBlank(l) {
			if strings.HasPrefix(strings.TrimLeft(l, " "), "\t") {
				bad("line %d: a tab in the indentation", n)
			}
			switch d := indent(l); {
			case d == 0 && inJobs:
				bad("line %d: a top-level key after jobs: %q", n, l)
			case d == 0:
				m := plainKey.FindStringSubmatch(l)
				if m == nil || !topKeys[m[1]] {
					bad("line %d: top-level key not allowed: %q", n, l)
				} else if m[1] == "jobs" {
					if l != "jobs:" {
						bad("line %d: %q, want jobs: alone", n, l)
					}
					inJobs = true
				}
			case !inJobs:
			case d == 2:
				m := jobHeader.FindStringSubmatch(l)
				if m == nil {
					bad("line %d: not a plain job id: %q", n, l)
					job = "?"
				} else {
					job = m[1]
					if seen[job] {
						bad("line %d: job %q twice", n, job)
					}
					seen[job] = true
				}
				first = true
				inSign = job == "sign" && sign
			case d < 4 || job == "":
				bad("line %d: outside a job: %q", n, l)
			default:
				if first && d != 4 {
					bad("line %d: job %q has its keys at %d spaces, want 4", n, job, d)
				}
				first = false
				if d == 4 && !(sign && job == "sign") {
					if m := plainKey.FindStringSubmatch(strings.TrimPrefix(l, "    ")); m == nil || !jobKeys[m[1]] {
						bad("line %d: job %q: key not allowed: %q", n, job, l)
					}
				}
			}
		}
		if inSign && sign {
			signRaw = append(signRaw, l)
			if !commentOrBlank(l) {
				signLines = append(signLines, l)
			} else if strings.Contains(l, "${{") {
				bad("line %d: a comment line in the sign job holds an expression: %q", n, l)
			}
		} else {
			outside += strings.Count(strings.ToLower(l), "secrets")
		}
	}
	if outside != 0 {
		bad("%d uses of secrets outside the sign job, in any case and comments included, want 0", outside)
	}
	onWant := onCI
	if sign {
		onWant = onRelease
	}
	if got := strings.Join(onLines, "\n"); got != onWant {
		bad("the on: block is\n%s\nwant\n%s", got, onWant)
	}
	j := lineJoin.ReplaceAllString(wf, "")
	if strings.Count(strings.ToLower(j), "secrets") != strings.Count(strings.ToLower(wf), "secrets") ||
		strings.Count(j, "${{") != strings.Count(wf, "${{") {
		bad("a \\ at a line end, joined to the next line, spells secrets or ${{ the text does not show")
	}
	if !sign {
		return p
	}
	if !seen["sign"] {
		return append(p, "no sign job")
	}
	got, want := strings.Split(strings.Join(signLines, "\n"), "\n"), strings.Split(signJobWant, "\n")
	for i := 0; i < len(got) || i < len(want); i++ {
		var g, w string
		if i < len(got) {
			g = got[i]
		}
		if i < len(want) {
			w = want[i]
		}
		if g != w {
			bad("the sign job differs from signJobWant at its line %d: %q, want %q", i+1, g, w)
			break
		}
	}
	if g, w := strings.Count(strings.ToLower(strings.Join(signRaw, "\n")), "secrets"), strings.Count(strings.ToLower(signJobWant), "secrets"); g != w {
		bad("%d uses of secrets in the sign job, comments included, want %d", g, w)
	}
	return p
}

// ci.yml has no sign job: no job in it may name an environment and no
// line may name secrets.
func TestCIWorkflowAllowList(t *testing.T) {
	ci := workflowFile(t, "ci.yml")
	if p := workflowProblems(ci, false); len(p) != 0 {
		t.Fatalf("ci.yml itself: %v", p)
	}
	for name, e := range map[string][2]string{
		"environment in the check job": {"    runs-on: ${{ matrix.os }}\n", "    runs-on: ${{ matrix.os }}\n    environment: release\n"},
		"quoted environment":           {"    runs-on: ${{ matrix.os }}\n", "    runs-on: ${{ matrix.os }}\n    \"environment\": release\n"},
		"SECRETS in a comment line":    {"    steps:\n", "    steps:\n      # ${{ toJSON(SECRETS) }}\n"},
		"a job named sign":             {"jobs:\n", "jobs:\n  sign:\n    environment: release\n    runs-on: ubuntu-latest\n    steps:\n      - run: \"true\"\n"},
	} {
		t.Run(name, func(t *testing.T) {
			if strings.Count(ci, e[0]) != 1 {
				t.Fatalf("ci.yml holds %q %d times, want once", e[0], strings.Count(ci, e[0]))
			}
			if p := workflowProblems(strings.Replace(ci, e[0], e[1], 1), false); len(p) == 0 {
				t.Error("no problem reported")
			}
		})
	}
}
