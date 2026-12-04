package release

import (
	"strings"
	"testing"
)

// Z1 of round Z. YAML reads a CR on its own as a line break, while the
// workflow checks split lines at LF only (readText turns CRLF into LF): a
// CR could hide a step or a key inside what the checks take for one line.
// A CR left after the CRLF conversion is a problem, in both workflows and
// on both check paths.
func TestWorkflowBareCR(t *testing.T) {
	rel, ci := workflowFile(t, "release.yml"), workflowFile(t, "ci.yml")
	const (
		signComment  = "# fetch-depth 0 fetches every branch as origin/* (docs/FACTS.md)."
		buildComment = "# The SHA-256 of SHA256SUMS; the sign job signs only that file."
		ciRunsOn     = "    runs-on: ${{ matrix.os }}"
	)
	for _, m := range []struct {
		name, wf, old, new string
		release            bool
	}{
		{"a step in a sign job comment line", rel, signComment,
			signComment + "\r      - run: echo injected", true},
		{"an environment in a build job comment line", rel, buildComment,
			buildComment + "\r    \"environment\": release", true},
		{"an environment after runs-on in ci.yml", ci, ciRunsOn,
			ciRunsOn + "\r    environment: release", false},
	} {
		t.Run(m.name, func(t *testing.T) {
			if n := strings.Count(m.wf, m.old); n != 1 {
				t.Fatalf("workflow holds %q %d times, want once", m.old, n)
			}
			w := strings.Replace(m.wf, m.old, m.new, 1)
			paths := map[string][]string{"workflowProblems": workflowProblems(w, m.release)}
			if m.release {
				paths["signJobProblems"] = signJobProblems(w)
			}
			for name, p := range paths {
				if !strings.Contains(strings.Join(p, "\n"), "a CR that does not end a line") {
					t.Errorf("%s: %q; want the bare CR reported", name, p)
				}
			}
		})
	}
}
