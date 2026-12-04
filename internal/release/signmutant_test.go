package release

import (
	"strings"
	"testing"
)

// V2 of round V: signJobProblems reports each way the sign job can be
// loosened in release.yml text: its own if: bent, a step skipped with
// if:, continue-on-error at job or step level, or a secret reached in a
// form secrets.X does not cover. The real file passes.
func TestSignJobProblemsMutants(t *testing.T) {
	wf := workflowFile(t, "release.yml")
	if p := signJobProblems(wf); len(p) != 0 {
		t.Fatalf("release.yml itself: %v", p)
	}
	const jobIfLine = "    if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')\n    needs: build\n"
	type edit struct{ old, new string }
	for _, m := range []struct {
		name  string
		edits []edit
	}{
		{"job if: always()", []edit{{jobIfLine, "    if: always()\n    needs: build\n"}}},
		{"job if: bent, its old text kept in a run line", []edit{
			{jobIfLine, "    if: always()\n    needs: build\n"},
			{"          if [ ! -s release/allowed_signers ]; then\n",
				"          : x    if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')\n          if [ ! -s release/allowed_signers ]; then\n"},
		}},
		{"digest check skipped with if: false", []edit{{"      - name: check the build's digests\n",
			"      - name: check the build's digests\n        if: false\n"}}},
		{"ancestor check with continue-on-error", []edit{{"      - name: the tagged commit is on main\n",
			"      - name: the tagged commit is on main\n        continue-on-error: true\n"}}},
		{"sign job with continue-on-error", []edit{{"    timeout-minutes: 10\n    environment: release\n",
			"    timeout-minutes: 10\n    continue-on-error: true\n    environment: release\n"}}},
		{"toJSON(secrets) in another step", []edit{{"      - name: verify with release/allowed_signers\n",
			"      - name: verify with release/allowed_signers\n        env:\n          ALL: ${{ toJSON(secrets) }}\n"}}},
		{"toJSON(secrets) in the build job", []edit{{"      - name: assemble the artifact\n",
			"      - name: assemble the artifact\n        env:\n          ALL: ${{ toJSON( secrets ) }}\n"}}},
	} {
		t.Run(m.name, func(t *testing.T) {
			w := wf
			for _, e := range m.edits {
				if n := strings.Count(w, e.old); n != 1 {
					t.Fatalf("release.yml holds %q %d times, want once", e.old, n)
				}
				w = strings.Replace(w, e.old, e.new, 1)
			}
			if p := signJobProblems(w); len(p) == 0 {
				t.Error("no problem reported")
			}
		})
	}
}
