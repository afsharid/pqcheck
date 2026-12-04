package release

import (
	"strings"
	"testing"
)

// X4 of round X: edits to release.yml that loosen the sign job or reach
// the signing key, each one a form the earlier text checks let through.
// signJobProblems must report every one; the real file passes.
func TestSignJobAllowListMutants(t *testing.T) {
	wf := workflowFile(t, "release.yml")
	if p := signJobProblems(wf); len(p) != 0 {
		t.Fatalf("release.yml itself: %v", p)
	}
	const (
		ancestor     = "      - name: the tagged commit is on main\n        run: sh scripts/release-ancestor.sh \"$GITHUB_SHA\" origin/main\n"
		signIf       = "    if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')\n    needs: build\n"
		digests      = "      - name: check the build's digests\n"
		verifyRun    = "          sh scripts/release-sign.sh verify release/allowed_signers out/dist\n"
		buildRun     = "          sh scripts/release-build.sh \"$VERSION\" out/dist\n"
		assemble     = "      - name: assemble the artifact\n"
		dryRunHeader = "  ancestor-dry-run:\n"
		dryRunJob    = "    runs-on: ubuntu-latest\n    timeout-minutes: 5\n"
		topJobs      = "\njobs:\n"
	)
	type edit struct{ old, new string }
	for _, m := range []struct {
		name  string
		edits []edit
	}{
		// (a) the secrets context in upper case.
		{"toJSON(SECRETS) in the build job", []edit{{assemble,
			assemble + "        env:\n          ALL: ${{ toJSON(SECRETS) }}\n"}}},
		{"SECRETS.X in the build job", []edit{{assemble,
			assemble + "        env:\n          KEY: ${{ SECRETS.RELEASE_SIGNING_KEY }}\n"}}},
		// (b) a # line inside run: | is script text, and Actions expands
		// the expression in it before the shell sees the #.
		{"secrets in a # line of a build run block", []edit{{buildRun,
			"          # ${{ secrets.RELEASE_SIGNING_KEY }}\n" + buildRun}}},
		{"toJSON(secrets) in a # line of a sign run block", []edit{{verifyRun,
			"          # ${{ toJSON(secrets) }}\n" + verifyRun}}},
		{"an expression in a # line of a sign run block", []edit{{verifyRun,
			"          # ${{ toJSON(github.event) }}\n" + verifyRun}}},
		// (c) a continuation line of the sign job's if:.
		{"sign if: continued with || true", []edit{{signIf,
			"    if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')\n      || true\n    needs: build\n"}}},
		// (d) a step in flow style, its if: on the same line.
		{"ancestor step as a flow mapping with if: false", []edit{{ancestor,
			"      - { name: the tagged commit is on main, if: false, run: sh scripts/release-ancestor.sh \"$GITHUB_SHA\" origin/main }\n"}}},
		// (e) a shell that runs nothing.
		{"digest check with shell: 'true {0}'", []edit{{digests,
			digests + "        shell: 'true {0}'\n"}}},
		{"workflow defaults with shell: 'true {0}'", []edit{{topJobs,
			"\ndefaults:\n  run:\n    shell: 'true {0}'\n" + topJobs}}},
		{"workflow env with BASH_ENV", []edit{{topJobs,
			"\nenv:\n  BASH_ENV: ./x\n" + topJobs}}},
		// (f) a check whose failure is ignored.
		{"ancestor check || true", []edit{{ancestor,
			strings.Replace(ancestor, "origin/main\n", "origin/main || true\n", 1)}}},
		// (g) the environment in another job, quoted or escaped.
		{"\"environment\": release in ancestor-dry-run", []edit{{dryRunJob,
			dryRunJob + "    \"environment\": release\n"}}},
		{"'environment': release in ancestor-dry-run", []edit{{dryRunJob,
			dryRunJob + "    'environment': release\n"}}},
		{"escaped \"\\x65nvironment\": release in ancestor-dry-run", []edit{{dryRunJob,
			dryRunJob + "    \"\\x65nvironment\": release\n"}}},
		{"a new job, its keys at five spaces", []edit{{dryRunHeader,
			"  extra:\n     environment: release\n     runs-on: ubuntu-latest\n     steps:\n       - run: \"true\"\n" + dryRunHeader}}},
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
