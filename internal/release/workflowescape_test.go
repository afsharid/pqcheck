package release

import (
	"strings"
	"testing"
)

// Z2 of round Z. (a) A YAML double-quoted escape spells a name the text
// checks do not see: "\x73ecrets" is secrets. (b) The on: block decides
// which events run a workflow, and it was not checked. (c) A \ at the end
// of a line inside a double-quoted scalar joins it to the next line.
func TestWorkflowEscapesAndEvents(t *testing.T) {
	rel, ci := workflowFile(t, "release.yml"), workflowFile(t, "ci.yml")
	const (
		escape   = "YAML escape"
		events   = "on: block"
		joined   = "joined"
		assemble = "      - name: assemble the artifact\n"
		ciRunsOn = "    runs-on: ${{ matrix.os }}\n"
		ciOn     = "on:\n  push:\n    branches: [main]\n  pull_request:\n"
		relPush  = "  push:\n    tags: [\"v*\"]\n"
	)
	env := func(v string) string { return assemble + "        env:\n          KEY: " + v + "\n" }
	ciEnv := func(v string) string { return ciRunsOn + "    env:\n      KEY: " + v + "\n" }
	for _, m := range []struct {
		name, wf, old, new, want string
		release                  bool
	}{
		{`\x in release.yml`, rel, assemble, env(`"${{ \x73ecrets.RELEASE_SIGNING_KEY }}"`), escape, true},
		{`\u in release.yml`, rel, assemble, env(`"${{ \u0073ecrets.RELEASE_SIGNING_KEY }}"`), escape, true},
		{`\U in release.yml`, rel, assemble, env(`"${{ \U00000073ecrets.RELEASE_SIGNING_KEY }}"`), escape, true},
		{`$\x7b{ in release.yml`, rel, assemble, env(`"$\x7b{ toJSON(github) }}"`), escape, true},
		{`\u in ci.yml`, ci, ciRunsOn, ciEnv(`"${{ \u0073ecrets.X }}"`), escape, false},
		{`$\x7b{ in ci.yml`, ci, ciRunsOn, ciEnv(`"$\x7b{ github.token }}"`), escape, false},
		{"pull_request_target in release.yml", rel, "  workflow_dispatch:\n", "  workflow_dispatch:\n  pull_request_target:\n", events, true},
		{"push on every tag in release.yml", rel, relPush, "  push:\n    tags: [\"*\"]\n", events, true},
		{"pull_request_target in ci.yml", ci, "  pull_request:\n", "  pull_request:\n  pull_request_target:\n", events, false},
		{"on: push in ci.yml", ci, ciOn, "on: push\n", events, false},
		{"on: [push] in ci.yml", ci, ciOn, "on: [push]\n", events, false},
		{"push on every branch in ci.yml", ci, ciOn, "on:\n  push:\n  pull_request:\n", events, false},
		{`"sec\" and "rets" in release.yml`, rel, assemble, env("\"${{ sec\\\n            rets.RELEASE_SIGNING_KEY }}\""), joined, true},
		{`"$\" and "{{" in ci.yml`, ci, ciRunsOn, ciEnv("\"$\\\n        {{ github.token }}\""), joined, false},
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
				if !strings.Contains(strings.Join(p, "\n"), m.want) {
					t.Errorf("%s: %q; want a problem naming %q", name, p, m.want)
				}
			}
		})
	}
}
