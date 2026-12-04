package agecheck

import (
	"bytes"
	"strings"
	"testing"

	"github.com/afsharid/pqcheck/internal/finding"
	"github.com/afsharid/pqcheck/internal/report"
)

// canary stands for whatever a variable holds. It must never be printed.
const canary = "pqcheck-canary-value-7f3e"

// rendered is the finding as text and JSON output show it.
func rendered(t *testing.T, f finding.Finding) string {
	t.Helper()
	var b bytes.Buffer
	for _, format := range []report.Format{report.Text, report.JSON} {
		if err := report.Render(&b, []finding.Finding{f}, format); err != nil {
			t.Fatal(err)
		}
	}
	return b.String()
}

// A tool that takes identities, recipients or the age program from a
// variable pqcheck does not read cannot be judged protected (SOPS
// age/keysource.go; passage src/password-store.sh; docs/FACTS.md, "age").
// Only whether the variable is empty is looked at: its value is in no
// output.
func TestUnreadVariablesBlockProtected(t *testing.T) {
	for _, c := range []struct{ tool, env string }{
		{"SOPS", "SOPS_AGE_KEY"},
		{"SOPS", "SOPS_AGE_KEY_CMD"},
		{"SOPS", "SOPS_AGE_SSH_PRIVATE_KEY_FILE"},
		{"SOPS", "SOPS_AGE_SSH_PRIVATE_KEY_CMD"},
		{"passage", "PASSAGE_AGE"},
		{"passage", "PASSAGE_RECIPIENTS_FILE"},
		{"passage", "PASSAGE_RECIPIENTS"},
	} {
		for _, tc := range []struct {
			line string
			want finding.Status
		}{{pqLine, finding.Unknown}, {xLine, finding.Unprotected}} {
			var calls []string
			s := newSys(t, "linux", map[string]string{c.env: canary, "PATH": "/usr/bin"}, &calls)
			write(t, s.Path(sopsLinux), tc.line+"\n")
			f := one(t, s)
			line := c.tool + ": " + c.env + " is set; pqcheck does not read it"
			if f.Status != tc.want || f.Absent || !strings.Contains(f.Detail, line) {
				t.Errorf("%s with a %s identity: %s, absent %v, detail %q; want %s, not absent, and %q",
					c.env, tc.line[:18], f.Status, f.Absent, f.Detail, tc.want, line)
			}
			if out := rendered(t, f); strings.Contains(out, canary) {
				t.Errorf("%s: its value is in the output:\n%s", c.env, out)
			}
		}
	}
	// Set but empty is unset.
	var calls []string
	s := newSys(t, "linux", map[string]string{"SOPS_AGE_KEY": "", "PASSAGE_RECIPIENTS": ""}, &calls)
	write(t, s.Path(sopsLinux), pqLine+"\n")
	if f := one(t, s); f.Status != finding.Protected {
		t.Errorf("empty variables: %+v", f)
	}
}

// passage encrypts to the recipients in the store's .age-recipients when
// there is one, whatever the identities file holds. pqcheck looks only at
// the store root and only stats the file; a root it cannot determine is
// not ruled out either.
func TestPassageRecipientsFileBlocksProtected(t *testing.T) {
	for _, c := range []struct {
		name  string
		env   map[string]string
		home  string
		file  string // .age-recipients made, "" for none
		want  finding.Status
		inDet string
	}{
		{"none", nil, "/home/u", "", finding.Protected, ""},
		{"default store", nil, "/home/u", "/home/u/.passage/store/.age-recipients", finding.Unknown,
			"passage: /home/u/.passage/store/.age-recipients exists"},
		{"PASSAGE_DIR", map[string]string{"PASSAGE_DIR": "/s"}, "/home/u", "/s/.age-recipients", finding.Unknown,
			"passage: /s/.age-recipients exists"},
		{"PASSAGE_DIR elsewhere", map[string]string{"PASSAGE_DIR": "/s"}, "/home/u", "/home/u/.passage/store/.age-recipients", finding.Protected, ""},
		{"relative PASSAGE_DIR", map[string]string{"PASSAGE_DIR": "s"}, "/home/u", "", finding.Unknown,
			"passage: the store directory cannot be determined"},
		{"no home, no PASSAGE_DIR", map[string]string{"XDG_CONFIG_HOME": "/x", "PASSAGE_IDENTITIES_FILE": "/p"}, "", "", finding.Unknown,
			"passage: the store directory cannot be determined"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var calls []string
			s := newSys(t, "linux", c.env, &calls)
			s.Home = c.home
			keys := sopsLinux
			if c.home == "" {
				keys = "/x/sops/age/keys.txt"
				write(t, s.Path("/p"), pqLine+"\n")
			}
			write(t, s.Path(keys), pqLine+"\n")
			if c.file != "" {
				write(t, s.Path(c.file), "age1x\n")
			}
			f := one(t, s)
			if f.Status != c.want || !strings.Contains(f.Detail, c.inDet) {
				t.Fatalf("%s, detail %q; want %s with %q", f.Status, f.Detail, c.want, c.inDet)
			}
		})
	}
}

// What pqcheck does not look at is said in every finding.
func TestLimitsNameWhatIsNotRead(t *testing.T) {
	var calls []string
	f := one(t, newSys(t, "linux", nil, &calls))
	for _, want := range []string{
		"SOPS_AGE_KEY", "SOPS_AGE_KEY_CMD", "SOPS_AGE_SSH_PRIVATE_KEY_FILE", "SOPS_AGE_SSH_PRIVATE_KEY_CMD",
		"~/.ssh/id_ed25519", "~/.ssh/id_rsa",
		"PASSAGE_AGE", "PASSAGE_RECIPIENTS_FILE", "PASSAGE_RECIPIENTS",
		".age-recipients", "subdirector",
	} {
		if !strings.Contains(f.Detail, want) {
			t.Errorf("detail lacks %q: %q", want, f.Detail)
		}
	}
}

