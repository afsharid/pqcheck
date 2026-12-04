package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/afsharid/pqcheck/internal/finding"
)

var sample = []finding.Finding{
	{ID: "a", Title: "Item A", Status: finding.Protected, Evidence: "mlkem768x25519-sha256", Version: "OpenSSH_10.5p1", Client: "/usr/bin/ssh"},
	{ID: "b", Title: "Item B", Status: finding.Unprotected, Evidence: "ecdh-sha2-nistp256", Detail: "d", Fix: "f"},
	{ID: "c", Title: "Item C", Status: finding.Unknown, Detail: "ssh not found"},
	{ID: "d", Title: "Item D", Status: finding.Capable, Evidence: "openssl list -kem-algorithms: X25519MLKEM768"},
}

// Both formats must carry the same findings: every ID, status and evidence
// in the JSON output appears in the text output, in the same order.
func TestTextAndJSONShareFindings(t *testing.T) {
	var text, js bytes.Buffer
	if err := Render(&text, sample, Text); err != nil {
		t.Fatal(err)
	}
	if err := Render(&js, sample, JSON); err != nil {
		t.Fatal(err)
	}
	var decoded []finding.Finding
	if err := json.Unmarshal(js.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, js.String())
	}
	if len(decoded) != len(sample) {
		t.Fatalf("JSON has %d findings, want %d", len(decoded), len(sample))
	}
	rest := text.String()
	for i, f := range decoded {
		if f != sample[i] {
			t.Errorf("JSON finding %d = %+v, want %+v", i, f, sample[i])
		}
		for _, want := range []string{"[" + string(f.Status) + "] " + f.Title, f.Evidence, f.Client, f.Version, f.Detail, f.Fix} {
			if want == "" {
				continue
			}
			idx := strings.Index(rest, want)
			if idx < 0 {
				t.Fatalf("text output lacks %q after finding %d:\n%s", want, i, text.String())
			}
			rest = rest[idx+len(want):]
		}
	}
}

func TestEmptyJSONIsArray(t *testing.T) {
	var js bytes.Buffer
	if err := Render(&js, nil, JSON); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(js.String()) != "[]" {
		t.Fatalf("got %q, want []", js.String())
	}
}

func TestExitCode(t *testing.T) {
	p := finding.Finding{Status: finding.Protected, Evidence: "x"}
	u := finding.Finding{Status: finding.Unprotected, Evidence: "x"}
	k := finding.Finding{Status: finding.Unknown}
	cases := []struct {
		name string
		in   []finding.Finding
		want int
	}{
		{"none", nil, 1},
		{"all protected", []finding.Finding{p, p}, 0},
		{"one unprotected", []finding.Finding{p, u}, 1},
		{"one unknown", []finding.Finding{p, k}, 1},
	}
	for _, c := range cases {
		if got := ExitCode(c.in); got != c.want {
			t.Errorf("%s: ExitCode = %d, want %d", c.name, got, c.want)
		}
	}
}
