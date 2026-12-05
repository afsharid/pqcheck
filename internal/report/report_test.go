package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/afsharid/pqcheck/internal/finding"
)

var sample = []finding.Finding{
	{ID: "a", Title: "Item A", Status: finding.Protected, Evidence: "mlkem768x25519-sha256", Version: "OpenSSH_10.5p1", Client: "/usr/bin/ssh", HostIdentity: "not checked"},
	{ID: "b", Title: "Item B", Status: finding.Unprotected, Evidence: "ecdh-sha2-nistp256", Detail: "d", Fix: "f"},
	{ID: "c", Title: "Item C", Status: finding.Unknown, Detail: "ssh not found"},
	{ID: "d", Title: "Item D", Status: finding.Capable, Evidence: "openssl list -kem-algorithms: X25519MLKEM768"},
	{ID: "e", Title: "Item E", Status: finding.Unknown, Detail: "no openssl on PATH", Absent: true},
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
		for _, want := range []string{"[" + string(f.Status) + "] " + f.Title, f.Evidence, f.Client, f.Version, f.Detail, f.HostIdentity, f.Fix} {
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

// An absent finding says it is not installed and not counted, and keeps
// the word unknown; a counted unknown has no such line.
func TestAbsentText(t *testing.T) {
	var b bytes.Buffer
	if err := Render(&b, sample[2:], Text); err != nil {
		t.Fatal(err)
	}
	got := b.String()
	if !strings.Contains(got, "[unknown] Item E\n  absent:   "+AbsentNote+"\n") {
		t.Fatalf("absent line missing:\n%s", got)
	}
	if strings.Count(got, AbsentNote) != 1 {
		t.Fatalf("the absent line belongs to Item E only:\n%s", got)
	}
	var js bytes.Buffer
	if err := Render(&js, sample[2:4], JSON); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(js.String(), "absent") {
		t.Fatalf("absent is omitted when false:\n%s", js.String())
	}
}

func TestExitCode(t *testing.T) {
	p := finding.Finding{Status: finding.Protected, Evidence: "x"}
	c := finding.Finding{Status: finding.Capable, Evidence: "x"}
	u := finding.Finding{Status: finding.Unprotected, Evidence: "x"}
	k := finding.Finding{Status: finding.Unknown}
	a := finding.Finding{Status: finding.Unknown, Absent: true}
	// Absent on another status changes nothing.
	ua := finding.Finding{Status: finding.Unprotected, Evidence: "x", Absent: true}
	bad := finding.Finding{Status: "safe", Evidence: "x"}
	cases := []struct {
		name string
		in   []finding.Finding
		want int
	}{
		{"empty", nil, 4},
		{"empty non-nil", []finding.Finding{}, 4},
		{"protected only", []finding.Finding{p, p}, 0},
		{"capable only", []finding.Finding{c, c}, 0},
		{"protected and capable", []finding.Finding{p, c}, 0},
		{"absent only", []finding.Finding{a, a}, 0},
		{"protected and absent", []finding.Finding{p, a}, 0},
		{"capable and absent", []finding.Finding{a, c}, 0},
		{"unprotected only", []finding.Finding{u}, 1},
		{"protected and unprotected", []finding.Finding{p, u}, 1},
		{"unprotected and unknown", []finding.Finding{u, k}, 1},
		{"unknown and unprotected", []finding.Finding{k, u}, 1},
		{"unprotected and absent", []finding.Finding{a, u}, 1},
		{"absent flag on unprotected", []finding.Finding{ua}, 1},
		{"every status", []finding.Finding{p, c, u, k, a}, 1},
		{"unknown only", []finding.Finding{k}, 4},
		{"protected and unknown", []finding.Finding{p, k}, 4},
		{"capable and unknown", []finding.Finding{c, k}, 4},
		{"absent and unknown", []finding.Finding{a, k}, 4},
		{"unknown status string", []finding.Finding{p, bad}, 4},
	}
	for _, c := range cases {
		if got := ExitCode(c.in); got != c.want {
			t.Errorf("%s: ExitCode = %d, want %d", c.name, got, c.want)
		}
	}
}
