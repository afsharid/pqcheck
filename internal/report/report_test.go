package report

import (
	"bytes"
	"encoding/json"
	"reflect"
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
	{ID: "f", Title: "Item F", Status: finding.Capable, Evidence: "mlkem768x25519-sha256", Detail: "d",
		NamedHosts: &finding.NamedHosts{
			Checked: true, Hybrid: 2, StayedClassical: 1, Limit: 32, UncheckedIncludes: 1,
			Classical: []finding.NamedHost{{Host: "app.example", FirstPreference: "curve25519-sha256", Reason: "has its own setting"}},
			Summary:   "2 hybrid, 1 stayed classical; not checked in user config: hosts in 1 Include line(s) (Include files, wildcard patterns, and hosts past 32 are not checked)",
		}},
	{ID: "g", Title: "Item G", Status: finding.Unprotected, Evidence: "curve25519-sha256",
		NamedHosts: &finding.NamedHosts{
			Checked: false, NotChecked: "line 1 has a backslash or a quote on a Host line",
			Summary: "not checked (line 1 has a backslash or a quote on a Host line)",
		}},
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
		want := sample[i]
		if !reflect.DeepEqual(f.NamedHosts, want.NamedHosts) {
			t.Errorf("JSON finding %d named_hosts = %+v, want %+v", i, f.NamedHosts, want.NamedHosts)
		}
		f.NamedHosts, want.NamedHosts = nil, nil
		if f != want {
			t.Errorf("JSON finding %d = %+v, want %+v", i, f, want)
		}
		if nh := sample[i].NamedHosts; nh != nil {
			for _, h := range nh.Classical {
				want := "  host " + h.Host + ": " + h.FirstPreference + " (" + h.Reason + ")\n"
				if !strings.Contains(text.String(), want) {
					t.Fatalf("text output lacks %q:\n%s", want, text.String())
				}
			}
			if want := "  named hosts: " + nh.Summary + "\n"; !strings.Contains(text.String(), want) {
				t.Fatalf("text output lacks %q:\n%s", want, text.String())
			}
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

// An unchecked named-host result marshals only checked, not_checked and
// summary: counts it never made must not appear as zero. A checked result
// keeps every field, and both forms round-trip losslessly.
func TestNamedHostsJSONShape(t *testing.T) {
	nc := &finding.NamedHosts{Checked: false,
		NotChecked: "line 1 has a backslash or a quote on a Host line",
		Summary:    "not checked (line 1 has a backslash or a quote on a Host line)"}
	b, err := json.Marshal(nc)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	for k := range m {
		switch k {
		case "checked", "not_checked", "summary":
		default:
			t.Errorf("unchecked result carries unexpected key %q: %s", k, b)
		}
	}
	if !strings.Contains(string(b), `"checked":false`) {
		t.Errorf("checked:false missing: %s", b)
	}
	var back finding.NamedHosts
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(&back, nc) {
		t.Errorf("unchecked round trip: %+v, want %+v", &back, nc)
	}

	c := &finding.NamedHosts{
		Checked: true, Hybrid: 2, StayedClassical: 1, Limit: 32,
		UncheckedIncludes:  1,
		UncheckedWildcards: 2,
		UncheckedPastLimit: 3,
		Classical:          []finding.NamedHost{{Host: "app.example", FirstPreference: "curve25519-sha256", Reason: "has its own setting"}},
		Summary:            "2 hybrid, 1 stayed classical (user config only)",
	}
	b2, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var m2 map[string]json.RawMessage
	if err := json.Unmarshal(b2, &m2); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"checked", "hybrid", "stayed_classical", "classical",
		"unchecked_includes", "unchecked_wildcards", "unchecked_past_limit", "limit", "summary"} {
		if _, ok := m2[k]; !ok {
			t.Errorf("checked result lacks key %q: %s", k, b2)
		}
	}
	if _, ok := m2["not_checked"]; ok {
		t.Errorf("checked result carries not_checked: %s", b2)
	}
	if !strings.Contains(string(b2), `"host":"app.example"`) ||
		!strings.Contains(string(b2), `"first_preference":"curve25519-sha256"`) ||
		!strings.Contains(string(b2), `"reason":"has its own setting"`) {
		t.Errorf("classical entry malformed: %s", b2)
	}
	var back2 finding.NamedHosts
	if err := json.Unmarshal(b2, &back2); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(&back2, c) {
		t.Errorf("checked round trip: %+v, want %+v", &back2, c)
	}
}
