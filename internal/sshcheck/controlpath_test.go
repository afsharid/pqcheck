package sshcheck

import (
	"strings"
	"testing"

	"github.com/afsharid/pqcheck/internal/finding"
)

// A ControlPath ssh multiplexes over: with a master session open, ssh
// reuses that connection and runs no new key exchange, so a pqcheck
// handshake of its own says nothing about what ssh uses. pqcheck never
// opens or stats the path — the value only being set turns a hybrid
// result unknown; a classical result stays unprotected.
func TestVerifyControlPath(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cp     string
		kex    []string
		server []string
		want   finding.Status
	}{
		{"hybrid under ControlPath is unknown", "/tmp/cm", []string{hybrid}, []string{hybrid}, finding.Unknown},
		{"hybrid under a percent path is unknown", "~/.ssh/cm-%C", []string{hybrid}, []string{hybrid}, finding.Unknown},
		{"classical under ControlPath stays unprotected", "/tmp/cm", []string{classical}, []string{classical}, finding.Unprotected},
		{"classical first under ControlPath stays unprotected", "/tmp/cm", []string{classical, hybrid}, []string{hybrid, classical}, finding.Unprotected},
		{"none is unset", "none", []string{hybrid}, []string{hybrid}, finding.Protected},
		{"empty is unset", "", []string{hybrid}, []string{hybrid}, finding.Protected},
		{"a padded none still sets the path", "none ", []string{hybrid}, []string{hybrid}, finding.Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := startServer(t, tc.server...)
			c := s.client(t, tc.kex...)
			c.ControlPath = tc.cp
			r := verifyWith(t, s, c, nil)
			if r.f.Status != tc.want {
				t.Fatalf("got %+v", r.f)
			}
			if r.dials != 1 {
				t.Errorf("dials %d, want 1", r.dials)
			}
			if tc.want == finding.Unknown {
				if !strings.Contains(r.f.Evidence, "ControlPath") {
					t.Errorf("evidence %q, want ControlPath named", r.f.Evidence)
				}
				if !strings.Contains(r.f.Detail, "master") || !strings.Contains(r.f.Detail, "ssh -O exit") {
					t.Errorf("detail %q, want the master-session reason and the ssh -O exit command", r.f.Detail)
				}
			}
		})
	}
}

// ParseG takes the controlpath value as printed, untrimmed.
func TestParseGControlPath(t *testing.T) {
	c := ParseG("hostname h\ncontrolpath /tmp/cm\n")
	if c.ControlPath != "/tmp/cm" {
		t.Errorf("controlpath %q, want /tmp/cm", c.ControlPath)
	}
	c = ParseG("controlpath  /tmp/cm\n")
	if c.ControlPath != " /tmp/cm" {
		t.Errorf("controlpath %q, want ` /tmp/cm`", c.ControlPath)
	}
}
