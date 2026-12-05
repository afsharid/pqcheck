package sshcheck

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// TestKnownHostsLineFormat checks each rule of the accepted known_hosts
// line format (docs/FACTS.md "known_hosts line format") on single lines.
func TestKnownHostsLineFormat(t *testing.T) {
	ed := strings.TrimPrefix(knownhosts.Line([]string{"x"}, newEd25519(t).PublicKey()), "x ")
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecPub, err := ssh.NewPublicKey(&ec.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ecKey := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ecPub)))
	edType, edBlob, _ := strings.Cut(ed, " ")
	ecType, ecBlob, _ := strings.Cut(ecKey, " ")
	hashed := knownhosts.HashHostname("localhost")

	accept := []string{
		"",
		"# comment",
		"#",
		"# ünïcode comment",
		"host " + ed,
		"host " + ed + " a comment with  spaces and ünïcode",
		"host " + ed + " ",
		"h.example.com,127.0.0.1 " + ed,
		"[h.example.com]:2222,[127.0.0.1]:65535 " + ed,
		"*.example.com,local?ost,* " + ed,
		"[*]:1 " + ed,
		"under_score-dash " + ed,
		"::1 " + ed,
		"fe80::1,::ffff:1.2.3.4 " + ed,
		"[::1]:2222 " + ed,
		hashed + " " + ed,
		"host " + ecKey,
		"@cert-authority *.example.com " + ed,
		"@revoked * " + ed,
		"@revoked " + hashed + " " + ed,
		"x" + strings.Repeat("y", khMaxPattern-1) + " " + ed,
	}
	for _, l := range accept {
		if why := khLine(l); why != "" {
			t.Errorf("%q: refused (%s), want accepted", l, why)
		}
	}

	refuse := map[string]string{
		"host\x00 " + ed:      "holds a NUL byte",
		"# comment\x00":       "holds a NUL byte",
		"host " + ed + "\r":   "holds the control byte 0x0d",
		"host\t" + ed:         "holds the control byte 0x09",
		"# comment\x0b":       "holds the control byte 0x0b",
		"host " + ed + "\x7f": "holds the control byte 0x7f",
		"host " + ed + " " + strings.Repeat("c", khMaxLine): "is longer than 4096 bytes",
		"# \xff":                              "is not valid UTF-8",
		"\xef\xbb\xbfhost " + ed:              "has a host pattern with a character pqcheck does not read",
		" host " + ed:                         "starts with a space",
		"  # comment":                         "starts with a space",
		" ":                                   "starts with a space",
		"@unknown host " + ed:                 "has a marker pqcheck does not read",
		"@CERT-AUTHORITY host " + ed:          "has a marker pqcheck does not read",
		"@revoked @cert-authority host " + ed: "has a host pattern with a character",
		"@revoked":                            "is not a host field",
		"host":                                "is not a host field",
		"host " + edType:                      "is not a host field",
		"host  " + ed:                         "is not a host field",
		"host " + edType + "  " + edBlob:      "is not a host field",
		"@revoked  host " + ed:                "is not a host field",
		"Host " + ed:                          "has an upper-case letter in its host field",
		"host,,other " + ed:                   "has an empty host pattern",
		"host, " + ed:                         "has an empty host pattern",
		",host " + ed:                         "has an empty host pattern",
		"*,!host " + ed:                       "has a negated host pattern",
		strings.Repeat("y", khMaxPattern+1) + " " + ed: "has a host pattern longer than 255 bytes",
		"host:2222 " + ed:           "has a host pattern with a port but no brackets",
		"1.2.3.4:2222 " + ed:        "has a host pattern with a port but no brackets",
		"fe80::1%eth0 " + ed:        "has a host pattern with a port but no brackets",
		"fe80::* " + ed:             "has a host pattern with a port but no brackets",
		"#host " + ed:               "",
		"@revoked #host " + ed:      "has a host pattern with a character",
		"h/st " + ed:                "has a host pattern with a character",
		"[host] " + ed:              "has a bracketed host pattern",
		"[]:2222 " + ed:             "has a bracketed host pattern",
		"[ho[st]:2222 " + ed:        "has a bracketed host pattern",
		"[fe80::*]:2222 " + ed:      "has a bracketed host pattern",
		"[host]:* " + ed:            "has a bracketed host pattern whose port is not a number",
		"[host]:0 " + ed:            "has a bracketed host pattern whose port is not a number",
		"[host]:65536 " + ed:        "has a bracketed host pattern whose port is not a number",
		"[host]:02222 " + ed:        "has a bracketed host pattern whose port is not a number",
		"[host]:+2222 " + ed:        "has a bracketed host pattern whose port is not a number",
		"[host]:22 " + ed:           "has a host pattern for port 22 in brackets",
		"|1|x|y " + ed:              "has a hashed host name",
		hashed + "," + "host " + ed: "has a hashed host name",
		"|2|" + strings.TrimPrefix(hashed, "|1|") + " " + ed: "has a hashed host name",
		"host ssh-dss " + edBlob:                             `has the key type "ssh-dss"`,
		"host " + ssh.CertAlgoED25519v01 + " " + edBlob:      "has the key type",
		"host ecdsa-sha2-nistp256 " + edBlob:                 "has a key that does not parse as its key type",
		"host " + edType + " " + edBlob[:len(edBlob)-1]:      "has a key that is not canonical base64",
		"host " + ecType + " " + setUnusedBitAny(ecBlob):     "has a key that is not canonical base64",
		"host " + edType + " AAAA":                           "has a key that does not parse",
	}
	for l, want := range refuse {
		why := khLine(l)
		if want == "" {
			if why != "" {
				t.Errorf("%q: refused (%s), want accepted as a comment", l, why)
			}
			continue
		}
		if !strings.HasPrefix(why, want) {
			t.Errorf("%q: got %q, want a reason starting %q", l, why, want)
		}
	}

	for _, tc := range []struct {
		data string
		line int
	}{
		{"", 0},
		{"\n", 0},
		{"host " + ed, 0},
		{"host " + ed + "\n\n# c\n", 0},
		{"# c\nhost\t" + ed + "\n", 2},
		{"# c\n\n\nHost " + ed, 4},
		{"host " + ed + "\r\n", 0},
		{"host\r " + ed + "\n", 1},
		{"host " + ed + "\r\r\n", 1},
		{"host " + ed + "\r", 1},
		{"host " + ed + "\r\nhost " + ed + "\r", 2},
	} {
		if n, _ := khBadLine([]byte(tc.data)); n != tc.line {
			t.Errorf("%q: bad line %d, want %d", tc.data, n, tc.line)
		}
	}
}

// setUnusedBitAny sets the lowest unused bit of a base64 value that ends
// in "=".
func setUnusedBitAny(s string) string {
	const abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	i := strings.Index(s, "=") - 1
	return s[:i] + string(abc[strings.IndexByte(abc, s[i])|1]) + s[i+1:]
}
