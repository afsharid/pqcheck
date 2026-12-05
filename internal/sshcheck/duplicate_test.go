package sshcheck

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/afsharid/pqcheck/internal/finding"
)

// `ssh -G` prints the keys pqcheck reads once — hostname, port,
// kexalgorithms, hostkeyalgorithms, addressfamily, gssapikeyexchange,
// bindaddress, bindinterface, and exactly one of proxyjump or
// proxycommand (dump_client_config prints proxyjump when jump_host is
// set, else proxycommand). A repeat, or both proxy keys at once, means
// the output is not one client's answer — an injected environment
// expansion can print extra "key value" lines — so every such output is
// refused.
func TestParseGDuplicateSingularKeys(t *testing.T) {
	for _, tc := range []struct {
		out  string
		want []string
	}{
		{"kexalgorithms a\nkexalgorithms b\n", []string{"kexalgorithms"}},
		{"hostname x\nhostname y\n", []string{"hostname"}},
		{"port 22\nport 2222\n", []string{"port"}},
		{"hostkeyalgorithms a\nhostkeyalgorithms b\n", []string{"hostkeyalgorithms"}},
		{"addressfamily any\naddressfamily inet\n", []string{"addressfamily"}},
		{"gssapikeyexchange yes\ngssapikeyexchange no\n", []string{"gssapikeyexchange"}},
		{"bindaddress 1.2.3.4\nbindaddress 5.6.7.8\n", []string{"bindaddress"}},
		{"bindinterface a\nbindinterface b\n", []string{"bindinterface"}},
		{"controlpath /a\ncontrolpath /b\n", []string{"controlpath"}},
		{"proxycommand a\nproxycommand b\n", []string{"proxycommand"}},
		{"proxyjump a\nproxycommand b\n", []string{"proxyjump", "proxycommand"}},
		{"proxycommand a\nproxyjump b\n", []string{"proxyjump", "proxycommand"}},
		// Keys -G legitimately repeats, or pqcheck reads once, are fine.
		{"identityfile /a\nidentityfile /b\n", nil},
		{"userknownhostsfile /a\nuserknownhostsfile /b\n", nil},
		{"kexalgorithms a\n", nil},
	} {
		c := ParseG(tc.out)
		if len(c.DuplicateKeys) != len(tc.want) {
			t.Errorf("%q: DuplicateKeys %v, want %v", tc.out, c.DuplicateKeys, tc.want)
			continue
		}
		for _, k := range tc.want {
			if !slices.Contains(c.DuplicateKeys, k) {
				t.Errorf("%q: DuplicateKeys %v misses %q", tc.out, c.DuplicateKeys, k)
			}
		}
	}
	// A repeat keeps the first value and names the key once.
	c := ParseG("port 22\nport 2222\nport 22\n")
	if c.Port != "22" || !slices.Equal(c.DuplicateKeys, []string{"port"}) {
		t.Errorf("port %q, DuplicateKeys %v", c.Port, c.DuplicateKeys)
	}
}

// VerifyClient dials nothing when the parsed output carries a repeated
// key.
func TestVerifyClientDuplicateKeysConnectNowhere(t *testing.T) {
	s := startServer(t, hybrid)
	before := s.accepted.Load()
	c := s.client(t, hybrid)
	c.DuplicateKeys = []string{"kexalgorithms"}
	r := verifyWith(t, s, c, nil)
	wantNoConnection(t, "repeated ssh -G key", s, before, r)
	if !strings.Contains(r.f.Evidence, "kexalgorithms") {
		t.Errorf("evidence %q, want the repeated key named", r.f.Evidence)
	}
}

// The same holds through Resolve and Verify: a fake client repeating a
// singular key ends unknown and unconnected.
func TestVerifyDuplicateKeysConnectNowhere(t *testing.T) {
	s := startServer(t, hybrid)
	before := s.accepted.Load()
	r := resolveRun(t, s, "kexalgorithms "+classical+"\n", "", false)
	wantNoConnection(t, "repeated ssh -G key", s, before, r)
}

// The same repeat inside `ssh -F none -G` — the call fix makes for the
// built-in default order — must fail the same way: the output is not one
// client's answer and cannot pin a default order.
func TestBuiltinKexRefusesDuplicateKeys(t *testing.T) {
	fakeSSH(t, func(args ...string) (string, string, error) {
		if args[0] == "-V" {
			return "", "OpenSSH_test\n", nil
		}
		return "kexalgorithms " + hybrid + "\nkexalgorithms " + classical + "\n", "", nil
	})
	k, err := builtinKex(context.Background(), "/fake/ssh")
	if err == nil || !strings.Contains(err.Error(), "repeats") || !strings.Contains(err.Error(), "kexalgorithms") {
		t.Fatalf("builtinKex = %v, %v; want an error naming the repeated kexalgorithms", k, err)
	}
}

// Resolve returns an error, which audit reports as unknown.
func TestAuditDuplicateKeysIsUnknown(t *testing.T) {
	fakeSSH(t, func(args ...string) (string, string, error) {
		if args[0] == "-V" {
			return "", "OpenSSH_test\n", nil
		}
		return "hostname h\nport 22\nkexalgorithms " + hybrid + "\nkexalgorithms " + classical + "\n", "", nil
	})
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Resolve(context.Background(), self, "h", Options{skipPrescan: true}); err == nil {
		t.Error("Resolve returned no error on a repeated ssh -G key")
	}
	if f := auditOne(t, Options{}); f.Status != finding.Unknown {
		t.Errorf("audit status %s, want unknown", f.Status)
	}
}
