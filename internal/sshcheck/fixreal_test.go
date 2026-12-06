package sshcheck

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/afsharid/pqcheck/internal/finding"
)

// These tests run the REAL ssh clients found on this machine against a
// config in a temporary <dir>/.ssh/config passed with -F. With -F, OpenSSH
// reads that file only, so no system config takes part (on macOS the
// crypto.conf line is absent) and the real home is never read or written.
// HOME is set to the temporary directory: fix refuses a config outside it.
// The file always sets a classical default, so audit starts unprotected.
// A client that lists no hybrid (Windows' own 9.5p2) is skipped and logged.
func TestFixRealSSHRoundTrip(t *testing.T) {
	for _, c := range realClients(t) {
		t.Run(c, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			hy, err := clientHybrids(ctx, c)
			if err != nil || len(hy) == 0 {
				t.Skipf("%s lists no hybrid (%v); nothing to fix", c, err)
			}
			named := "Host pqcheck-named.example\n    KexAlgorithms ecdh-sha2-nistp256\n"
			for name, body := range map[string]string{
				"global line and named host": "KexAlgorithms curve25519-sha256\n" + named,
				"named host then Host *":     named + "Host *\n    KexAlgorithms curve25519-sha256\n",
				"CRLF Host *":                "Host *\r\n    KexAlgorithms curve25519-sha256\r\n",
				"no final newline":           named + "Host *\n    KexAlgorithms curve25519-sha256",
			} {
				t.Run(name, func(t *testing.T) {
					dir := t.TempDir()
					cfg := writeFile(t, filepath.Join(dir, ".ssh", "config"), body)
					setEnvHome(t, dir)
					out := &strings.Builder{}
					fx := Fixer{Clients: []string{c}, ConfigFile: cfg, Out: out}
					roundtrip(t, dir, fx, out)
					t.Log(out.String())
					// The named host kept its own order while the default changed.
					if strings.Contains(body, "pqcheck-named") && !strings.Contains(out.String(), "after:   [capable]") {
						t.Errorf("no capable result:\n%s", out)
					}
				})
			}
			// "Match all" sets the default before the appended Host * block:
			// the real client still reports classical, so the write is undone.
			t.Run("rollback", func(t *testing.T) {
				dir := t.TempDir()
				cfg := writeFile(t, filepath.Join(dir, ".ssh", "config"), "Match all\n    KexAlgorithms curve25519-sha256\n")
				setEnvHome(t, dir)
				before := tree(t, dir)
				out := &strings.Builder{}
				fx := Fixer{Clients: []string{c}, ConfigFile: cfg, Out: out}
				if code := fx.Apply(ctx); code != FixExitNotDone || tree(t, dir) != before || !strings.Contains(out.String(), "rolled back") {
					t.Fatalf("exit %d\n%s", code, out)
				}
			})
		})
	}
}

// REAL ssh. A file that ends in a negated "Host *" block: the fix must
// not put the line inside it (the excluded host would keep the classical
// order an earlier block sets), so a new "Host *" block opens and the
// excluded host gets the hybrids too. "Match final all" sets the
// classical order for the host the negation leaves out (docs/FACTS.md).
func TestFixRealSSHNegatedStarBlock(t *testing.T) {
	for _, c := range realClients(t) {
		t.Run(c, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			if hy, err := clientHybrids(ctx, c); err != nil || len(hy) == 0 {
				t.Skipf("%s lists no hybrid", c)
			}
			named := "Host pqcheck-excluded.example\n    User alice\n"
			for name, body := range map[string]string{
				"named block":   "Match final all\n    KexAlgorithms curve25519-sha256\n" + named + "Host * !pqcheck-excluded.example\n    User bob\n",
				"negation only": "Match final all\n    KexAlgorithms curve25519-sha256\nHost * !pqcheck-excluded.example\n    User bob\n",
			} {
				t.Run(name, func(t *testing.T) {
					dir := t.TempDir()
					cfg := writeFile(t, filepath.Join(dir, ".ssh", "config"), body)
					setEnvHome(t, dir)
					before := tree(t, dir)
					out := &strings.Builder{}
					fx := Fixer{Clients: []string{c}, ConfigFile: cfg, Out: out}
					if s := status(t, fx); s != finding.Unprotected {
						t.Fatalf("before: %s", s)
					}
					if code := fx.Apply(ctx); code != FixExitOK {
						t.Fatalf("apply exit %d\n%s", code, out)
					}
					after, err := Resolve(ctx, c, "pqcheck-excluded.example", Options{ConfigFile: cfg}, noCanonicalize...)
					if err != nil {
						t.Fatal(err)
					}
					if s := Classify(after.Kex).Status; s != finding.Capable {
						t.Fatalf("pqcheck-excluded.example is %s (%q)\n%s", s, strings.Join(after.Kex, ","), out)
					}
					if code := fx.Undo(ctx); code != FixExitOK {
						t.Fatalf("undo exit %d\n%s", code, out)
					}
					if got := tree(t, dir); got != before {
						t.Fatalf("after undo the directory differs\nbefore:\n%s\nafter:\n%s", before, got)
					}
				})
			}
		})
	}
}

// REAL ssh. A named host whose order equaled the default keeps using an
// earlier block's classical order after the "Host *" line is rewritten:
// the write is rolled back and the file left as it was.
func TestFixRealSSHMatchHostRollback(t *testing.T) {
	for _, c := range realClients(t) {
		t.Run(c, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			if hy, err := clientHybrids(ctx, c); err != nil || len(hy) == 0 {
				t.Skipf("%s lists no hybrid", c)
			}
			for name, body := range map[string]string{
				"host block":  "Match host *.example\n    KexAlgorithms curve25519-sha256\n\nHost app.example\n    User alice\n\nHost *\n    KexAlgorithms curve25519-sha256\n",
				"match block": "Match host app.example\n    KexAlgorithms curve25519-sha256\n\nHost *\n    KexAlgorithms curve25519-sha256\n",
			} {
				t.Run(name, func(t *testing.T) {
					dir := t.TempDir()
					cfg := writeFile(t, filepath.Join(dir, ".ssh", "config"), body)
					setEnvHome(t, dir)
					before := tree(t, dir)
					out := &strings.Builder{}
					fx := Fixer{Clients: []string{c}, ConfigFile: cfg, Out: out}
					if code := fx.Apply(ctx); code != FixExitNotDone {
						t.Fatalf("apply exit %d\n%s", code, out)
					}
					if got := tree(t, dir); got != before {
						t.Fatalf("the write was not rolled back\n%s", out)
					}
					for _, want := range []string{"rolled back", "app.example"} {
						if !strings.Contains(out.String(), want) {
							t.Fatalf("output lacks %q:\n%s", want, out)
						}
					}
				})
			}
		})
	}
}

// REAL ssh. A KexAlgorithms line inside a block that mixes "*" with other
// patterns is never edited in place and never gets a line added to it:
// fix and fix --apply both refuse and show the line to add by hand.
func TestFixRealSSHMixedStarKexRefused(t *testing.T) {
	for _, c := range realClients(t) {
		t.Run(c, func(t *testing.T) {
			ctx := context.Background()
			if hy, err := clientHybrids(ctx, c); err != nil || len(hy) == 0 {
				t.Skipf("%s lists no hybrid", c)
			}
			for _, head := range []string{
				"Host * !pqcheck-excluded.example",
				"Host !pqcheck-excluded.example *",
				`Host "*" "!pqcheck-excluded.example"`,
			} {
				t.Run(head, func(t *testing.T) {
					dir := t.TempDir()
					cfg := writeFile(t, filepath.Join(dir, ".ssh", "config"), head+"\n    KexAlgorithms curve25519-sha256\n")
					setEnvHome(t, dir)
					before := tree(t, dir)
					out := &strings.Builder{}
					fx := Fixer{Clients: []string{c}, ConfigFile: cfg, Out: out}
					for name, run := range map[string]func(context.Context) int{"fix": fx.Show, "fix --apply": fx.Apply} {
						if code := run(ctx); code != FixExitNotDone {
							t.Fatalf("%s exit %d\n%s", name, code, out)
						}
					}
					if got := tree(t, dir); got != before {
						t.Fatalf("something was written\n%s", out)
					}
					if !strings.Contains(out.String(), "KexAlgorithms ^") {
						t.Fatalf("no manual line:\n%s", out)
					}
				})
			}
		})
	}
}

// REAL ssh. Every form below is one real ssh -G accepts — verified on
// OpenSSH 10.5p1, and asserted here on every client found — but one the
// strict line allowlist or a refused content form makes editConfig
// refuse: pqcheck never edits a file whose reading of a line could
// differ from the client's. Part A runs on every client, including one
// that lists no hybrid (Windows' own 9.5p2): each config uses classical
// curve25519-sha256 so any client parses it. Part B, on clients with a
// hybrid, drives fix and fix --apply to the refusal.
func TestFixRealSSHRefusedForms(t *testing.T) {
	for _, c := range realClients(t) {
		t.Run(c, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
			defer cancel()
			hy, _ := clientHybrids(ctx, c)
			// Each config stays unprotected before the fix (a classical
			// curve25519-sha256 wins on every client, 9.5p2 included), so
			// fix reaches the refusal instead of reporting "no change".
			const kex = "KexAlgorithms curve25519-sha256\n"
			for name, body := range map[string]string{
				"quoted Host keyword":          kex + "\"Host\" foo\n",
				"quoted KexAlgorithms keyword": "\"KexAlgorithms\" curve25519-sha256\n",
				"quoted User keyword":          kex + "\"User\" alice\n",
				"= before Host":                "=Host * !pqcheck-excluded.example\n    KexAlgorithms curve25519-sha256\n",
				"= before KexAlgorithms":       "  =KexAlgorithms curve25519-sha256\n",
				"empty quoted keyword":         kex + "\"\" Host foo\n",
				"mid-keyword quote":            kex + "Ho\"st\" foo\n",
				"quoted star":                  kex + "Host \"*\"\n    User a\n",
				"quoted host pattern":          kex + "Host \"foo\"\n    User a\n",
				"escaped star":                 kex + "Host \\*\n    User a\n",
				"double =":                     kex + "Host = = * !pqcheck-excluded.example\n    User a\n",
				"= in Host patterns":           kex + "Host * =!pqcheck-excluded.example\n    User a\n",
				"= stuck to star":              kex + "Host *=!pqcheck-excluded.example\n    User a\n",
				"Host then comment":            kex + "Host #comment\n    User a\n",
				"Match quoted host list":       "Match host \"app.example,db.example\"\n    KexAlgorithms curve25519-sha256\nHost *\n    KexAlgorithms curve25519-sha256\n",
				"Match host=quoted list":       "Match host=\"app.example,db.example\"\n    KexAlgorithms curve25519-sha256\nHost *\n    KexAlgorithms curve25519-sha256\n",
				"Match single-quoted list":     "Match host 'app.example,db.example'\n    KexAlgorithms curve25519-sha256\nHost *\n    KexAlgorithms curve25519-sha256\n",
				"Match quoted criterion":       kex + "Match \"host\" app.example\n    User a\n",
				// A single-quoted Match criterion (`Match 'host'`) stays in
				// the fake tables only: OpenSSH 9.2p1 does not strip the
				// quotes from the criterion name and rejects the line, so
				// "ssh -G accepts it" does not hold on every client.
				// editConfig still refuses it (a quote on a Match line).
				"negated star block":        "Host * !pqcheck-excluded.example\n    KexAlgorithms curve25519-sha256\n",
				"negation first":            "Host !pqcheck-excluded.example *\n    KexAlgorithms curve25519-sha256\n",
				"kex +":                     "Match all\n    KexAlgorithms curve25519-sha256\nHost *\n    KexAlgorithms +curve25519-sha256\n",
				"kex -":                     "Match all\n    KexAlgorithms curve25519-sha256\nHost *\n    KexAlgorithms -ecdh-sha2-nistp256\n",
				"quoted kex value":          "KexAlgorithms \"curve25519-sha256\"\n",
				"single-quoted kex value":   "KexAlgorithms 'curve25519-sha256'\n",
				"Match backslash":           kex + "Match host app\\example\n    User a\n",
				"Match arg starting with =": kex + "Match host =app.example\n    User a\n",
				"Match host=value":          kex + "Match host=app.example\n    User a\n",
				"Match=all":                 "Match=all\n    KexAlgorithms curve25519-sha256\n",
				"kex EOL form feed":         "KexAlgorithms curve25519-sha256\x0c\n",
				// Two classical names: every client lists both (Windows'
				// 9.5p2 knows no sntrup761x25519-sha512). The \f-on-a-
				// hybrid-name dedup regression stays in fix_test.go.
				"kex EOL form feed list": "KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\x0c\n",
				"Host vertical tab":      kex + "Host bar\x0bfoo\n    User a\n",
				"Host NBSP":              kex + "Host bar\xc2\xa0foo\n    User a\n",
				"mixed star with host":   "Host * pqcheck-other.example\n    KexAlgorithms curve25519-sha256\n",
				"bare CR":                kex + "Host\rfoo\n",
				"NUL byte":               kex + "User alice\x00\n",
			} {
				t.Run(name, func(t *testing.T) {
					dir := t.TempDir()
					cfg := writeFile(t, filepath.Join(dir, ".ssh", "config"), body)
					setEnvHome(t, dir)
					if _, err := Resolve(ctx, c, placeholderA, Options{ConfigFile: cfg, skipPrescan: true}, noCanonicalize...); err != nil {
						t.Fatalf("real ssh -G does not accept %q: %v", body, err)
					}
					if _, _, err := editConfig([]byte(body), []string{"mlkem768x25519-sha256"}); !errors.Is(err, errEdit) {
						t.Fatalf("editConfig(%q) = %v, want errEdit", body, err)
					}
					if len(hy) == 0 {
						return
					}
					before := tree(t, dir)
					out := &strings.Builder{}
					fx := Fixer{Clients: []string{c}, ConfigFile: cfg, Out: out}
					for name, run := range map[string]func(context.Context) int{"fix": fx.Show, "fix --apply": fx.Apply} {
						if code := run(ctx); code != FixExitNotDone {
							t.Fatalf("%s on %q: exit %d\n%s", name, body, code, out)
						}
					}
					if got := tree(t, dir); got != before {
						t.Fatalf("something was written\n%s", out)
					}
					if !strings.Contains(out.String(), "KexAlgorithms ^") {
						t.Fatalf("no manual line:\n%s", out)
					}
				})
			}
		})
	}
}

// REAL ssh. Match lines with more than one '=', or '=' stuck to a
// criterion that takes no argument, are version-split: OpenSSH 9.2p1
// splits a Match token at every '=' (Match !localuser=nosuch=host
// app.example still applies to app.example), while newer releases read
// the whole token as one name or reject the line. Wherever a client
// accepts the line, fix must refuse the file; where the client itself
// rejects it, the skip is logged instead.
func TestFixRealSSHMatchMultiEquals(t *testing.T) {
	for _, c := range realClients(t) {
		t.Run(c, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
			defer cancel()
			hy, _ := clientHybrids(ctx, c)
			for name, body := range map[string]string{
				"negated localuser =host": "Match !localuser=nosuch=host app.example\n    KexAlgorithms curve25519-sha256\nHost *\n    KexAlgorithms curve25519-sha256\n",
				"host =name=all":          "Match host=app.example=all\n    KexAlgorithms curve25519-sha256\nHost *\n    KexAlgorithms curve25519-sha256\n",
				"originalhost =name=all":  "Match originalhost=app.example=all\n    KexAlgorithms curve25519-sha256\nHost *\n    KexAlgorithms curve25519-sha256\n",
				"final =host":             "Match final=host app.example\n    KexAlgorithms curve25519-sha256\nHost *\n    KexAlgorithms curve25519-sha256\n",
				"canonical =host":         "Match canonical=host app.example\n    KexAlgorithms curve25519-sha256\nHost *\n    KexAlgorithms curve25519-sha256\n",
				"host =name=#comment":     "Match host=app.example=#comment\n    KexAlgorithms curve25519-sha256\nHost *\n    KexAlgorithms curve25519-sha256\n",
			} {
				t.Run(name, func(t *testing.T) {
					dir := t.TempDir()
					cfg := writeFile(t, filepath.Join(dir, ".ssh", "config"), body)
					setEnvHome(t, dir)
					if _, err := Resolve(ctx, c, "app.example", Options{ConfigFile: cfg, skipPrescan: true}, noCanonicalize...); err != nil {
						t.Logf("ssh -G itself rejects %q on %s: %v", body, c, err)
						return
					}
					if _, _, err := editConfig([]byte(body), []string{"mlkem768x25519-sha256"}); !errors.Is(err, errEdit) {
						t.Fatalf("editConfig(%q) = %v, want errEdit", body, err)
					}
					if len(hy) == 0 {
						return
					}
					before := tree(t, dir)
					out := &strings.Builder{}
					fx := Fixer{Clients: []string{c}, ConfigFile: cfg, Out: out}
					for _, run := range map[string]func(context.Context) int{"fix": fx.Show, "fix --apply": fx.Apply} {
						if code := run(ctx); code != FixExitNotDone {
							t.Fatalf("on %q: exit %d\n%s", body, code, out)
						}
					}
					if got := tree(t, dir); got != before {
						t.Fatalf("something was written\n%s", out)
					}
				})
			}
		})
	}
}

// REAL ssh: a named host that keeps its own classical order is named
// in the outcome — on the write path (the Host * default is rewritten)
// and on the "no change" path (nothing is written). The summary names
// the count instead of claiming every client is already set. A file the
// allowlist would refuse stays "no change" (exit 0) but reports its
// named hosts unchecked; a file the OS will not open still exits 1.
func TestFixRealSSHClassicalNamedHost(t *testing.T) {
	for _, c := range realClients(t) {
		t.Run(c, func(t *testing.T) {
			ctx := context.Background()
			hy, _ := clientHybrids(ctx, c)
			if len(hy) == 0 {
				t.Skipf("%s lists no hybrid", c)
			}
			wantLines := []string{
				"host app.example: curve25519-sha256 (unchanged; has its own setting)",
				"named hosts: 0 hybrid, 1 stayed classical",
				"while 1 named host stayed classical",
			}
			// Write path: Match host app.example keeps its own classical
			// KexAlgorithms while the Host * default is rewritten.
			dir := t.TempDir()
			cfg := writeFile(t, filepath.Join(dir, ".ssh", "config"), "Match host app.example\n    KexAlgorithms curve25519-sha256\nHost *\n    KexAlgorithms ecdh-sha2-nistp256\n")
			setEnvHome(t, dir)
			out := &strings.Builder{}
			if code := (Fixer{Clients: []string{c}, ConfigFile: cfg, Out: out}).Apply(ctx); code != FixExitOK {
				t.Fatalf("exit %d\n%s", code, out)
			}
			for _, want := range wantLines {
				if !strings.Contains(out.String(), want) {
					t.Fatalf("output lacks %q:\n%s", want, out)
				}
			}
			if strings.Contains(out.String(), "ssh is now set to offer a hybrid exchange first") {
				t.Fatalf("unscoped capable sentence:\n%s", out)
			}
			// No-change path: the default is already hybrid-first, the
			// named host is not. fix and fix --apply write nothing.
			dir = t.TempDir()
			cfg = writeFile(t, filepath.Join(dir, ".ssh", "config"), "Host app.example\n    KexAlgorithms curve25519-sha256\nHost *\n    KexAlgorithms ^"+hy[0]+"\n")
			setEnvHome(t, dir)
			before := tree(t, dir)
			out = &strings.Builder{}
			fx := Fixer{Clients: []string{c}, ConfigFile: cfg, Out: out}
			for _, run := range map[string]func(context.Context) int{"fix": fx.Show, "fix --apply": fx.Apply} {
				if code := run(ctx); code != FixExitOK {
					t.Fatalf("exit %d\n%s", code, out)
				}
			}
			if tree(t, dir) != before {
				t.Fatalf("something was written\n%s", out)
			}
			for _, want := range wantLines {
				if !strings.Contains(out.String(), want) {
					t.Fatalf("output lacks %q:\n%s", want, out)
				}
			}
			if strings.Contains(out.String(), "every client that reads it is already set") {
				t.Fatalf("unscoped capable sentence:\n%s", out)
			}
			// A file the allowlist would refuse stays "no change"
			// (exit 0) but its named hosts were not checked.
			dir = t.TempDir()
			cfg = writeFile(t, filepath.Join(dir, ".ssh", "config"), "Host \"app.example\"\n    KexAlgorithms curve25519-sha256\nHost *\n    KexAlgorithms ^"+hy[0]+"\n")
			setEnvHome(t, dir)
			before = tree(t, dir)
			out = &strings.Builder{}
			fx = Fixer{Clients: []string{c}, ConfigFile: cfg, Out: out}
			for _, run := range map[string]func(context.Context) int{"fix": fx.Show, "fix --apply": fx.Apply} {
				if code := run(ctx); code != FixExitOK {
					t.Fatalf("exit %d\n%s", code, out)
				}
			}
			if tree(t, dir) != before {
				t.Fatalf("something was written\n%s", out)
			}
			if !strings.Contains(out.String(), "named hosts: not checked (line 1") {
				t.Fatalf("output lacks the not-checked line:\n%s", out)
			}
			if strings.Contains(out.String(), "0 hybrid, 0 stayed classical") {
				t.Fatalf("output claims a check that did not run:\n%s", out)
			}
			// A file the OS will not open still refuses: exit 1.
			if runtime.GOOS != "windows" && os.Geteuid() != 0 {
				dir = t.TempDir()
				cfg = writeFile(t, filepath.Join(dir, ".ssh", "config"), "KexAlgorithms "+hy[0]+"\n")
				setEnvHome(t, dir)
				if err := os.Chmod(cfg, 0); err != nil {
					t.Fatal(err)
				}
				out = &strings.Builder{}
				fx = Fixer{Clients: []string{c}, ConfigFile: cfg, Out: out}
				for _, run := range map[string]func(context.Context) int{"fix": fx.Show, "fix --apply": fx.Apply} {
					if code := run(ctx); code != FixExitNotDone {
						t.Fatalf("chmod 000: exit %d\n%s", code, out)
					}
				}
			}
		})
	}
}

// REAL ssh: the named host's own order is the same before and after.
func TestFixRealSSHNamedHost(t *testing.T) {
	for _, c := range realClients(t) {
		t.Run(c, func(t *testing.T) {
			ctx := context.Background()
			if hy, _ := clientHybrids(ctx, c); len(hy) == 0 {
				t.Skipf("%s lists no hybrid", c)
			}
			dir := t.TempDir()
			cfg := writeFile(t, filepath.Join(dir, ".ssh", "config"), "Host pqcheck-named.example\n    KexAlgorithms ecdh-sha2-nistp256\n\nHost *\n    KexAlgorithms curve25519-sha256\n")
			setEnvHome(t, dir)
			opts := Options{ConfigFile: cfg}
			before, err := Resolve(ctx, c, "pqcheck-named.example", opts, noCanonicalize...)
			if err != nil {
				t.Fatal(err)
			}
			out := &strings.Builder{}
			if code := (Fixer{Clients: []string{c}, ConfigFile: cfg, Out: out}).Apply(ctx); code != FixExitOK {
				t.Fatalf("exit %d\n%s", code, out)
			}
			after, err := Resolve(ctx, c, "pqcheck-named.example", opts, noCanonicalize...)
			if err != nil || strings.Join(after.Kex, ",") != strings.Join(before.Kex, ",") {
				t.Fatalf("named host before %q after %q (%v)", before.Kex, after.Kex, err)
			}
			if _, err := os.Stat(cfg); err != nil {
				t.Fatal(err)
			}
		})
	}
}
