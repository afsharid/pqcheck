package release

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// fakeGoScript stands in for go when scripts/release-build.sh runs in a
// test: "go env GOVERSION" prints $FAKE_GO_VERSION, "go build -o f" writes
// a small file naming GOOS and GOARCH, and every call appends its
// arguments and the GO* variables it sees to $FAKE_GO_LOG.
const fakeGoScript = `#!/bin/sh
{ echo "go $*"; env | grep '^GO' | sort; echo; } >>"$FAKE_GO_LOG"
case $1 in
env) [ "$2" = GOVERSION ] && echo "$FAKE_GO_VERSION" ;;
build)
	o=
	while [ $# -gt 0 ]; do
		[ "$1" = -o ] && o=$2
		shift
	done
	printf 'fake pqcheck %s %s\n' "$GOOS" "$GOARCH" >"$o"
	;;
esac
`

// toolchain returns the toolchain line of go.mod, such as go1.27.4.
func toolchain(t *testing.T) string {
	t.Helper()
	for _, l := range strings.Split(readText(t, repoFile(t, "go.mod")), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "toolchain "); ok {
			return v
		}
	}
	t.Fatal("go.mod has no toolchain line")
	return ""
}

// fakeBuild runs scripts/release-build.sh with the fake go first on PATH
// and the extra environment, and returns the output directory and the
// fake go's log.
func fakeBuild(t *testing.T, extra ...string) (out, log string) {
	t.Helper()
	out, log, o, err := fakeBuildIn(t, nil, extra...)
	if err != nil {
		t.Fatalf("release-build.sh: %v\n%s", err, o)
	}
	return out, log
}

// fakeBuildIn is fakeBuild that lets setup put more fakes into the bin
// directory first and returns the script's output and error.
func fakeBuildIn(t *testing.T, setup func(bin string), extra ...string) (out, log, output string, err error) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the release scripts run on Linux and macOS")
	}
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "go"), []byte(fakeGoScript), 0o755); err != nil {
		t.Fatal(err)
	}
	if setup != nil {
		setup(bin)
	}
	logf := filepath.Join(t.TempDir(), "go.log")
	out = filepath.Join(t.TempDir(), "out")
	env := baseEnv(t, t.TempDir(), append([]string{
		"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"),
		"FAKE_GO_LOG=" + logf,
		"FAKE_GO_VERSION=" + toolchain(t),
	}, extra...)...)
	output, err = runEnv(exec.Command("sh", repoFile(t, filepath.Join("scripts", "release-build.sh")), "v0.0.0", out), env)
	b, rerr := os.ReadFile(logf)
	if rerr != nil {
		t.Fatal(rerr)
	}
	return out, string(b), output, err
}

// T4 of round T: a digest tool that fails, or prints a digest and then
// fails, stops the build before SHA256SUMS is written. Every file is
// hashed through the same check, the install scripts included.
func TestReleaseBuildDigestToolFails(t *testing.T) {
	zero := strings.Repeat("0", 64)
	for _, c := range []struct{ name, script string }{
		// Good digests for the six binaries, then nothing and exit 1:
		// the calls for the install scripts fail.
		{"fails from the seventh call", `#!/bin/sh
n=$(cat "$FAKE_SUM_COUNT" 2>/dev/null || echo 0)
n=$((n + 1))
echo "$n" >"$FAKE_SUM_COUNT"
[ "$n" -ge 7 ] && exit 1
echo "` + zero + `  -"
`},
		// A digest-shaped line, then exit 1, on every call.
		{"prints then fails", "#!/bin/sh\necho \"" + zero + "  -\"\nexit 1\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			setup := func(bin string) {
				for _, n := range []string{"sha256sum", "shasum"} {
					if err := os.WriteFile(filepath.Join(bin, n), []byte(c.script), 0o755); err != nil {
						t.Fatal(err)
					}
				}
			}
			out, _, o, err := fakeBuildIn(t, setup, "FAKE_SUM_COUNT="+filepath.Join(t.TempDir(), "count"))
			if err == nil {
				t.Errorf("release-build.sh exit 0 with a failing digest tool:\n%s", o)
			}
			if b, rerr := os.ReadFile(filepath.Join(out, "SHA256SUMS")); rerr == nil {
				t.Errorf("SHA256SUMS written:\n%s", b)
			}
		})
	}
}

func sha256File(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// Item 15 of round 3: install.sh and install.ps1 are in the signed
// SHA256SUMS. release-build.sh copies them from its own checkout and
// lists them after the six binaries: eight lines.
func TestReleaseBuildListsInstallScripts(t *testing.T) {
	out, _ := fakeBuild(t)
	b, err := os.ReadFile(filepath.Join(out, "SHA256SUMS"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	want := append(append([]string{}, names...), "install.ps1", "install.sh")
	if len(lines) != len(want) {
		t.Fatalf("SHA256SUMS has %d lines, want %d:\n%s", len(lines), len(want), b)
	}
	for i, l := range lines {
		h, n, ok := strings.Cut(l, "  ")
		if !ok || n != want[i] {
			t.Errorf("line %d is %q, want the one for %s", i+1, l, want[i])
			continue
		}
		if got := sha256File(t, filepath.Join(out, n)); got != h {
			t.Errorf("%s: SHA256SUMS says %s, the file is %s", n, h, got)
		}
	}
	for _, s := range []string{"install.sh", "install.ps1"} {
		a, _ := os.ReadFile(repoFile(t, s))
		c, err := os.ReadFile(filepath.Join(out, s))
		if err != nil || !bytes.Equal(a, c) {
			t.Errorf("%s in the build differs from the checkout's (%v)", s, err)
		}
	}
}

// Every place that counts, copies or compares the release files agrees
// on the eight lines.
func TestReleaseFilesAgree(t *testing.T) {
	wf := workflowFile(t, "release.yml")
	if s := step(t, job(t, wf, "install"), "check SHA256SUMS and its signature"); !strings.Contains(s, `test "$(wc -l < SHA256SUMS)" -eq 8`) {
		t.Error("the install job does not expect 8 lines in SHA256SUMS")
	}
	if strings.Contains(wf, "cp install.sh install.ps1") {
		t.Error("the workflow still copies the install scripts next to SHA256SUMS")
	}
	if s := step(t, job(t, wf, "sign"), "check the build's digests"); !strings.Contains(s, `sh scripts/release-check.sh out/dist . "$SUMS_SHA256"`) {
		t.Error("the sign job does not check SHA256SUMS with release-check.sh")
	}
	repro, err := os.ReadFile(repoFile(t, filepath.Join("scripts", "release-repro.sh")))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(repro), `files="`+strings.Join(names, " ")+` install.ps1 install.sh SHA256SUMS"`) {
		t.Error("release-repro.sh does not compare the install scripts")
	}
	attr := readText(t, repoFile(t, ".gitattributes"))
	if !strings.Contains(attr, "\ninstall.ps1 text eol=lf\n") {
		t.Error(".gitattributes does not keep install.ps1 at LF, so a Windows rebuild could differ")
	}
}

// README gives the signing key's SHA-256 fingerprint, computed here from
// release/allowed_signers, and the check of install.sh against SHA256SUMS.
func TestReadmeInstallScriptCheck(t *testing.T) {
	data, err := os.ReadFile(repoFile(t, filepath.Join("release", "allowed_signers")))
	if err != nil {
		t.Fatal(err)
	}
	// allowed_signers puts the principal before the options; without it
	// the line is in authorized_keys form.
	_, rest, _ := strings.Cut(strings.TrimSpace(string(data)), " ")
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(rest))
	if err != nil {
		t.Fatal(err)
	}
	fp := ssh.FingerprintSHA256(key)
	r := readText(t, repoFile(t, "README.md"))
	for _, p := range readmeFingerprintProblems(r, fp) {
		t.Error(p)
	}
	for _, w := range []string{
		"grep ' install.sh$' SHA256SUMS | sha256sum -c",
		"Get-FileHash install.ps1 -Algorithm SHA256",
		"Select-String ' install.ps1$' SHA256SUMS",
	} {
		if !strings.Contains(r, w) {
			t.Errorf("README lacks %q", w)
		}
	}
}

// sshFingerprint is a SHA256: token with every base64 character after
// it, padding included, of any length: a fingerprint cut short or grown
// is still compared whole (an OpenSSH one is 43 characters of unpadded
// base64 of 32 bytes).
var sshFingerprint = regexp.MustCompile(`SHA256:[A-Za-z0-9+/=]*`)

// readmeFingerprintProblems says where README's install section names a
// signing key fingerprint other than fp, or names none. The install
// section runs from "## Install" to the next "## " heading; host key
// fingerprints in later sample output are not the signing key's.
func readmeFingerprintProblems(readme, fp string) []string {
	_, sec, ok := strings.Cut(readme, "\n## Install\n")
	if !ok {
		return []string{"README has no \"## Install\" section"}
	}
	if i := strings.Index(sec, "\n## "); i >= 0 {
		sec = sec[:i]
	}
	var p []string
	got := sshFingerprint.FindAllString(sec, -1)
	for i, g := range got {
		if g != fp {
			p = append(p, fmt.Sprintf("README's install section: fingerprint %d of %d is %s, want %s", i+1, len(got), g, fp))
		}
	}
	if len(got) == 0 {
		p = append(p, "README's install section lacks the signing key fingerprint "+fp)
	}
	return p
}

// T7 of round T: every fingerprint the install section gives is the one
// derived from release/allowed_signers, not just one of them. A copy of
// README with one of them changed is refused.
func TestReadmeFingerprintsAllChecked(t *testing.T) {
	r := readText(t, repoFile(t, "README.md"))
	const fp = "SHA256:ysIwykapdfm0d9/e3PYnEZQitlsEflUIALTW8CRpnA8"
	const other = "SHA256:AAAAykapdfm0d9/e3PYnEZQitlsEflUIALTW8CRpnA8"
	n := strings.Count(r, fp)
	if n < 3 {
		t.Fatalf("README names %s %d times, want at least 3", fp, n)
	}
	if p := readmeFingerprintProblems(r, fp); len(p) != 0 {
		t.Fatalf("README itself: %v", p)
	}
	if p := readmeFingerprintProblems(strings.Replace(r, fp, other, 1), other); len(p) == 0 {
		t.Error("all but one fingerprint changed: no problem reported")
	}
	for i := 0; i < n; i++ {
		// Change the i-th occurrence only.
		at := 0
		for j := 0; j <= i; j++ {
			at += strings.Index(r[at:], fp)
			if j < i {
				at += len(fp)
			}
		}
		c := r[:at] + other + r[at+len(fp):]
		if p := readmeFingerprintProblems(c, fp); len(p) == 0 {
			t.Errorf("fingerprint %d of %d changed: no problem reported", i+1, n)
		}
	}
	if p := readmeFingerprintProblems(strings.ReplaceAll(r, fp, "a fingerprint"), fp); len(p) == 0 {
		t.Error("no fingerprint at all: no problem reported")
	}
}

// Item 16 of round 3: where modules come from and how they are checked is
// pinned to Go's defaults, whatever the caller's environment says. Every
// go call release-build.sh makes must see these values.
func TestReleaseBuildPinsModuleSources(t *testing.T) {
	_, log := fakeBuild(t,
		"GOPROXY=off", "GOSUMDB=off", "GONOSUMDB=*", "GOINSECURE=*",
		"GOPRIVATE=*", "GONOPROXY=*")
	want := []string{
		"GOPROXY=https://proxy.golang.org,direct",
		"GOSUMDB=sum.golang.org",
		"GONOSUMDB=",
		"GOINSECURE=",
		"GOPRIVATE=",
		"GONOPROXY=",
	}
	calls := strings.Split(strings.TrimSpace(log), "\n\n")
	if len(calls) < 7 {
		t.Fatalf("%d go calls, want go env and six go build:\n%s", len(calls), log)
	}
	for _, c := range calls {
		lines := strings.Split(c, "\n")
		for _, w := range want {
			found := false
			for _, l := range lines[1:] {
				if l == w {
					found = true
				}
			}
			if !found {
				t.Errorf("%s: no %s\n%s", lines[0], w, c)
			}
		}
	}
}
