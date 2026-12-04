package browsercheck

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/afsharid/pqcheck/internal/finding"
	"github.com/afsharid/pqcheck/internal/guide"
)

func joinPath(p ...string) string { return filepath.Join(p...) }

// looksEverywhere reports whether finding no browser is an observation
// that none of the known ones is installed: on Linux every place is fixed
// or under an absolute home (else it is skipped and named); on Windows the
// registry is read and every variable of winDirs is set. On macOS Safari
// is part of the system, so an empty result is never an observation; nor
// is it on a system pqcheck does not look at.
func (s System) looksEverywhere() bool {
	switch s.GOOS {
	case "linux":
		return true
	case "windows":
		if s.RegRead == nil {
			return false
		}
		for _, d := range winDirs {
			if s.Getenv(d.env) == "" {
				return false
			}
		}
		return true
	}
	return false
}

// guideName is docs/guides/browsers.md.
const guideName = "browsers"

// Audit reports every installed browser it finds. It reads files and runs
// only the read-only queries readOnlyCommand allows; it never starts a
// browser. With no browser found it returns one unknown finding.
func Audit(ctx context.Context, s System) []finding.Finding {
	var found []install
	var skipped []string
	switch s.GOOS {
	case "darwin":
		found, skipped = s.darwin(ctx)
	case "linux":
		found, skipped = s.linux(ctx)
	case "windows":
		found, skipped = s.windows(ctx)
	}
	var out []finding.Finding
	for _, in := range merge(found) {
		out = append(out, judge(in))
	}
	if s.GOOS == "darwin" {
		if f, ok := s.safari(ctx); ok {
			out = append(out, f)
		}
	}
	if len(out) == 0 {
		out = append(out, finding.Finding{
			ID: "browser.none", Title: "Web browsers", Status: finding.Unknown,
			Detail: "pqcheck found no browser it knows in the places it looks on " + s.GOOS + "; see README, \"audit for browsers\"",
			Absent: len(skipped) == 0 && s.looksEverywhere(),
		})
	}
	for i := range out {
		for _, n := range skipped {
			out[i].Detail = strings.TrimSpace(out[i].Detail + " " + n + ".")
		}
		if out[i].Fix == "" {
			out[i].Fix = guide.Fix("open "+ObserveURL+" in the browser to see the key exchange it negotiates", guideName)
		}
	}
	return out
}

// sameVersion compares versions without a letter suffix, so dpkg's
// "153.8.0esr" and application.ini's "153.8.0" are one install.
func sameVersion(a, b string) bool {
	trim := func(v string) string {
		if m := versionRe.FindStringSubmatch(v); m != nil && m[3] != "" {
			return strings.TrimSuffix(v, m[3])
		}
		return v
	}
	return trim(a) == trim(b)
}

// merge folds installs of one browser that report the same version.
func merge(in []install) []install {
	var out []install
	for _, x := range in {
		i := -1
		for j := range out {
			if out[j].key == x.key && sameVersion(out[j].version, x.version) {
				i = j
				break
			}
		}
		if i < 0 {
			out = append(out, x)
			continue
		}
		if out[i].client == "" {
			out[i].client = x.client
		}
		out[i].from += "; " + x.from
	}
	return out
}

// judge applies the table. A version never gives protected or capable.
func judge(in install) finding.Finding {
	b := byKey(in.key)
	f := finding.Finding{
		ID: "browser." + b.Key, Title: b.Name + " default TLS key exchange",
		Status: finding.Unknown, Version: in.version, Client: in.client,
	}
	m := major(in.version)
	if m < 0 {
		f.Evidence = fmt.Sprintf("version %q read from %s", in.version, in.from)
		f.Detail = "pqcheck could not parse this version, so it makes no claim"
		return f
	}
	f.Evidence = fmt.Sprintf("%s %s, read from %s", b.Name, in.version, in.from)
	if b.Threshold == 0 {
		f.Detail = "no sourced mapping from " + b.Name + " versions to default hybrid support; " + observeHint(b.Name)
		return f
	}
	if m < b.Threshold {
		f.Status = finding.Unprotected
		f.Detail = fmt.Sprintf("%s offers X25519MLKEM768 by default from version %d (%s); this version is older", b.Name, b.Threshold, b.Source)
		if m >= b.Draft[0] && m <= b.Draft[1] && b.Draft[0] > 0 {
			f.Detail += fmt.Sprintf("; versions %d to %d offered only the withdrawn draft X25519Kyber768Draft00 (0x6399), which RFC 10024 obsoletes", b.Draft[0], b.Draft[1])
		}
		if b.Key == "edge" {
			f.Detail += "; Edge 131's release notes say Edge switched from hybrid Kyber (0x6399), a withdrawn draft, to ML-KEM in that version"
		}
		f.Fix = guide.Fix("update "+b.Name, guideName)
		return f
	}
	f.Detail = fmt.Sprintf("by pqcheck's table (%s) this version offers X25519MLKEM768 by default, but a version number is not an observation: "+
		"a policy, preference or flag may turn it off and pqcheck reads none of them", b.Source)
	if b.HTTP3 > 0 && m < b.HTTP3 {
		f.Detail += fmt.Sprintf("; over HTTP/3 it is offered only from version %d", b.HTTP3)
	}
	f.Detail += "; " + observeHint(b.Name)
	return f
}

func observeHint(name string) string {
	return "to observe it, open " + ObserveURL + " in " + name
}

// safari judges Safari by the macOS version, because Safari uses the
// system TLS stack (Apple 122756).
func (s System) safari(ctx context.Context) (finding.Finding, bool) {
	app := s.path("/Applications/Safari.app")
	plist := joinPath(app, "Contents", "Info.plist")
	if !s.exists(plist) {
		return finding.Finding{}, false
	}
	sv, _ := s.plistString(ctx, plist, "CFBundleShortVersionString")
	sysPlist := s.path("/System/Library/CoreServices/SystemVersion.plist")
	mv, err := s.plistString(ctx, sysPlist, "ProductVersion")
	f := finding.Finding{
		ID: "browser.safari", Title: "Safari default TLS key exchange",
		Status: finding.Unknown, Version: sv, Client: app,
	}
	m := major(mv)
	if err != nil || m < 0 {
		f.Detail = "pqcheck could not read the macOS version from " + sysPlist + ", which decides Safari's default"
		return f, true
	}
	f.Evidence = fmt.Sprintf("macOS %s (ProductVersion in %s); Safari %s", mv, sysPlist, strings.TrimSpace(sv))
	if m < safariMacOS {
		f.Status = finding.Unprotected
		f.Detail = fmt.Sprintf("Safari uses the system TLS stack, which offers X25519MLKEM768 by default from macOS %d (%s); this macOS is older", safariMacOS, safariSource)
		f.Fix = guide.Fix("update macOS", guideName)
		return f, true
	}
	f.Detail = fmt.Sprintf("Safari uses the system TLS stack, which offers X25519MLKEM768 by default from macOS %d (%s), but a version number is not an observation; %s",
		safariMacOS, safariSource, observeHint("Safari"))
	return f, true
}
