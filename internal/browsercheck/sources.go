package browsercheck

import (
	"context"
	"fmt"
	"strings"

	"github.com/afsharid/pqcheck/internal/machine"
)

// Where each system keeps browser versions. docs/FACTS.md, "Reading
// browser versions", says which of these were checked and how.

// macApps maps .app bundle names, under /Applications and ~/Applications,
// to table keys. Safari is handled apart.
var macApps = []struct{ app, key string }{
	{"Google Chrome.app", "chrome"},
	{"Microsoft Edge.app", "edge"},
	{"Firefox.app", "firefox"},
	{"Brave Browser.app", "brave"},
	{"Chromium.app", "chromium"},
	{"Opera.app", "opera"},
	{"Vivaldi.app", "vivaldi"},
}

// linuxPackages maps dpkg and rpm package names to table keys.
var linuxPackages = []struct{ pkg, key string }{
	{"google-chrome-stable", "chrome"},
	{"microsoft-edge-stable", "edge"},
	{"firefox", "firefox"},
	{"firefox-esr", "firefox"},
	{"brave-browser", "brave"},
	{"chromium", "chromium"},
	{"chromium-browser", "chromium"},
	{"opera-stable", "opera"},
	{"vivaldi-stable", "vivaldi"},
}

// linuxFirefoxINI lists Firefox installation directories holding
// application.ini.
var linuxFirefoxINI = []string{
	"/usr/lib/firefox", "/usr/lib64/firefox", "/opt/firefox", "/usr/lib/firefox-esr",
	"/var/lib/flatpak/app/org.mozilla.firefox/current/active/files/lib/firefox",
}

// linuxSnaps maps snap names to table keys; the version is in
// /snap/<name>/current/meta/snap.yaml.
var linuxSnaps = []struct{ name, key string }{
	{"firefox", "firefox"},
	{"chromium", "chromium"},
}

// winReg lists registry values that hold a version: key, value name,
// table key. System.RegRead reads them.
const chromeGUID = "{8A69D345-D564-463C-AFF1-A69D9E530F96}"
const edgeGUID = "{56EB18F8-B008-4CBD-B6D2-8C97FE7E9062}"

var winReg = []struct{ key, value, browser string }{
	{`HKLM\SOFTWARE\WOW6432Node\Google\Update\Clients\` + chromeGUID, "pv", "chrome"},
	{`HKLM\SOFTWARE\Google\Update\Clients\` + chromeGUID, "pv", "chrome"},
	{`HKCU\Software\Google\Update\Clients\` + chromeGUID, "pv", "chrome"},
	{`HKCU\Software\Google\Chrome\BLBeacon`, "version", "chrome"},
	{`HKLM\SOFTWARE\Google\Chrome\BLBeacon`, "version", "chrome"},
	{`HKLM\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\` + edgeGUID, "pv", "edge"},
	{`HKCU\Software\Microsoft\Edge\BLBeacon`, "version", "edge"},
	{`HKLM\SOFTWARE\Mozilla\Mozilla Firefox`, "CurrentVersion", "firefox"},
	{`HKCU\Software\Mozilla\Mozilla Firefox`, "CurrentVersion", "firefox"},
}

// winDirs lists install directories relative to an environment variable.
// For Chromium-based browsers the directory holds one subdirectory named
// after each installed version; for Firefox it holds application.ini.
var winDirs = []struct{ env, dir, exe, key string }{
	{"ProgramFiles", `Google\Chrome\Application`, "chrome.exe", "chrome"},
	{"ProgramFiles(x86)", `Google\Chrome\Application`, "chrome.exe", "chrome"},
	{"LOCALAPPDATA", `Google\Chrome\Application`, "chrome.exe", "chrome"},
	{"ProgramFiles(x86)", `Microsoft\Edge\Application`, "msedge.exe", "edge"},
	{"ProgramFiles", `Microsoft\Edge\Application`, "msedge.exe", "edge"},
	{"ProgramFiles", `Mozilla Firefox`, "firefox.exe", "firefox"},
	{"ProgramFiles(x86)", `Mozilla Firefox`, "firefox.exe", "firefox"},
	{"LOCALAPPDATA", `Mozilla Firefox`, "firefox.exe", "firefox"},
	{"ProgramFiles", `BraveSoftware\Brave-Browser\Application`, "brave.exe", "brave"},
	{"LOCALAPPDATA", `BraveSoftware\Brave-Browser\Application`, "brave.exe", "brave"},
	{"LOCALAPPDATA", `Chromium\Application`, "chrome.exe", "chromium"},
	{"LOCALAPPDATA", `Programs\Opera`, "opera.exe", "opera"},
	{"LOCALAPPDATA", `Vivaldi\Application`, "vivaldi.exe", "vivaldi"},
}

// homeSkipped is the note for a place under the home directory that was
// not looked at, since the home is empty, relative or a network path
// (machine.HomeDir).
func homeSkipped(where string, err error) string {
	return where + " was not looked in, since " + err.Error()
}

func (s System) darwin(ctx context.Context) ([]install, []string) {
	var out []install
	var skipped []string
	bases := []string{s.path("/Applications")}
	if home, err := machine.HomeDir(machine.System(s)); err == nil {
		bases = append(bases, s.path(home, "Applications"))
	} else {
		skipped = append(skipped, homeSkipped("~/Applications", err))
	}
	for _, base := range bases {
		for _, a := range macApps {
			app := joinPath(base, a.app)
			plist := joinPath(app, "Contents", "Info.plist")
			if !s.exists(plist) {
				continue
			}
			v, err := s.plistString(ctx, plist, "CFBundleShortVersionString")
			if err != nil {
				v = ""
			}
			out = append(out, install{key: a.key, version: v, client: app, from: "CFBundleShortVersionString in " + plist})
		}
	}
	return out, skipped
}

func (s System) linux(ctx context.Context) ([]install, []string) {
	var out []install
	var skipped []string
	hasDpkg, hasRPM := s.exists(s.path(dpkgQuery)), s.exists(s.path(rpmBin))
	for _, p := range linuxPackages {
		if hasDpkg {
			if o, err := s.run(ctx, dpkgQuery, "-W", "-f=${db:Status-Abbrev} ${Version}", p.pkg); err == nil {
				st, v, _ := strings.Cut(strings.TrimSpace(string(o)), " ")
				if strings.HasPrefix(st, "ii") {
					out = append(out, install{key: p.key, version: debianUpstream(v), from: "dpkg-query package " + p.pkg + " (" + strings.TrimSpace(v) + ")"})
				}
			}
		}
		if hasRPM {
			if o, err := s.run(ctx, rpmBin, "-q", "--qf", "%{VERSION}", p.pkg); err == nil {
				if v := strings.TrimSpace(string(o)); v != "" && !strings.Contains(v, " ") {
					out = append(out, install{key: p.key, version: v, from: "rpm -q package " + p.pkg})
				}
			}
		}
	}
	dirs := append([]string{}, linuxFirefoxINI...)
	const flatpak = ".local/share/flatpak/app/org.mozilla.firefox/current/active/files/lib/firefox"
	if home, err := machine.HomeDir(machine.System(s)); err == nil {
		dirs = append(dirs, joinPath(home, flatpak))
	} else {
		skipped = append(skipped, homeSkipped("~/"+flatpak, err))
	}
	for _, d := range dirs {
		ini := s.path(d, "application.ini")
		if !s.exists(ini) {
			continue
		}
		v, _ := iniValue(ini, "App", "Version")
		out = append(out, install{key: "firefox", version: v, client: s.path(d), from: "[App] Version in " + ini})
	}
	for _, sn := range linuxSnaps {
		y := s.path("/snap", sn.name, "current/meta/snap.yaml")
		if !s.exists(y) {
			continue
		}
		v, _ := snapVersion(y)
		out = append(out, install{key: sn.key, version: snapUpstream(v), client: s.path("/snap", sn.name), from: "version in " + y + " (" + v + ")"})
	}
	return out, skipped
}

// windows returns the installs found and, for each variable in winDirs
// that is not a local absolute path (machine.IsAbs), a note saying it was
// not looked in.
func (s System) windows(ctx context.Context) ([]install, []string) {
	var out []install
	var skipped []string
	noted := map[string]bool{}
	if s.RegRead != nil {
		for _, r := range winReg {
			v, err := s.RegRead(r.key, r.value)
			if err != nil || strings.TrimSpace(v) == "" {
				continue
			}
			if f := strings.Fields(v); len(f) > 0 {
				v = f[0] // Firefox: "133.0 (x64 en-US)"
			}
			out = append(out, install{key: r.browser, version: v, from: "registry " + r.key + " value " + r.value})
		}
	}
	for _, d := range winDirs {
		base := s.Getenv(d.env)
		if base == "" {
			continue
		}
		if !machine.IsAbs(machine.System(s), base) {
			if !noted[d.env] {
				noted[d.env] = true
				why := "is not an absolute path"
				if machine.IsNetwork(machine.System(s), base) {
					why = "is a network path, which audit does not open"
				}
				skipped = append(skipped, fmt.Sprintf("%s (%s) %s, so browsers under it were not looked for", d.env, base, why))
			}
			continue
		}
		dir := s.path(append([]string{base}, strings.Split(d.dir, `\`)...)...)
		exe := joinPath(dir, d.exe)
		if !s.exists(exe) {
			continue
		}
		if d.key == "firefox" {
			ini := joinPath(dir, "application.ini")
			v, _ := iniValue(ini, "App", "Version")
			out = append(out, install{key: d.key, version: v, client: exe, from: "[App] Version in " + ini})
			continue
		}
		v := versionDir(dir)
		out = append(out, install{key: d.key, version: v, client: exe, from: "version-named directory in " + dir})
	}
	return out, skipped
}
