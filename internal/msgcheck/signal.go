package msgcheck

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/afsharid/pqcheck/internal/finding"
	"github.com/afsharid/pqcheck/internal/guide"
	"github.com/afsharid/pqcheck/internal/machine"
)

const signalLimits = "Signal uses PQXDH for chats started after both sides run a version with it, and no Signal source names the first Signal Desktop version. pqcheck cannot see which protocol a chat uses, or the other side's app."

// install is one place Signal Desktop was found.
type install struct {
	client  string // absolute path of the app, executable or directory
	version string // as read; may be empty
	from    string // where the version was read, or why it was not
}

func signal(ctx context.Context, s machine.System) []finding.Finding {
	var found []install
	var looked []string
	switch s.GOOS {
	case "darwin":
		found, looked = signalDarwin(ctx, s)
	case "linux":
		found, looked = signalLinux(ctx, s)
	case "windows":
		found, looked = signalWindows(s)
	default:
		return nil
	}
	if len(found) == 0 {
		return []finding.Finding{{
			ID: IDSignal, Title: "Signal Desktop post-quantum protocol (PQXDH)", Status: finding.Unknown,
			Detail: "Signal Desktop not found (looked in " + strings.Join(looked, ", ") + "). " + signalLimits,
		}}
	}
	var out []finding.Finding
	for _, in := range found {
		out = append(out, judgeSignal(in))
	}
	return out
}

func judgeSignal(in install) finding.Finding {
	f := finding.Finding{
		ID: IDSignal, Title: "Signal Desktop post-quantum protocol (PQXDH)", Status: finding.Unknown,
		Client: in.client, Version: in.version,
	}
	if in.version == "" {
		f.Evidence = "Signal Desktop: " + in.from
		if in.client != "" {
			f.Evidence = "Signal Desktop at " + in.client + ": " + in.from
		}
		f.Detail = signalLimits
		return f
	}
	f.Evidence = fmt.Sprintf("Signal Desktop %s (%s)", ver(in.version), in.from)
	if t, ok := belowAny(parse(in.version), signalPQXDH); ok {
		f.Status = finding.Unprotected
		f.Detail = fmt.Sprintf("PQXDH needs Signal Desktop %s or later (%s). %s", dotted(t.version), t.source, signalLimits)
		f.Fix = guide.Fix("update Signal Desktop", "messaging")
		return f
	}
	f.Detail = signalLimits
	return f
}

func signalDarwin(ctx context.Context, s machine.System) ([]install, []string) {
	var out []install
	var looked []string
	bases := []string{"/Applications"}
	if home, err := machine.HomeDir(s); err == nil {
		bases = append(bases, filepath.Join(home, "Applications"))
	} else {
		looked = append(looked, homeNotLooked("~/Applications/Signal.app", err))
	}
	for _, base := range bases {
		app := s.Path(base, "Signal.app")
		looked = append(looked, app)
		plist := filepath.Join(app, "Contents", "Info.plist")
		if !machine.Exists(plist) {
			continue
		}
		v, err := plistString(ctx, s, plist, "CFBundleShortVersionString")
		in := install{client: app, version: v, from: "CFBundleShortVersionString in " + plist}
		if err != nil {
			in.version, in.from = "", "version not read: "+err.Error()
		}
		out = append(out, in)
	}
	return out, looked
}

// homeNotLooked names a place under the home directory that was not
// looked in, since the home is empty, relative or a network path
// (machine.HomeDir).
func homeNotLooked(where string, err error) string {
	return "not " + where + ", since " + err.Error()
}

func signalLinux(ctx context.Context, s machine.System) ([]install, []string) {
	var out []install
	looked := []string{"dpkg package signal-desktop"}
	if machine.Exists(s.Path(dpkgQuery)) {
		if o, err := run(ctx, s, dpkgQuery, dpkgArgs...); err == nil {
			st, v, _ := strings.Cut(strings.TrimSpace(string(o)), " ")
			v = strings.TrimSpace(v)
			if strings.HasPrefix(st, "ii") && v != "" {
				out = append(out, install{version: machine.DebianUpstream(v), from: "dpkg-query package signal-desktop (" + v + ")"})
			}
		}
	}
	snap := s.Path("/snap/signal-desktop/current/meta/snap.yaml")
	looked = append(looked, snap)
	if machine.Exists(snap) {
		v, err := machine.SnapVersion(snap)
		in := install{client: s.Path("/snap/signal-desktop"), version: machine.SnapUpstream(v), from: "version in " + snap + " (" + v + ")"}
		if err != nil {
			in.version, in.from = "", "version not read: "+err.Error()
		}
		out = append(out, in)
	}
	dirs := []string{"/var/lib/flatpak/app/org.signal.Signal"}
	const flatpak = ".local/share/flatpak/app/org.signal.Signal"
	if home, err := machine.HomeDir(s); err == nil {
		dirs = append(dirs, filepath.Join(home, flatpak))
	} else {
		looked = append(looked, homeNotLooked("~/"+flatpak, err))
	}
	for _, d := range dirs {
		dir := s.Path(d)
		looked = append(looked, dir)
		if machine.Exists(dir) {
			out = append(out, install{client: dir, from: "Flatpak directory present; version not read"})
		}
	}
	return out, looked
}

func signalWindows(s machine.System) ([]install, []string) {
	base := s.Getenv("LOCALAPPDATA")
	switch {
	case base == "":
		return nil, []string{`%LOCALAPPDATA%\Programs\signal-desktop (LOCALAPPDATA is not set)`}
	case machine.IsNetwork(s, base):
		return nil, []string{`%LOCALAPPDATA%\Programs\signal-desktop (LOCALAPPDATA ` + base + ` is a network path, which audit does not open)`}
	case !machine.IsAbs(s, base):
		return nil, []string{`%LOCALAPPDATA%\Programs\signal-desktop (LOCALAPPDATA is not an absolute path)`}
	}
	exe := s.Path(base, "Programs", "signal-desktop", "Signal.exe")
	if !machine.Exists(exe) {
		return nil, []string{exe}
	}
	return []install{{client: exe, from: "Signal.exe present; version not read"}}, []string{exe}
}
