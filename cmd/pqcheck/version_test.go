package main

import (
	"io"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
)

func TestVersionLine(t *testing.T) {
	mod := func(v string) *debug.BuildInfo { return &debug.BuildInfo{Main: debug.Module{Version: v}} }
	cases := []struct {
		name   string
		linked string
		info   *debug.BuildInfo
		want   string
	}{
		{"linker flag wins", "v1.2.3", mod("v9.9.9"), "pqcheck v1.2.3 (go1.27.4 linux/arm64)\n"},
		{"go install module version", "", mod("v0.4.0"), "pqcheck v0.4.0 (go1.27.4 linux/arm64)\n"},
		{"local build", "", mod("(devel)"), "pqcheck dev (go1.27.4 linux/arm64)\n"},
		{"empty module version", "", mod(""), "pqcheck dev (go1.27.4 linux/arm64)\n"},
		{"no build info", "", nil, "pqcheck dev (go1.27.4 linux/arm64)\n"},
	}
	for _, c := range cases {
		if got := versionLine(c.linked, c.info, "go1.27.4", "linux", "arm64"); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestVersionCommand(t *testing.T) {
	stubAudit(t)
	suffix := " (" + runtime.Version() + " " + runtime.GOOS + "/" + runtime.GOARCH + ")\n"
	for _, args := range [][]string{{"version"}, {"--version"}, {"-version"}} {
		code, out, errOut := runArgs(args...)
		if code != 0 || errOut != "" {
			t.Errorf("%v: exit %d, stderr %q", args, code, errOut)
		}
		if !strings.HasPrefix(out, "pqcheck ") || !strings.HasSuffix(out, suffix) || strings.Count(out, "\n") != 1 {
			t.Errorf("%v: output %q, want one line ending %q", args, out, suffix)
		}
	}
	if code, _, errOut := runArgs("version", "extra"); code != 2 || !strings.Contains(errOut, `unexpected argument "extra"`) {
		t.Errorf("version extra: exit %d, stderr %q", code, errOut)
	}
	if code, out, _ := runArgs("version", "--help"); code != 0 || !strings.Contains(out, "pqcheck version") {
		t.Errorf("version --help: exit %d, output %.40q", code, out)
	}
	if !strings.Contains(usage, "  pqcheck version\n") {
		t.Error("usage text does not list the version command")
	}
	if code := run([]string{"version"}, failWriter{}, io.Discard); code != 2 {
		t.Errorf("version to a failing writer: exit %d, want 2", code)
	}
}
