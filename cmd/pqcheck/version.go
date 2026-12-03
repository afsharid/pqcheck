package main

import (
	"fmt"
	"io"
	"runtime"
	"runtime/debug"

	"github.com/afsharid/pqcheck/internal/report"
)

// version is set at release build time with
// -ldflags "-X main.version=v1.2.3". Empty in other builds.
var version string

// versionLine is what "pqcheck version" prints: the version from the
// linker flag, else the module version go install recorded, else "dev";
// then the Go release and the system and architecture.
func versionLine(linked string, info *debug.BuildInfo, goVersion, goos, goarch string) string {
	v := linked
	if v == "" && info != nil && info.Main.Version != "" && info.Main.Version != "(devel)" {
		v = info.Main.Version
	}
	if v == "" {
		v = "dev"
	}
	return fmt.Sprintf("pqcheck %s (%s %s/%s)\n", v, goVersion, goos, goarch)
}

func printVersion(args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintf(stderr, "pqcheck version: unexpected argument %q\n", args[0])
		return report.ExitUsage
	}
	info, _ := debug.ReadBuildInfo()
	if _, err := io.WriteString(stdout, versionLine(version, info, runtime.Version(), runtime.GOOS, runtime.GOARCH)); err != nil {
		fmt.Fprintln(stderr, "pqcheck: writing output:", err)
		return report.ExitUsage
	}
	return 0
}
