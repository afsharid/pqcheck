//go:build windows

package sshcheck

import (
	"os"

	"github.com/afsharid/pqcheck/internal/winreg"
)

// systemRootVars and systemRootValues name the Windows directory,
// ProgramData and the Program Files directories (docs/FACTS.md, "Windows
// system directories").
var systemRootVars = []string{"SystemRoot", "windir", "ProgramData", "ALLUSERSPROFILE", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"}

var systemRootValues = []struct{ key, value string }{
	{`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`, "SystemRoot"},
	{`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion`, "ProgramFilesDir"},
	{`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion`, "ProgramFilesDir (x86)"},
	{`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion`, "ProgramW6432Dir"},
	{`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`, "ProgramData"},
}

// defaultSystemRoots is the union of the environment and the registry: a
// root either names counts.
func defaultSystemRoots() []string {
	var roots []string
	for _, v := range systemRootVars {
		if s := os.Getenv(v); s != "" {
			roots = append(roots, s)
		}
	}
	var values []string
	for _, r := range systemRootValues {
		if s, err := winreg.Path(r.key, r.value); err == nil && s != "" {
			values = append(values, s)
		}
	}
	// ProfileList's ProgramData is %SystemDrive%\ProgramData; without
	// SystemDrive in the environment, take the Windows directory's drive.
	// Without SystemRoot in the environment values[0] is the registry's
	// SystemRoot, or, if that read failed, the first value read; only its
	// drive is used.
	sysroot := os.Getenv("SystemRoot")
	if sysroot == "" && len(values) > 0 {
		sysroot = values[0]
	}
	for _, s := range values {
		roots = append(roots, fillSystemDrive(s, sysroot))
	}
	return roots
}
