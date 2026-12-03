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
	for _, r := range systemRootValues {
		if s, err := winreg.Path(r.key, r.value); err == nil && s != "" {
			roots = append(roots, s)
		}
	}
	return roots
}
