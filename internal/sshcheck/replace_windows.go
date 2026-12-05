//go:build windows

package sshcheck

import (
	"os"
	"syscall"
	"unsafe"
)

// kernel32.dll is a KnownDLL: Windows loads it from System32 only.
var procReplaceFileW = syscall.NewLazyDLL("kernel32.dll").NewProc("ReplaceFileW")

// winReplace calls ReplaceFileW(replaced, replacement, backup, 0, nil,
// nil): flags 0, so neither REPLACEFILE_IGNORE_MERGE_ERRORS nor
// REPLACEFILE_IGNORE_ACL_ERRORS; a DACL it cannot carry over is a
// failure, not a silent loss (docs/FACTS.md, "ReplaceFileW").
func winReplace(replaced, replacement, backup string) error {
	a, err := syscall.UTF16PtrFromString(replaced)
	if err != nil {
		return err
	}
	b, err := syscall.UTF16PtrFromString(replacement)
	if err != nil {
		return err
	}
	c, err := syscall.UTF16PtrFromString(backup)
	if err != nil {
		return err
	}
	r, _, e := procReplaceFileW.Call(uintptr(unsafe.Pointer(a)), uintptr(unsafe.Pointer(b)), uintptr(unsafe.Pointer(c)), 0, 0, 0)
	if r != 0 {
		return nil
	}
	if errno, ok := e.(syscall.Errno); !ok || errno == 0 {
		e = syscall.EINVAL
	}
	return &os.LinkError{Op: "ReplaceFileW", Old: replacement, New: replaced, Err: e}
}
