//go:build windows

package browsercheck

import (
	"errors"
	"strings"
	"syscall"
	"unsafe"
)

// readRegistry reads one string value with the syscall package's
// RegOpenKeyEx and RegQueryValueEx, opening the key with KEY_QUERY_VALUE
// only. No program runs. See docs/FACTS.md, "Reading browser versions".
func readRegistry(key, value string) (string, error) {
	rootName, sub, ok := strings.Cut(key, `\`)
	if !ok {
		return "", errors.New("registry key without a root: " + key)
	}
	var root syscall.Handle
	switch rootName {
	case "HKLM":
		root = syscall.HKEY_LOCAL_MACHINE
	case "HKCU":
		root = syscall.HKEY_CURRENT_USER
	default:
		return "", errors.New("unsupported registry root " + rootName)
	}
	subp, err := syscall.UTF16PtrFromString(sub)
	if err != nil {
		return "", err
	}
	var h syscall.Handle
	if err := syscall.RegOpenKeyEx(root, subp, 0, syscall.KEY_QUERY_VALUE, &h); err != nil {
		return "", err
	}
	defer syscall.RegCloseKey(h)
	namep, err := syscall.UTF16PtrFromString(value)
	if err != nil {
		return "", err
	}
	buf := make([]uint16, 256)
	for {
		var typ uint32
		n := uint32(len(buf) * 2)
		err := syscall.RegQueryValueEx(h, namep, nil, &typ, (*byte)(unsafe.Pointer(&buf[0])), &n)
		if err == syscall.ERROR_MORE_DATA && n <= 1<<16 {
			buf = make([]uint16, n/2+1)
			continue
		}
		if err != nil {
			return "", err
		}
		if typ != syscall.REG_SZ {
			return "", errors.New("registry value " + value + " is not REG_SZ")
		}
		return syscall.UTF16ToString(buf[:n/2]), nil
	}
}
