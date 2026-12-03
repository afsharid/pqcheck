//go:build windows

package winreg

import (
	"errors"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

// String reads one REG_SZ value with the syscall package's RegOpenKeyEx
// and RegQueryValueEx, opening the key with KEY_QUERY_VALUE only. No
// program runs. See docs/FACTS.md, "Reading browser versions".
func String(key, value string) (string, error) {
	s, typ, err := read(key, value)
	if err != nil {
		return "", err
	}
	if typ != syscall.REG_SZ {
		return "", errors.New("registry value " + value + " is not REG_SZ")
	}
	return s, nil
}

// Path reads one REG_SZ or REG_EXPAND_SZ value; %NAME% in the latter is
// expanded from this process's environment.
func Path(key, value string) (string, error) {
	s, typ, err := read(key, value)
	if err != nil {
		return "", err
	}
	switch typ {
	case syscall.REG_SZ:
		return s, nil
	case syscall.REG_EXPAND_SZ:
		return expand(s, os.Getenv), nil
	}
	return "", errors.New("registry value " + value + " is not a string")
}

func read(key, value string) (string, uint32, error) {
	rootName, sub, ok := strings.Cut(key, `\`)
	if !ok {
		return "", 0, errors.New("registry key without a root: " + key)
	}
	var root syscall.Handle
	switch rootName {
	case "HKLM":
		root = syscall.HKEY_LOCAL_MACHINE
	case "HKCU":
		root = syscall.HKEY_CURRENT_USER
	default:
		return "", 0, errors.New("unsupported registry root " + rootName)
	}
	subp, err := syscall.UTF16PtrFromString(sub)
	if err != nil {
		return "", 0, err
	}
	var h syscall.Handle
	if err := syscall.RegOpenKeyEx(root, subp, 0, syscall.KEY_QUERY_VALUE, &h); err != nil {
		return "", 0, err
	}
	defer syscall.RegCloseKey(h)
	namep, err := syscall.UTF16PtrFromString(value)
	if err != nil {
		return "", 0, err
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
			return "", 0, err
		}
		return syscall.UTF16ToString(buf[:n/2]), typ, nil
	}
}
