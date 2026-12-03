//go:build !windows

package winreg

import "errors"

var errNoRegistry = errors.New("no registry on this system")

// String exists on Windows only.
func String(key, value string) (string, error) { return "", errNoRegistry }

// Path exists on Windows only.
func Path(key, value string) (string, error) { return "", errNoRegistry }
