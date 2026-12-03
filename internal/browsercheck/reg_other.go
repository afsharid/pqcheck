//go:build !windows

package browsercheck

import "errors"

// readRegistry exists on Windows only.
func readRegistry(key, value string) (string, error) {
	return "", errors.New("no registry on this system")
}
