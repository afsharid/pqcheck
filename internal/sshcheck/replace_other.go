//go:build !windows

package sshcheck

import "os"

// winReplace stands in for ReplaceFileW where it does not exist, so tests
// run the Windows write style on every system (styleFor). It gives the
// documented result of a success, the old file at backup and the
// replacement at replaced, and is not atomic. pqcheck itself never takes
// the Windows style on these systems (writeStyle).
func winReplace(replaced, replacement, backup string) error {
	if err := os.Link(replaced, backup); err != nil {
		return err
	}
	if err := os.Rename(replacement, replaced); err != nil {
		os.Remove(backup)
		return err
	}
	return nil
}
