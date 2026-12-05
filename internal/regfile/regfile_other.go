//go:build !unix

package regfile

import "os"

// openReadOnly opens path for reading. Outside Unix the stat-then-open
// check in Open is what refuses a non-regular file.
func openReadOnly(path string) (*os.File, error) {
	return os.Open(path)
}

// unblock is a no-op where openReadOnly sets no flag.
func unblock(*os.File) {}
