//go:build unix

package regfile

import (
	"os"
	"syscall"
)

// openReadOnly opens path for reading without blocking: a FIFO swapped
// in after os.Stat opens at once, and the stat on the handle refuses it.
func openReadOnly(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}

// unblock clears O_NONBLOCK, which openReadOnly set and a regular file
// ignores, before the handle is used for reads.
func unblock(f *os.File) {
	_ = syscall.SetNonblock(int(f.Fd()), false)
}
