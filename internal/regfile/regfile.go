// Package regfile opens files for reading only when they are regular
// files, so a FIFO an audit is pointed at never blocks it.
package regfile

import (
	"errors"
	"fmt"
	"io"
	"os"
)

// ErrNotRegular reports a path that is a FIFO, a device, a directory or
// another file that is not a regular file.
var ErrNotRegular = errors.New("not a regular file")

// afterStat runs between os.Stat and the open of path, where a file can
// be swapped for a FIFO. Tests replace it.
var afterStat = func(string) {}

// Open opens path for reading only if it is a regular file: it looks with
// os.Stat (through symlinks) first, so a FIFO is never opened (opening one
// blocks until a writer comes), and checks the handle's FileInfo again. A
// file swapped in between the two steps is still opened; the check after
// the open only refuses it. The FileInfo comes from the handle, so on
// Windows it carries the file's identity from the moment it was taken.
func Open(path string) (*os.File, os.FileInfo, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%w (%v)", ErrNotRegular, fi.Mode().Type())
	}
	afterStat(path)
	f, err := openReadOnly(path)
	if err != nil {
		return nil, nil, err
	}
	fi, err = f.Stat()
	if err == nil && !fi.Mode().IsRegular() {
		err = fmt.Errorf("%w (%v)", ErrNotRegular, fi.Mode().Type())
	}
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	unblock(f)
	return f, fi, nil
}

// ReadFile reads a regular file, at most max bytes; a longer file is an
// error. Every error names path.
func ReadFile(path string, max int64) ([]byte, error) {
	f, _, err := Open(path)
	if errors.Is(err, ErrNotRegular) {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err != nil {
		return nil, err // an *os.PathError, which names path
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%s: larger than %d bytes", path, max)
	}
	return data, nil
}
