//go:build unix

package wgcheck

import (
	"os"
	"syscall"
)

func init() {
	writable = func(dir string) bool {
		fi, err := os.Stat(dir)
		return err == nil && fi.IsDir() && syscall.Access(dir, 2 /* W_OK */) == nil
	}
}
