//go:build !windows

package sshcheck

import (
	"os"
	"syscall"
)

// interruptSignals are the signals fix --apply catches between its first
// backup and the end of its confirm or rollback (docs/FACTS.md, "Go
// os/signal").
var interruptSignals = []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP}
