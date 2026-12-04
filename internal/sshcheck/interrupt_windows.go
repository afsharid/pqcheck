package sshcheck

import (
	"os"
	"syscall"
)

// interruptSignals are the signals fix --apply catches between its first
// backup and the end of its confirm or rollback. On Windows, Go delivers
// Ctrl-C and Ctrl-Break as os.Interrupt and a console close, logoff or
// shutdown as SIGTERM; the system still ends the process soon after the
// last three (docs/FACTS.md, "Go os/signal").
var interruptSignals = []os.Signal{os.Interrupt, syscall.SIGTERM}
