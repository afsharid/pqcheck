//go:build !windows

package main

import (
	"os"
	"os/signal"
	"syscall"
)

// catchSIGPIPE makes a write to a closed stdout or stderr return EPIPE
// instead of ending pqcheck, so the write error reaches errWriter or
// report.Render and the exit code reports it (go doc os/signal, "SIGPIPE").
// Notify, unlike signal.Ignore, leaves SIGPIPE at its default in the
// programs pqcheck starts: an exec resets a caught signal but keeps an
// ignored one.
func catchSIGPIPE() {
	signal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE)
}
