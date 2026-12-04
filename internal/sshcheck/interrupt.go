package sshcheck

import (
	"os"
	"os/signal"
)

// notifyInterrupt routes interruptSignals to c until the returned stop
// runs. While it is active, these signals no longer end the process.
// Tests replace it.
var notifyInterrupt = func(c chan<- os.Signal) (stop func()) {
	signal.Notify(c, interruptSignals...)
	return func() { signal.Stop(c) }
}

// pending returns a signal already delivered to c, or nil.
func pending(c <-chan os.Signal) os.Signal {
	select {
	case s := <-c:
		return s
	default:
		return nil
	}
}
