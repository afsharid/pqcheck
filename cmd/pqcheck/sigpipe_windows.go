package main

// catchSIGPIPE does nothing: Windows has no SIGPIPE, and a write to a
// closed pipe returns an error.
func catchSIGPIPE() {}
