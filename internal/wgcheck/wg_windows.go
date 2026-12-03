package wgcheck

// WireGuard for Windows serves wg.exe over named pipes, not a socket
// directory; Audit does not check sockDirs on Windows.
func init() { writable = func(string) bool { return false } }
