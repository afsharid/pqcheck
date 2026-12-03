package sshcheck

import "os"

// ownedByMe is not checked on Windows: the file sits under the user's own
// profile, and pqcheck reads no ACL.
func ownedByMe(os.FileInfo) bool { return true }
