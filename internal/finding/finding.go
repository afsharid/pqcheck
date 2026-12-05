// Package finding defines the result every check returns.
package finding

// Status is the verdict of one check.
type Status string

const (
	// Protected means the check observed post-quantum protection in use: a
	// negotiated hybrid group, a key header, or an observed state that
	// leaves no classical path. A version alone never supports it.
	Protected Status = "protected"
	// Capable means the check observed that the software can use, or is set
	// to offer, post-quantum protection, and observed no use of it. A
	// version alone never supports it.
	Capable Status = "capable"
	// Unprotected means the check produced evidence of classical-only protection.
	Unprotected Status = "unprotected"
	// Unknown means the check could not produce evidence either way.
	Unknown Status = "unknown"
)

// Finding is one audited item. Evidence holds the observed value the
// Status rests on; a Finding with Status Protected or Capable and empty
// Evidence is a bug.
type Finding struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Status   Status `json:"status"`
	Evidence string `json:"evidence"`
	// Version is the observed version of the tool the check inspected, for
	// example the first line of `ssh -V`. It never decides Status.
	Version string `json:"version,omitempty"`
	// Client is the absolute path of the program the check inspected.
	Client string `json:"client,omitempty"`
	Detail string `json:"detail,omitempty"`
	// HostIdentity states how the check treated the server's identity. For
	// `verify ssh` it always says the identity was not checked: pqcheck
	// reads no known_hosts file and checks no host key authenticity.
	HostIdentity string `json:"host_identity,omitempty"`
	Fix          string `json:"fix,omitempty"`
	// Absent is set, with Status Unknown, only when the check positively
	// observed that the item is not installed (no ssh client, no openssl,
	// no Signal, ...). An absent item is not counted in the exit code. An
	// item that exists but could not be observed is never Absent.
	Absent bool `json:"absent,omitempty"`
}
