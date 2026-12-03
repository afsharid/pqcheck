// Package finding defines the result every check returns.
package finding

// Status is the verdict of one check.
type Status string

const (
	// Protected means the check produced evidence of post-quantum protection.
	Protected Status = "protected"
	// Unprotected means the check produced evidence of classical-only protection.
	Unprotected Status = "unprotected"
	// Unknown means the check could not produce evidence either way.
	Unknown Status = "unknown"
)

// Finding is one audited item. Evidence holds the observed value the
// Status rests on; a Finding with Status Protected and empty Evidence is a bug.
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
	Fix    string `json:"fix,omitempty"`
}
