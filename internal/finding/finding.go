// Package finding defines the result every check returns.
package finding

import "encoding/json"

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
	// NamedHosts is the outcome of audit's check of the named hosts of the
	// user SSH config the client read (ssh.kex only). A pointer keeps
	// Finding comparable with ==.
	NamedHosts *NamedHosts `json:"named_hosts,omitempty"`
}

// NamedHost is one named host of the user SSH config that stayed
// classical: its name, its effective first key exchange preference and
// why it stayed classical.
type NamedHost struct {
	Host            string `json:"host"`
	FirstPreference string `json:"first_preference"`
	Reason          string `json:"reason"`
}

// NamedHosts reports how the named hosts of the user SSH config audited:
// how many resolve to a hybrid exchange first, how many stayed classical
// and which categories the check could not cover (Include files, wildcard
// patterns, names past Limit). When Checked is false only checked,
// not_checked and summary marshal: a check that did not run reports no
// counts, so it can never read as "0 hybrid, 0 stayed classical".
type NamedHosts struct {
	Checked            bool        `json:"checked"`
	NotChecked         string      `json:"not_checked,omitempty"`
	Hybrid             int         `json:"hybrid"`
	StayedClassical    int         `json:"stayed_classical"`
	Classical          []NamedHost `json:"classical,omitempty"`
	UncheckedIncludes  int         `json:"unchecked_includes"`
	UncheckedWildcards int         `json:"unchecked_wildcards"`
	UncheckedPastLimit int         `json:"unchecked_past_limit"`
	Limit              int         `json:"limit"`
	Summary            string      `json:"summary"`
}

// MarshalJSON keeps an unchecked result to its three fields.
func (n NamedHosts) MarshalJSON() ([]byte, error) {
	if !n.Checked {
		return json.Marshal(struct {
			Checked    bool   `json:"checked"`
			NotChecked string `json:"not_checked"`
			Summary    string `json:"summary"`
		}{Checked: false, NotChecked: n.NotChecked, Summary: n.Summary})
	}
	type alias NamedHosts
	return json.Marshal(alias(n))
}
