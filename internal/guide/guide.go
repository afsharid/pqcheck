// Package guide links findings to the guides in docs/guides.
package guide

// Base is the one place the guides' address is written.
const Base = "https://github.com/afsharid/pqcheck/blob/main/docs/guides/"

// URL returns the address of docs/guides/<name>.md.
func URL(name string) string { return Base + name + ".md" }

// Fix ends a short suggestion with the link to its guide.
func Fix(suggestion, name string) string {
	return suggestion + "; see " + URL(name)
}
