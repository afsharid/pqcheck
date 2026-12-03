// Package release holds no code. Its tests exercise the release files at
// the repository root and in scripts/: install.sh, install.ps1 and the
// signing script. Every test serves a fake release from 127.0.0.1 and
// installs into a temporary directory; none uses the real home directory
// or any other network.
package release
