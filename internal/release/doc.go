// Package release holds no code. Its tests exercise the release files at
// the repository root, in scripts/ and in release/: install.sh,
// install.ps1, the signing script and the committed allowed_signers key
// file. Every install test serves a fake release from 127.0.0.1 and
// installs into a temporary directory; the key file test only reads the
// file. None uses the real home directory or any other network.
package release
