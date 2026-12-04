package release

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// signScriptVar returns the value of name=value in scripts/release-sign.sh,
// so the identity and namespace checked here are the ones the script signs
// and verifies with (ns and id).
func signScriptVar(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(repoFile(t, filepath.Join("scripts", "release-sign.sh")))
	if err != nil {
		t.Fatal(err)
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), name+"="); ok {
			return v
		}
	}
	t.Fatalf("scripts/release-sign.sh sets no %s", name)
	return ""
}

// checkAllowedSigners returns why data is not one allowed_signers line for
// the release key: id, namespaces="ns", ssh-ed25519 and the base64 public
// key, ending in one LF, with no CR and no private key.
func checkAllowedSigners(data []byte, id, ns string) error {
	s := string(data)
	switch {
	case len(s) == 0:
		return fmt.Errorf("the file is empty")
	case strings.Contains(s, "\r"):
		return fmt.Errorf("the file has a CR")
	case strings.Contains(s, "PRIVATE KEY"):
		return fmt.Errorf("the file has a private key")
	case !strings.HasSuffix(s, "\n") || strings.Count(s, "\n") != 1:
		return fmt.Errorf("the file is not one line ending in one LF")
	}
	fields := strings.Split(strings.TrimSuffix(s, "\n"), " ")
	want := []string{id, `namespaces="` + ns + `"`, ssh.KeyAlgoED25519}
	if len(fields) != len(want)+1 {
		return fmt.Errorf("the line has %d fields, want %d: %q", len(fields), len(want)+1, fields)
	}
	for i, w := range want {
		if fields[i] != w {
			return fmt.Errorf("field %d is %q, want %q", i+1, fields[i], w)
		}
	}
	blob, err := base64.StdEncoding.DecodeString(fields[3])
	if err != nil {
		return fmt.Errorf("the key is not base64: %v", err)
	}
	key, err := ssh.ParsePublicKey(blob)
	if err != nil {
		return fmt.Errorf("the key does not parse: %v", err)
	}
	if key.Type() != ssh.KeyAlgoED25519 {
		return fmt.Errorf("the key type is %s, want %s", key.Type(), ssh.KeyAlgoED25519)
	}
	return nil
}

// release/allowed_signers is the committed public key the release workflow
// and users verify SHA256SUMS.sig with (docs/RELEASING.md). Only the file
// in the repository is read.
func TestAllowedSigners(t *testing.T) {
	data, err := os.ReadFile(repoFile(t, filepath.Join("release", "allowed_signers")))
	if err != nil {
		t.Fatal(err)
	}
	if err := checkAllowedSigners(data, signScriptVar(t, "id"), signScriptVar(t, "ns")); err != nil {
		t.Fatalf("release/allowed_signers: %v\n%q", err, data)
	}
}
