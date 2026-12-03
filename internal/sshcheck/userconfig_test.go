package sshcheck

import (
	"context"
	"path/filepath"
	"testing"
)

func TestUserConfig(t *testing.T) {
	old := fakeRelease
	t.Cleanup(func() { fakeRelease = old })
	for name, rel := range releaseLines {
		fakeRelease = rel
		t.Run(name, testUserConfig)
	}
}

func testUserConfig(t *testing.T) {
	account := t.TempDir()
	t.Setenv("HOME", t.TempDir())
	fakeAccountHome(t, account)
	ssh := filepath.Join(t.TempDir(), "bin", "ssh")
	ctx := context.Background()

	// No file yet: the account database answers, never $HOME.
	reportingSSH(t, mlkemG)
	got, err := UserConfig(ctx, ssh)
	if err != nil || got.How != AccountDatabase || got.Path != filepath.Join(account, ".ssh", "config") {
		t.Fatalf("no file: %+v, %v", got, err)
	}

	// The file exists and ssh reads it first: observed.
	cfg := writeFile(t, filepath.Join(account, ".ssh", "config"), "Host x\n")
	reportingSSH(t, mlkemG, cfg, "/etc/ssh/ssh_config")
	if got, err := UserConfig(ctx, ssh); err != nil || got.How != Observed || got.Path != cfg {
		t.Fatalf("observed: %+v, %v", got, err)
	}

	// It exists but ssh reads another user file: ssh's answer wins.
	other := writeFile(t, filepath.Join(t.TempDir(), ".ssh", "config"), "Host x\n")
	reportingSSH(t, mlkemG, other)
	if got, err := UserConfig(ctx, ssh); err != nil || got.How != Observed || got.Path != other {
		t.Fatalf("other: %+v, %v", got, err)
	}

	// It exists, ssh reads no user file: disagreement is an error.
	reportingSSH(t, mlkemG, "/etc/ssh/ssh_config")
	if _, err := UserConfig(ctx, ssh); err == nil {
		t.Fatal("exists but unread: no error")
	}

	// Account database fails and no file is reported: an error, even with
	// $HOME set.
	fakeAccountHome(t, "")
	reportingSSH(t, mlkemG)
	if got, err := UserConfig(ctx, ssh); err == nil {
		t.Fatalf("no account: %+v", got)
	}

	// A log pqcheck cannot read.
	fakeSSHRaw(t, func(...string) (string, string, error) { return mlkemG, "", nil })
	if _, err := UserConfig(ctx, ssh); err == nil {
		t.Fatal("unreadable log: no error")
	}
}
