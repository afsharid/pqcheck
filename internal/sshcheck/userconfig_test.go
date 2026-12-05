package sshcheck

import (
	"context"
	"os"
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
	if err != nil || got.How != AccountDatabase || !samePath(got.Path, filepath.Join(account, ".ssh", "config")) {
		t.Fatalf("no file: %+v, %v", got, err)
	}

	// The file exists and ssh reads it first: observed.
	cfg := writeFile(t, filepath.Join(account, ".ssh", "config"), "Host x\n")
	reportingSSH(t, mlkemG, cfg, "/etc/ssh/ssh_config")
	if got, err := UserConfig(ctx, ssh); err != nil || got.How != Observed || !samePath(got.Path, cfg) {
		t.Fatalf("observed: %+v, %v", got, err)
	}

	// It exists but ssh reads another user file: ssh's answer wins.
	other := writeFile(t, filepath.Join(t.TempDir(), ".ssh", "config"), "Host x\n")
	reportingSSH(t, mlkemG, other)
	if got, err := UserConfig(ctx, ssh); err != nil || got.How != Observed || !samePath(got.Path, other) {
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

// Fake ssh: clientHome reads the home from `ssh -F none -G`, and
// UserConfig uses it when no user config exists.
func TestClientHomeFake(t *testing.T) {
	home := t.TempDir()
	fakeAccountHome(t, home)
	fakeSSHRaw(t, func(args ...string) (string, string, error) {
		if args[0] != "-F" || args[1] != "none" {
			return mlkemG, fakeRelease, nil
		}
		return "userknownhostsfile " + filepath.ToSlash(home) + "/.ssh/known_hosts " + filepath.ToSlash(home) + "/.ssh/known_hosts2\n", fakeRelease, nil
	})
	got, err := UserConfig(context.Background(), filepath.Join(t.TempDir(), "bin", "ssh"))
	if err != nil || got.How != ClientHome || !sameDir(filepath.Dir(filepath.Dir(got.Path)), home) {
		t.Fatalf("%+v, %v", got, err)
	}
	// A reported home that is not ~/.ssh/known_hosts is not used.
	fakeSSHRaw(t, func(args ...string) (string, string, error) {
		return "userknownhostsfile /somewhere/known_hosts\n", fakeRelease, nil
	})
	if _, err := clientHome(context.Background(), "/fake/ssh"); err == nil {
		t.Fatal("odd userknownhostsfile accepted")
	}
	// A home that does not exist (a path pqcheck mapped wrongly) is not used.
	gone := filepath.ToSlash(filepath.Join(t.TempDir(), "gone"))
	fakeSSHRaw(t, func(args ...string) (string, string, error) {
		return "userknownhostsfile " + gone + "/.ssh/known_hosts\n", fakeRelease, nil
	})
	if _, err := clientHome(context.Background(), "/fake/ssh"); err == nil {
		t.Fatal("missing home accepted")
	}
}

// L3: a home with a space in it. ssh prints the default unquoted, two
// paths joined by a space (docs/FACTS.md "A home path with a space").
func TestDefaultKnownHosts(t *testing.T) {
	for _, c := range []struct{ out, want string }{
		{"userknownhostsfile /home/a b/.ssh/known_hosts /home/a b/.ssh/known_hosts2\n", "/home/a b/.ssh/known_hosts"},
		{"userknownhostsfile /home/u/.ssh/known_hosts /home/u/.ssh/known_hosts2\n", "/home/u/.ssh/known_hosts"},
		{"userknownhostsfile C:\\Users\\Ad Soyad/.ssh/known_hosts C:\\Users\\Ad Soyad/.ssh/known_hosts2\r\n", "C:\\Users\\Ad Soyad/.ssh/known_hosts"},
		{"userknownhostsfile /c/Users/Ad Soyad/.ssh/known_hosts /c/Users/Ad Soyad/.ssh/known_hosts2\r\n", "/c/Users/Ad Soyad/.ssh/known_hosts"},
		{"user u\nUserKnownHostsFile /x/.ssh/known_hosts\n", "/x/.ssh/known_hosts"},
		{"userknownhostsfile  /a b/.ssh/known_hosts /a b/.ssh/known_hosts2  \n", "/a b/.ssh/known_hosts"},
	} {
		if got, err := defaultKnownHosts(c.out); err != nil || got != c.want {
			t.Errorf("%q: got %q, %v; want %q", c.out, got, err, c.want)
		}
	}
	for _, out := range []string{
		"",
		"user u\n",
		"userknownhostsfile\n",
		"userknownhostsfile /a/known_hosts /b/known_hosts2\n",
		"userknownhostsfile /a b/.ssh/known_hosts\n",
		"userknownhostsfile /a b/.ssh/known_hosts /a b/.ssh/known_hosts3\n",
		"userknownhostsfile /a\tb/.ssh/known_hosts\n",
		"userknownhostsfile /a/known_hosts\nuserknownhostsfile /b/known_hosts\n",
	} {
		if got, err := defaultKnownHosts(out); err == nil {
			t.Errorf("%q: got %q, want an error", out, got)
		}
	}
}

// L3: clientHome takes a home with a space in it from a fake ssh.
func TestClientHomeSpace(t *testing.T) {
	home := filepath.Join(t.TempDir(), "a b")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	h := filepath.ToSlash(home)
	fakeSSHRaw(t, func(args ...string) (string, string, error) {
		return "userknownhostsfile " + h + "/.ssh/known_hosts " + h + "/.ssh/known_hosts2\n", fakeRelease, nil
	})
	got, err := clientHome(context.Background(), "/fake/ssh")
	if err != nil || !sameDir(got, home) {
		t.Fatalf("got %q, %v; want %q", got, err, home)
	}
}

// Real ssh: the home it reports is the account's, whatever $HOME says
// (POSIX). On Windows it is logged only.
func TestClientHomeRealSSH(t *testing.T) {
	acct, err := lookupAccountHome()
	if err != nil {
		t.Skipf("no account entry: %v", err)
	}
	t.Setenv("HOME", t.TempDir())
	for _, c := range realClients(t) {
		h, err := clientHome(context.Background(), c)
		t.Logf("%s: clientHome %q, %v; account %q", c, h, err, acct)
		if scanGOOS != "windows" && (err != nil || !sameDir(h, acct)) {
			t.Errorf("%s: clientHome %q, %v; want %q", c, h, err, acct)
		}
	}
}
