# pqcheck

Check whether your computer is protected against "harvest now, decrypt later",
fix what can be fixed safely, and verify the result with a real handshake.

Status: early. The SSH, browser, OpenSSL, age, GnuPG, WireGuard, disk and messaging audits, `fix`
for SSH, `verify ssh` and `verify tls` work; other items follow
[docs/PLAN.md](docs/PLAN.md).

## Build

```bash
make check
./bin/pqcheck audit
```

## Commands

| Command | What it does |
|---|---|
| `pqcheck audit [--json]` | Read-only. Reports each item as `protected`, `unprotected` or `unknown`. Writes no file, opens no connection. |
| `pqcheck verify ssh [--json] [--ssh <path>] <host>` | Runs one real SSH key exchange with one host and reports what was negotiated. |
| `pqcheck verify tls [--json] <host[:port]>` | Runs one real TLS handshake with one server (port 443 by default) and reports the negotiated key exchange group. |
| `pqcheck fix [--apply \| --undo] [--ssh <path>]` | Prints the SSH config change as a unified diff and writes nothing. `--apply` backs up, writes, and audits again; `--undo` restores the latest backup's content and permission bits. See "`fix`". |

Exit codes: 0 every item protected, 1 some item unprotected or unknown,
2 usage error or output that could not be written. `fix` has its own:
0 done or nothing to change, 1 some config not changed, refused or rolled
back (or no backup to undo), 2 usage error or output that could not be
written, 3 a file operation failed part way (the message names the file).
Output that could not be written turns `fix`'s 0 into 2; 1 and 3 stay, as
they say more. `--help` after any command prints the usage and exits 0.

## `audit` for SSH

- Every ssh client found gets its own finding with its absolute path: each
  `ssh` on PATH, then `/usr/bin/ssh` on macOS and Linux, or on Windows
  `System32\OpenSSH\ssh.exe`, `Program Files\OpenSSH\ssh.exe` and Git for
  Windows' `usr\bin\ssh.exe`. Paths that resolve to one file count once.
- It reads each client's order with `ssh -G` for two placeholder names of
  different shape (`pqcheck.invalid`, `pqcheckdefaultprobe`), with DNS
  canonicalization off. The result is the default: the order of a host that
  no `Host` or `Match` pattern names. It can vouch for that only through
  `Match` criteria that answer the same for every invocation: `all`,
  `final`, `host`, `originalhost`, `localuser` and `version`. Any other
  criterion (`canonical`, `user`, `localnetwork`, `tagged`, …) gives
  `unknown`. So do a pattern other than `*` in your config (or a file it
  includes) that matches a placeholder name, and two placeholder names that
  get different orders. For a host with its own settings use `verify ssh`.
- Each `ssh -G` runs with `-v`, and ssh then logs every configuration file
  it opened, after its release line (`debug1: OpenSSH_…` from 10.0, plain
  `OpenSSH_…` before). pqcheck gives `protected` or `unprotected` only when it has
  scanned each of those files (compared as files, so a symlink such as
  macOS's `/etc/ssh/crypto.conf` counts as its target). A logged file it had
  not scanned is scanned then; one it cannot open, a path ssh cut to 200
  bytes, a log without ssh's `OpenSSH_…` release line, or a user config
  pqcheck found but ssh did not read gives `unknown`, naming the file.
- The evidence holds the first preference and the whole effective order.
  The suggested fix names only hybrid exchanges that client already lists;
  when it lists none, pqcheck suggests no `KexAlgorithms` line.

## `audit` for browsers

`audit` lists the browsers it finds and the version each one reports. It
reads files and runs only read-only queries; it never starts a browser and
opens no connection.

- macOS: `CFBundleShortVersionString` in the `Info.plist` of each known
  `.app` under `/Applications` and `~/Applications` (XML is parsed directly,
  binary plists go through `plutil -extract … raw -o -`, which wrote no
  file in a sandbox that kills writers; see docs/FACTS.md, "plutil writes"). Safari is judged
  by the macOS version (`SystemVersion.plist`), because it uses the system
  TLS stack.
- Linux: `/usr/bin/dpkg-query -W` and `/usr/bin/rpm -q` for the browser
  packages (skipped when that file is absent), Firefox's `application.ini`,
  and a snap's `meta/snap.yaml`.
- Windows: the registry, read in-process with read-only access (no program
  runs), for Chrome's and Edge's `pv` and `BLBeacon` values and Firefox's
  `CurrentVersion`; Firefox's `application.ini`; and the version-named
  folders Chrome, Edge and Brave install into.

A place under the home directory (`~/Applications`, the user Flatpak) is
looked at only when the home is an absolute path; otherwise the finding
says it was skipped.

For browsers, the audit runs programs only by fixed absolute path
(`/usr/bin/plutil`, `/usr/bin/dpkg-query`, `/usr/bin/rpm`), never one found
on PATH or named by an environment variable, and passes them no inherited
environment. The SSH audit is different on purpose: it runs every `ssh` it
finds on PATH, because that client is what it audits.

The verdict comes from a table with one sourced threshold per browser
(see [docs/FACTS.md](docs/FACTS.md), "Browser defaults"): Chrome and Edge
131, Firefox 132 (HTTP/3 from 135), Safari on macOS 26. Below the threshold
the browser is `unprotected`. At or above it the result is `unknown`: a
version number is not an observation, and a policy, preference or flag may
turn the default off; pqcheck reads none of them. Brave, Chromium, Opera
and Vivaldi are listed with their version and `unknown`. To see what a
browser really negotiates, open https://pq.cloudflareresearch.com/ in it.

## `audit` for OpenSSL, files, VPN, disk and messaging

Each finding below without an automatic fix links its guide in
[docs/guides](docs/guides).

- `openssl.mlkem`: each `openssl` on PATH, run with `version`,
  `list -kem-algorithms` and `list -signature-algorithms`. `protected` when
  the list has a hybrid ML-KEM entry (`X25519MLKEM768`, `X448MLKEM1024`,
  `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`), `unprotected` when it was read
  without any ML-KEM entry, `unknown` when it lists pure ML-KEM only or
  could not be read (LibreSSL, macOS's `/usr/bin/openssl`, has no such
  list). It shows what the binary can do, not what a connection
  uses. [Guide](docs/guides/openssl.md).
- `files.age`: the age identities in the files SOPS and passage read by
  default (`SOPS_AGE_KEY_FILE`, `sops/age/keys.txt` in the user
  configuration directory, `~/.passage/identities` or
  `PASSAGE_IDENTITIES_FILE`), each read whole (up to 1 MiB) into memory and
  counted by line prefix without keeping any line text. Any X25519 identity (`AGE-SECRET-KEY-1`) is `unprotected`;
  `protected` needs every identity to be hybrid (`AGE-SECRET-KEY-PQ-1`)
  and every file readable; plugin identities, encrypted identity files
  and a default under an empty or relative home directory are `unknown`.
  `age` itself runs only with `--version`.
  [Guide](docs/guides/age.md).
- `files.gnupg`: the first `gpg` on PATH lists the public keys of
  `$GNUPGHOME` or `~/.gnupg` with options observed to write no file and
  start no agent (GnuPG 2.2, 2.4 and 2.5; on Windows only `--version`).
  A certificate counts as yours when `private-keys-v1.d` has a file named
  after any keygrip of any of its keys (followed through symlinks); every
  usable encryption key in it is then judged, with or without its own
  secret key file, since senders can still encrypt to it. A name there
  that is a link with no target also makes the certificate yours, but then
  the finding is never `protected`. No secret key and no user ID is read.
  Any usable own RSA, ElGamal, ECDH or X25519 encryption key is
  `unprotected`; `protected` needs every one to be an ML-KEM hybrid (GnuPG
  2.5 Kyber). Keys that may be kept by keyboxd (`use-keyboxd`, an
  unreadable `common.conf`, or `public-keys.d/pubring.db`), a `gpg` whose
  version line is not exactly `gpg (GnuPG) X.Y.Z`, and an empty or
  relative home directory are `unknown`. [Guide](docs/guides/gnupg.md).
- `vpn.wireguard`: the first `wg` on PATH, run only as `wg show` with
  `WG_HIDE_KEYS=always`, so keys print as `(hidden)`, and as
  `wg show interfaces`. Only interface names
  and, per interface, how many peers have a preshared key are kept; no key,
  address or endpoint. Any peer without a preshared key is `unprotected`;
  `protected` needs at least one peer and a preshared key on every peer.
  No `wg`, no interface, no right to read it (`wg show` needs root), or an
  interface `wg show interfaces` lists but `wg show` left out is
  `unknown`. `wg` is not run when the account can write to
  `/var/run/wireguard` or `/run/wireguard`, where it deletes stale sockets.
  [Guide](docs/guides/wireguard.md).
- `disk.filevault`, `disk.bitlocker`, `disk.luks`: whether the system
  volume is encrypted, from `/usr/bin/fdesetup status` (macOS),
  `manage-bde -status` for the system drive (Windows; needs an
  administrator, else `unknown`) or `/proc/self/mountinfo` and
  `/sys/class/block` (Linux, no program runs; a btrfs root counts only if
  every member device listed in `/sys/fs/btrfs/<uuid>/devices` is LUKS). Other volumes, the cipher,
  key storage and recovery escrow are not inspected. A device that a
  running `btrfs replace` is copying to was not observed.
  [Guide](docs/guides/disk.md).
- `messaging.imessage` (macOS) and `messaging.signal`: the macOS version
  and Signal Desktop's version, read from files (binary property lists
  through `plutil -extract … raw -o -`) or `dpkg-query` without starting
  either app. Never `protected`. iMessage below macOS 14.4, where
  PQ3 starts, is `unprotected`; everything else, Signal included, is
  `unknown`. [Guide](docs/guides/messaging.md).

Each program runs by absolute path (`openssl`, `age`, `gpg` and `wg`: found
on PATH; the others at a fixed path) with fixed arguments, a minimal environment, closed standard input, a 10 second timeout and a 1 MiB
output cap. Browser findings link [docs/guides/browsers.md](docs/guides/browsers.md).

## `verify tls`

```console
$ pqcheck verify tls pq.cloudflareresearch.com
connecting to pq.cloudflareresearch.com:443
[protected] TLS key exchange with pq.cloudflareresearch.com
  evidence: negotiated X25519MLKEM768 (0x11EC), TLS 1.3; certificate verified for pq.cloudflareresearch.com
  ...
```

The argument is `host[:port]`: an IP address (IPv6 with a port in
brackets, `[::1]:443`) or a DNS name of ASCII letters, digits, `-` and `.`
(a trailing dot is allowed). Anything else, such as `user@host`, a URL or an
internationalized name, is a usage error (exit 2) and nothing is contacted;
give an internationalized name in its `xn--` form.

It prints `connecting to host:port`, opens one TCP connection, runs one TLS
handshake with Go's `crypto/tls` and closes without sending application
data. The certificate is checked against your system's roots for the host
name you gave; there is no option to skip that. It offers the hybrids
`X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` and the
classical groups `x25519`, `secp256r1`, `secp384r1` and `secp521r1`.

- `protected`: TLS 1.3, a hybrid group, and a verified certificate.
- `unprotected`: the handshake completed with a classical group or with
  TLS 1.2, while pqcheck's own ClientHello (which it reads back) offered
  TLS 1.3 and every hybrid in its table.
- `unknown`: the certificate did not verify, the connection failed or was
  dropped, the group is not in pqcheck's table, or pqcheck's ClientHello
  lacked TLS 1.3 or a hybrid (it reads what it actually sent; under Go 1.26 a
  `GODEBUG=tlsmlkem=0` setting removes them).

What it proves and what it does not:

- It shows what this server and the network path to it negotiate with a
  client that offers hybrids. It says nothing about your browser or any other
  program on your machine: each uses its own TLS code and settings.
- It connects directly and ignores proxy settings.
- Some older servers and middleboxes may drop a large post-quantum
  ClientHello; a reset or timeout during the handshake says so.

## `verify ssh`

```console
$ pqcheck verify ssh github.com
reading the ssh configuration for github.com with /usr/bin/ssh -G (no connection)
connecting to github.com:22
[unprotected] SSH key exchange with github.com
  evidence: negotiated ecdh-sha2-nistp256; host key ssh-ed25519 SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU; host key not checked: github.com is not in known_hosts
  ...
```

How it works:

1. It runs `ssh -v -G <host>` with the first `ssh` on PATH, or the one given
   with `--ssh`, to read the key exchange order, host name, port, host key
   algorithms and known_hosts files. This opens no connection. Without an
   `ssh` client the result is `unknown` and nothing is contacted. The same
   scan as `audit` runs first (see below), and the same file check after:
   when a file ssh read was not scanned and cannot be, the result is
   `unknown` and nothing is contacted. The order itself is ssh's own answer
   for this host.
2. It prints `connecting to host:port` and makes one connection. It offers
   your order minus the algorithms it cannot run, in the same order. The
   server picks the first offered algorithm it also lists (RFC 4253 §7.1);
   pqcheck reads both lists from the plaintext key exchange messages.
3. It stops as soon as the exchange has finished and the server's host key
   signature has verified. That is before user authentication: pqcheck sends
   no user name, key, password or agent request and reads none from your
   machine. It identifies itself as `SSH-2.0-pqcheck`.

The verdict:

- Call the negotiated algorithm X, and the algorithms that come before X in
  your order but that pqcheck could not offer P.
- `protected` needs all three: X is a hybrid, P is empty, and the server's
  host key matches your known_hosts (read only; `HostKeyAlias` honoured).
- A classical X with an empty P is `unprotected`. So is a classical X when
  every name in P is classical too.
- Anything else is `unknown`: P holds a hybrid or an unlisted name, the host
  key is not in known_hosts, known_hosts records a different key of the same
  type or marks it revoked (a warning is printed), no algorithm is shared, or
  the connection fails.

Limits:

- Handshakes use `golang.org/x/crypto/ssh`, which cannot run
  `sntrup761x25519-sha512`, `mlkem768nistp256-sha256` or
  `mlkem1024nistp384-sha384` (see [docs/FACTS.md](docs/FACTS.md)). When one
  of them comes before the negotiated algorithm, confirm with `ssh -v`.
- A server may answer differently depending on the client version string;
  pqcheck's is `SSH-2.0-pqcheck`, not OpenSSH's.
- Host key rules pqcheck applies: known_hosts (read only), `@cert-authority`,
  `@revoked`, `HostKeyAlias`, `RequiredRSASize` and `CASignatureAlgorithms`.
  With `RevokedHostKeys` set, a hybrid result is `unknown`, because pqcheck
  does not read that file. Rules it does not apply: `CheckHostIP`,
  `KnownHostsCommand`, `VerifyHostKeyDNS`.
- It connects directly to the host name and port from `ssh -G`, even when your
  config sets `ProxyJump` or `ProxyCommand`; the result then covers the target
  server only.
- A server that presents a host certificate counts as known only when your
  known_hosts has an `@cert-authority` line for this host naming the CA that
  signed it (golang.org/x/crypto checks the signature, principal and validity
  period). Without such a line the identity is not checked and a hybrid result
  stays `unknown`.
- known_hosts is read with golang.org/x/crypto's `knownhosts`, which skips
  lines it cannot parse. A skipped line (for example an `@revoked` entry in a
  form it does not read) plays no part in the check. A file with no line it
  can parse is unreadable, the identity is not checked and a hybrid result is
  `unknown`.
- OpenSSH 9.0 to 9.9 put sntrup761 first by default
  (`sntrup761x25519-sha512@openssh.com`, from 9.9 also `sntrup761x25519-sha512`). pqcheck
  cannot run it, so `verify ssh` gives `unknown` with those clients. Check
  with `ssh -v <host> 2>&1 | grep 'kex: algorithm'`.

## `fix`

`fix` changes one thing: the user SSH config of each ssh client it finds,
so that the hybrid key exchanges come first for hosts without settings of
their own. That is exactly what `audit` measures. Browsers and every other
item have no automatic fix; `fix` says so.

What it writes, and where:

- The file is the user config the client reports reading with
  `ssh -v -G` (`<home>/.ssh/config`). When there is none yet, the home is
  the one the client reports in `ssh -F none -G` (its `userknownhostsfile`,
  `~/.ssh/known_hosts` expanded by ssh itself), or the account database.
  A target under a system config directory (`/etc/ssh`,
  `%ProgramData%\ssh`, Git for Windows' `etc\ssh`) is refused; see the
  checks below for what that covers and what it does not.
- If pqcheck cannot tell the user config of any found client (for example
  `ssh -G` fails for it), `fix` changes no file, with or without `--ssh`:
  that client may read one of them. It names the client and, when every
  client lists one, prints the line to add by hand.
- The line names only hybrids from pqcheck's table that `ssh -Q kex` of
  *every* found client reading that file lists. OpenSSH stops reading a
  config that names an algorithm it does not know, even in a block that
  does not apply, so one old client sharing the file (for example Windows'
  own OpenSSH 9.5 next to Git's ssh) means no line at all; `fix` says
  which client lacks one. An ssh program pqcheck did not find that reads
  the same file must know these names too.
- Their order: first those in the built-in default of the first client
  that is not yet protected, in that order (`ssh -F none -o
  CanonicalizeHostname=no -G pqcheck.invalid`, which reads no config file
  and opens no connection), then the rest in the order of pqcheck's table
  (`internal/sshcheck/algos.go`). The order `ssh -Q kex` lists names in is
  not a preference and is not used. When `-F none -G` fails or prints no
  `kexalgorithms` line, the table order alone is used and the plan says so.
- The smallest edit: if a `KexAlgorithms` line already sets the default
  (before any `Host` or `Match` line, or in a `Host *` block), its value
  gets the hybrids in front of its own names, its `^` kept; otherwise one
  line is added at the end (in a trailing `Host *` block, or a new one).
  Named `Host` blocks and their lines stay where they are. A value written
  with `+` or `-`, a quoted keyword, or a pattern in the list is not
  edited; `fix` prints the line to add by hand. Every other byte is kept:
  CRLF or LF line endings, a missing final newline, a byte order mark.
- A new `.ssh` is created 0700 and a new config 0600. An existing file
  keeps its permission bits; see below for what else it keeps.

`fix --apply`:

1. Refuses, printing the diff and the reason, when `.ssh` or `config` is a
   symlink, a junction or another special file, is not owned by you
   (POSIX only), is outside the home the account and the clients use, or
   resolves under a system config directory of a found client. On Windows
   it also refuses a home that is not your profile and is, or is under,
   the Windows directory, `ProgramData`, `Program Files` or
   `Program Files (x86)` (from the environment and the registry); any other
   home that is not your profile is allowed, and the plan says where it
   comes from. A home whose form pqcheck cannot place (a device or volume
   path such as `\\?\Volume{…}\` or `\\?\GLOBALROOT\`, a drive-relative `C:x`
   or a path without a drive) is refused when it is not your profile.
   Windows names are compared without their `\\?\`, `\\.\` or `\??\` prefix
   and without the trailing dots and spaces Windows drops, both as the
   client reports the home and as Go's `filepath.EvalSymlinks` resolves it;
   that resolution gives long names, so `C:\PROGRA~1` counts as
   `C:\Program Files`. A symlinked dotfiles setup is therefore not edited.
2. Copies the file to `.ssh/pqcheck-backup/config.<UTC time>.bak` with the
   same permission bits, and writes an undo record beside it, with the
   SHA-256 digest of the original and of what it writes. An existing
   `pqcheck-backup` must be a plain directory and, on POSIX, yours and not
   writable by group or others. If a file with this run's backup or record
   name exists already, `fix` writes nothing and leaves that file alone.
3. Reads the file again right before it replaces it: if it is no longer
   the file pqcheck read (the same file, not a hard link or symlink to
   another one with the same bytes) with the content pqcheck read, it
   writes nothing, removes the backup and the record, and exits 1
   ("changed after pqcheck read it"). pqcheck takes the file's identity
   from an open handle when it reads the file: on Windows Go's `os.Lstat`
   keeps only the path, and comparing it later would look at whatever is
   there then. A new file is created with a hard link that fails when the
   name exists ("appeared"). This narrows the window for a concurrent edit; it
   does not close it: an edit between that last read and the write is lost.
   - POSIX: the new content goes to a temporary file in `.ssh`, then a
     rename, so an interrupted write leaves the old file whole. The result
     is a new file: extended attributes, a POSIX ACL and other hard links
     of the old file are not carried over.
   - Windows: an existing file is rewritten in place (truncated and written
     through one handle), so it keeps its ACL and owner, but the write is
     not atomic. If it fails part way pqcheck writes the old bytes back
     and reads them back; it exits 1 only when they read back the same.
     If putting them back fails, or closing the file after a full write
     fails, it exits 3 and names the backup and the record, which stay.
   A temporary file pqcheck cannot remove is named in a `note` line.
4. Asks every client that reads the file: it must report reading exactly
   that file, its audit must be `protected`, and every named host in the
   file whose order differed from the default must keep its order. If one
   check fails, the old file is put back (or the new one and a `.ssh`
   `fix` created are removed), the line to add by hand is printed, and the
   exit code is 1. The client decides, not pqcheck's reading of the file.
   If the file changed while the clients were asked, it is left as it is
   with the backup and the record, `fix` prints a `CHECK` line naming the
   backup (the line pqcheck wrote may still be in the file), and exits 3.

`fix --undo` finds the user config without letting ssh read it (the
account's home and each client's `ssh -F none -G` home), so a config ssh
now refuses can still be undone. A client that reports no home gets a
`note` line. With `--ssh <path>` it looks only in the home that client
reports; if that client reports none, it restores nothing and exits 1 with
the reason (run `fix --undo` without `--ssh`). Before it reads an undo
record it checks that `.ssh` is a plain directory (yours on POSIX), that
the home resolves and is not a Windows system directory, and that
`pqcheck-backup` passes the rule of step 2; the system ssh directories of
step 1 are not checked on undo. A backup directory it cannot list is an
error (exit 1), not "no backup". It restores only the file it checked: the
record's target must name that same file. A target with a `..` element is
compared by the file the system opens for it: POSIX resolves `..` after
any symlink before it, so `<home>/work/../.ssh/config` with `work` a link
is another file and the record is refused; Windows removes `..` and the
element before it as text, so there it is `<home>\.ssh\config`. It
restores the latest backup's content byte for byte and its permission
bits, and removes the backup. It does not restore an ACL, owner or
extended attribute: on POSIX the file `--apply` wrote is a new file and
had already lost them; on Windows the file is written in place both ways
and keeps its ACL; a file `--apply` created is removed, with a `.ssh` it
created when that is empty. A file that changed since `--apply` wrote it,
or that was replaced by another file since `--undo` read it, is left
alone; `fix --undo` names the backup instead and exits 1. The file's
identity is taken when `--undo` (or the rollback of step 4) reads it, not
when `--apply` wrote it: a file swapped in between with the bytes pqcheck
wrote is not told apart.
So does an undo record or backup pqcheck does not accept: another record
version, a backup name other than the record's own `config.<time>.bak`, a
backup that is a symlink, is not yours (POSIX) or does not have the
recorded digest, or a mode with more than permission bits or, for a file
that existed, without the owner's read bit (`--apply` refuses to write such
a record). Without a backup it exits 1. Run it again to undo an earlier
`--apply`.

Windows limits: pqcheck reads no ACL, so ownership of `.ssh`, `config`,
`pqcheck-backup` and the backup is not checked there; the write is not
atomic; and a `Match exec` in a file Windows' own OpenSSH reads but the
scan missed may run once (see "How pqcheck runs your ssh").

`--ssh <path>` limits `fix` to the file that client reads; other found
clients that read the same file still count.

What it does not prove: the Windows partial-write paths (write back, read
back, close) are tested with injected failures on every system, not with a
failing disk. That a hard link swapped in before the replacement is seen on
Windows is shown by the Windows CI job only; on POSIX `os.Lstat` already
gives the inode. The result covers the clients pqcheck found and
hosts without settings of their own; `verify ssh <host>` shows what a
server negotiates. `fix` opens no network connection.

## How pqcheck runs your ssh

`ssh -G` would run the command of a `Match exec` line. pqcheck scans your ssh
config files (with `Include`) for `Match ... exec` first and, if it finds one,
reports `unknown` without running `ssh -G`. It also runs ssh with `SHELL`
pointing at a file that does not exist, so OpenSSH refuses a `Match exec` the
scan missed. Windows' own OpenSSH ignores `SHELL` (it uses `system()`); there
the scan is the only guard.

The scan reads only the forms it understands. A `Match` line containing
`exec` anywhere, and any `Include` line outside a plain form, give `unknown`.

Which files it scans before ssh runs: the user config in the account's home
directory as the account database records it (`getpwuid` on macOS and
Linux, the registry's profile path on Windows). POSIX OpenSSH and
Win32-OpenSSH read `~/.ssh/config` there, whatever `$HOME` says. Git for
Windows' ssh takes its home from `$HOME` when it is set (its
`nsswitch.conf` says `db_home: env …`), as seen on the CI runner only.
Then `/etc/ssh/ssh_config` (`%ProgramData%\ssh\ssh_config` on Windows) and
`<prefix>/etc/ssh/ssh_config` for a client at `<prefix>/bin/ssh`, with
every `Include`. An `Include` that starts with `~/` is expanded with
`$HOME`, as OpenSSH's glob does.

A client may read a file this list misses, for example one built with
another `--sysconfdir`. ssh's `-v` log names it; pqcheck scans it then and
decides from a second `ssh -v -G` run. Until then only the `SHELL` guard
stands between a `Match exec` in that file and its command, and on Windows'
own OpenSSH that guard does not hold: such a command may already have run
once when pqcheck reports `unknown`.

pqcheck also keeps a SHA-256 digest of every file it scanned and reads them
again after `ssh -v -G`: a file that changed or was replaced in between
gives `unknown`. This narrows the window; it does not close it. A file
changed and changed back during the run, or a file ssh read that it does
not log, is not detected.

## What pqcheck is not

pqcheck implements no cryptography. It inspects and configures the tools
already on your machine. A `protected` result covers the item checked and
nothing else.

## License

Apache-2.0. See [LICENSE](LICENSE).
