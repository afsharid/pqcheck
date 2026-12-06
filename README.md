# pqcheck

Check whether your computer is protected against "harvest now, decrypt later",
fix what can be fixed safely, and verify the result with a real handshake.

Status: early. The SSH, browser, OpenSSL, age, GnuPG, WireGuard, disk and messaging audits, `fix`
for SSH, `verify ssh` and `verify tls` work; other items follow
[docs/PLAN.md](docs/PLAN.md).

## Install

Each release holds six binaries (macOS, Linux and Windows, each for amd64
and arm64), the two install scripts, a `SHA256SUMS` file that lists the
SHA-256 of all eight, and its signature `SHA256SUMS.sig`.

On macOS and Linux:

```sh
curl --proto '=https' --tlsv1.2 -sSfL https://github.com/afsharid/pqcheck/releases/latest/download/install.sh | sh
```

Or on macOS and Linux with Homebrew:

```sh
brew install afsharid/pqcheck/pqcheck
```

On Windows, in PowerShell:

```powershell
irm https://github.com/afsharid/pqcheck/releases/latest/download/install.ps1 | iex
```

The scripts print each URL they request before they fetch it. A redirect
they follow is not printed; it must stay on https, or on 127.0.0.1 or
localhost when the base URL is a local http test server. They install
nothing unless the binary's SHA-256 matches its line in `SHA256SUMS`. They use no
administrator rights and change no PATH and no shell startup file; when the
install directory is not on PATH they print the command that adds it.
Three environment variables change what they do:

| Variable | Default |
|---|---|
| `PQCHECK_VERSION` | `latest`; or a tag such as `v0.1.0` |
| `PQCHECK_INSTALL_DIR` | `~/.local/bin` on macOS and Linux, `%LOCALAPPDATA%\Programs\pqcheck` on Windows |
| `PQCHECK_BASE_URL` | `https://github.com/afsharid/pqcheck/releases`; http is accepted only for 127.0.0.1 and localhost |

Then run `pqcheck version` and `pqcheck audit`.

### Check the signature yourself

The install scripts check the SHA-256 only. To check that `SHA256SUMS`
was signed by the pqcheck release key, download the files and the
`release/allowed_signers` file of the same tag, then let `ssh-keygen`
(OpenSSH 8.1 or later) check the signature and the checksum. For release
`v0.1.0` on Linux on amd64:

```sh
curl --proto '=https' -sSfLO https://github.com/afsharid/pqcheck/releases/download/v0.1.0/SHA256SUMS
curl --proto '=https' -sSfLO https://github.com/afsharid/pqcheck/releases/download/v0.1.0/SHA256SUMS.sig
curl --proto '=https' -sSfLO https://github.com/afsharid/pqcheck/releases/download/v0.1.0/pqcheck_linux_amd64
curl --proto '=https' -sSfL -o allowed_signers https://raw.githubusercontent.com/afsharid/pqcheck/v0.1.0/release/allowed_signers
ssh-keygen -Y verify -f allowed_signers -I pqcheck-release -n pqcheck-release -s SHA256SUMS.sig < SHA256SUMS
grep ' pqcheck_linux_amd64$' SHA256SUMS | sha256sum -c
```

`ssh-keygen` prints `Good "pqcheck-release" signature for pqcheck-release
with ED25519 key SHA256:ysIwykapdfm0d9/e3PYnEZQitlsEflUIALTW8CRpnA8`, and
`sha256sum` prints `pqcheck_linux_amd64: OK`. The fingerprint
`SHA256:ysIwykapdfm0d9/e3PYnEZQitlsEflUIALTW8CRpnA8` is that of the
pqcheck release key; any other fingerprint means a different key. macOS has no `sha256sum`; there, use
`shasum -a 256 -c` in its place, with a `pqcheck_darwin_*` binary.

On Windows, after downloading the same files with `pqcheck_windows_amd64.exe`
in place of the Linux binary, run this in PowerShell; PowerShell reserves
`<` and has no input redirection, so `cmd` does it:

```powershell
cmd /c "C:\Windows\System32\OpenSSH\ssh-keygen.exe -Y verify -f allowed_signers -I pqcheck-release -n pqcheck-release -s SHA256SUMS.sig < SHA256SUMS"
Get-FileHash pqcheck_windows_amd64.exe -Algorithm SHA256
Select-String ' pqcheck_windows_amd64.exe$' SHA256SUMS
```

The two hashes must be equal (`Get-FileHash` prints upper case).

### Check the install script before running it

`SHA256SUMS` lists the install scripts too, so a script can be checked
before it runs instead of being piped into a shell. On macOS and Linux,
with `SHA256SUMS`, `SHA256SUMS.sig` and `allowed_signers` downloaded as
above:

```sh
curl --proto '=https' -sSfLO https://github.com/afsharid/pqcheck/releases/download/v0.1.0/install.sh
ssh-keygen -Y verify -f allowed_signers -I pqcheck-release -n pqcheck-release -s SHA256SUMS.sig < SHA256SUMS
grep ' install.sh$' SHA256SUMS | sha256sum -c
PQCHECK_VERSION=v0.1.0 sh install.sh
```

On macOS use `shasum -a 256 -c` in place of `sha256sum -c`. On Windows,
in PowerShell, after the same `ssh-keygen` check through `cmd`:

```powershell
Invoke-WebRequest -UseBasicParsing -OutFile install.ps1 https://github.com/afsharid/pqcheck/releases/download/v0.1.0/install.ps1
Get-FileHash install.ps1 -Algorithm SHA256
Select-String ' install.ps1$' SHA256SUMS
$env:PQCHECK_VERSION = 'v0.1.0'; Get-Content -Raw install.ps1 | Invoke-Expression
```

The two hashes must be equal, and `ssh-keygen` must name the key
`SHA256:ysIwykapdfm0d9/e3PYnEZQitlsEflUIALTW8CRpnA8`.

A binary downloaded with a web browser can be marked as coming from the
internet (the quarantine attribute on macOS, the Mark of the Web on
Windows), and the system may warn about it or refuse to run it: pqcheck
binaries are not notarized by Apple nor signed with a Windows code-signing
certificate. On the macOS this was tried on, a file fetched with `curl`, as
`install.sh` does, carried no quarantine attribute. Whether a copy made by
`install.ps1` carries the Mark of the Web is not checked yet (see
[docs/FACTS.md](docs/FACTS.md)).

## Build

```bash
make check
./bin/pqcheck audit
```

## Usage

| Command | What it does |
|---|---|
| `pqcheck audit [--json]` | Read-only. Reports each item as `protected`, `capable`, `unprotected` or `unknown` (see "Statuses"). Writes no file, opens no connection. |
| `pqcheck verify ssh [--json] [--ssh <path>] <host>` | Runs one real SSH key exchange with one host and reports what was negotiated. |
| `pqcheck verify tls [--json] <host[:port]>` | Runs one real TLS handshake with one server (port 443 by default) and reports the negotiated key exchange group. |
| `pqcheck fix [--apply \| --undo] [--ssh <path>]` | Prints the SSH config change as a unified diff and writes nothing. `--apply` backs up, writes, and audits again; `--undo` restores the latest backup's content and permission bits. See "`fix`". |
| `pqcheck version` | Prints the version, the Go release it was built with, and the system and architecture, such as `pqcheck v0.1.0 (go1.27.4 linux/amd64)`. Writes no file, opens no connection. |

Exit codes of `audit` and `verify`:

| Code | Meaning |
|---|---|
| 0 | no item `unprotected` and no counted item `unknown` |
| 1 | some item `unprotected`; 1 outranks 4 |
| 4 | no item `unprotected`, but some counted item `unknown`; also when there is no item at all, since nothing was observed |
| 2 | usage error, or output that could not be written |

An item `audit` observed as not installed is `unknown` and absent, and is
not counted (see "Statuses"). `fix` has its own:

| Code | Meaning |
|---|---|
| 0 | done, or nothing to change |
| 1 | some config not changed, refused or rolled back (or no backup or no usable undo record to undo); also `fix --apply` interrupted by a signal and its write rolled back |
| 2 | usage error, or output that could not be written |
| 3 | a file operation failed part way (the message names the file); also an interrupted `fix --apply` whose rollback failed |

Output that could not be written turns `fix`'s 0 into 2; 1 and 3 stay, as
they say more. A closed standard output (a pipe whose reader quit, as in
`pqcheck audit | head -1`) is such output: every command reports it with
exit 2 (or `fix`'s 1 or 3) instead of being ended by `SIGPIPE`, and
`fix --apply` still finishes its rollback first. `pqcheck help`, `-h`,
`-help` or `--help` anywhere before `--`, and `help` right after a command
(`pqcheck verify help`) print the usage and exit 0, or 2 when it could not
be written. Anywhere else `help` is an argument: `pqcheck verify ssh help`
and `pqcheck verify tls help` contact a host named `help`.

## Statuses

Every finding has one of four statuses, and each rests on an observed
value, printed as its evidence:

- `protected`: pqcheck observed post-quantum protection in use: a hybrid
  exchange negotiated in a real handshake (`verify`), a key whose header
  is hybrid with no classical key beside it (age, GnuPG), or a state that
  leaves no classical-only path (a WireGuard preshared key on every peer,
  a fully encrypted disk).
- `capable`: pqcheck observed that the software can use post-quantum
  protection, or is set to offer it, but observed no use of it. An ssh
  client whose first key exchange preference is a hybrid is `capable`: a
  server may still choose a classical exchange. `pqcheck verify ssh <host>`
  shows what one host really negotiates.
- `unprotected`: pqcheck observed classical-only protection.
- `unknown`: pqcheck could not observe either. A missing tool, a failed
  command or output it could not read all give `unknown`.

A version number alone never gives `protected` or `capable`.

An `unknown` item that `audit` positively observed as not installed is
also absent: `"absent": true` in `--json`, and in text an
`absent:   not installed; not counted in the exit code` line under the
`[unknown]` line. Absent needs that observation: a program or file that is
there but could not be read, a place that was not looked in, or a `PATH`
with a relative entry stays a counted `unknown`. Each check below says when
it sets absent; the disk checks, the browser check and `verify` never do.

`--json` prints an array with one object per finding: `id`, `title`,
`status`, `evidence` (always present, empty when nothing was observed) and,
when set, `version`, `client`, `detail`, `fix`, `host_identity`,
`named_hosts` and `absent`.

Text output shows control characters (C0, DEL, C1), the bidirectional
controls (U+061C, U+200E, U+200F, U+202A to U+202E, U+2066 to U+2069), the
line and paragraph separators U+2028 and U+2029, the invisible format
characters U+200B, U+2060, U+FEFF, U+180E, U+FFF9 to U+FFFB and U+E0000 to
U+E007F (ZWNJ and ZWJ stay), and bytes that are not UTF-8 as visible escapes
such as `\x1b`, `\n`, `\u202e` and `\U000e0041`, in every field.
A certificate name or a server's algorithm list therefore cannot move the
cursor, recolour the terminal or start a line of its own. `fix`,
`--apply` and `--undo` show paths, environment values, what ssh reports
and error messages the same way, the path in the diff header included,
and the diff's lines too, a TAB excepted (the file pqcheck writes keeps
its own bytes). `--json` is
unchanged: Go's encoder escapes characters below U+0020 and U+2028 and
U+2029 and replaces bytes that are not UTF-8 with U+FFFD; DEL, C1 and the
bidirectional controls stay as they are inside JSON strings, for the
program that reads them to handle.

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
  `OpenSSH_…` before). pqcheck gives `capable` or `unprotected` only when it has
  scanned each of those files (compared as files, so a symlink such as
  macOS's `/etc/ssh/crypto.conf` counts as its target). A logged file it had
  not scanned is scanned then; one it cannot open, a path ssh cut to 200
  bytes, a log without ssh's `OpenSSH_…` release line, or a user config
  pqcheck found but ssh did not read gives `unknown`, naming the file.
- A hybrid first preference is `capable`, a classical one `unprotected`, a
  name outside pqcheck's table `unknown`. `audit` never gives `protected`
  for SSH: a preference is not a negotiated exchange.
- A `capable` or `unprotected` default is then checked against the named
  hosts of the user config the client read: every literal `Host` pattern,
  negated one (`!ad`) and `host` or `originalhost` `Match` argument, up
  to 32 names (negated ones first), each resolved with `ssh -G <name>` —
  nothing else runs. A named host that stayed classical is reported with
  its first preference and the reason (a setting of its own, or the same
  classical order as the default), one `host <name>: <first> (<reason>)`
  line each in text output followed by a `named hosts:` count line; in
  `--json` a `named_hosts` object carries `checked`, `hybrid`,
  `stayed_classical`, `classical` (each with `host`, `first_preference`,
  `reason`), the `unchecked_includes`, `unchecked_wildcards` and
  `unchecked_past_limit` counts, `limit` and `summary`. `Include` files,
  wildcard patterns and names past the limit are counted, not checked;
  the system configs are not read for named hosts at all — `summary`
  names every category not covered. A file pqcheck's line rules
  refuse, a host `ssh -G` cannot
  answer or a first preference outside pqcheck's table gives
  `checked: false` and `not_checked` — never a count the check did not
  run — and the JSON then holds only `checked`, `not_checked` and
  `summary`. A `capable` detail narrows to say how many named hosts
  stayed classical, that they could not be checked, or that some
  entries were not checked.
- With no ssh client found there is one `unknown` finding. It is absent
  when `PATH` is set, every entry is an absolute directory with no `ssh`
  in it, and no usual place has one (on Windows `SystemRoot` and
  `ProgramFiles` must be set, or those places are not known).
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
and Vivaldi are listed with their version and `unknown`. A browser is
never `protected` or `capable`. With no browser found there is one
`browser.none` finding, `unknown`. It is never absent, on any system: a
browser outside the known places (and Safari on macOS) is not ruled out,
so it counts toward the exit code. To see what a browser really negotiates, open https://pq.cloudflareresearch.com/ in it.

## `audit` for OpenSSL, files, VPN, disk and messaging

Each finding below without an automatic fix links its guide in
[docs/guides](docs/guides).

- `openssl.mlkem`: each `openssl` on PATH, run with `version`,
  `list -kem-algorithms` and `list -signature-algorithms`. `capable` when
  the list has a hybrid ML-KEM entry (`X25519MLKEM768`, `X448MLKEM1024`,
  `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`), `unprotected` when it was read
  without any ML-KEM entry, `unknown` when it lists pure ML-KEM only or
  could not be read (LibreSSL, macOS's `/usr/bin/openssl`, has no such
  list). It shows what the binary can do, not what a connection
  uses, so it is never `protected`. No `openssl` on `PATH` is absent when
  every `PATH` entry is absolute and none has a file of that name.
  [Guide](docs/guides/openssl.md).
- `files.age`: the age identities in the files SOPS and passage read by
  default (`SOPS_AGE_KEY_FILE`, `sops/age/keys.txt` in the user
  configuration directory, `~/.passage/identities` or
  `PASSAGE_IDENTITIES_FILE`), each read whole (up to 1 MiB) into memory and
  counted by line prefix without keeping any line text. Any X25519 identity (`AGE-SECRET-KEY-1`) is `unprotected`;
  `protected` needs every identity to be hybrid (`AGE-SECRET-KEY-PQ-1`)
  and every file readable; plugin identities, encrypted identity files
  and a default under an empty or relative home directory are `unknown`.
  SOPS and passage can also take keys from places pqcheck does not read:
  a non-empty `SOPS_AGE_KEY`, `SOPS_AGE_KEY_CMD`,
  `SOPS_AGE_SSH_PRIVATE_KEY_FILE`, `SOPS_AGE_SSH_PRIVATE_KEY_CMD`,
  `PASSAGE_AGE`, `PASSAGE_RECIPIENTS_FILE` or `PASSAGE_RECIPIENTS` rules out
  `protected` (only whether each is empty is looked at; no value is read or
  printed), and so does a `.age-recipients` at the passage store root
  (`PASSAGE_DIR` or `~/.passage/store`, only checked for existence) or a
  store root that cannot be determined. A `.age-recipients` in a
  subdirectory of the store is not looked for, nor are the SSH keys SOPS
  also tries (`~/.ssh/id_ed25519`, `~/.ssh/id_rsa`, since SOPS 3.10.0).
  `age` itself runs only with `--version`. Absent when no `PATH` entry
  has an `age` (every entry absolute) and every location was resolved and
  has no file (its variable unset with no default, or the file does not
  exist).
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
  relative home directory are `unknown`. No `gpg` is absent when every
  `PATH` entry is absolute, none has a `gpg` or a `gpg2`, and the GnuPG
  home does not exist: `$GNUPGHOME` when set, else `~/.gnupg`, on Windows
  `%APPDATA%\gnupg` with no `HomeDir` registry value under
  `Software\GNU\GnuPG` (current user, local machine, and its 32-bit view).
  Only the home itself is looked at. A home that cannot be resolved or
  looked at stays counted. [Guide](docs/guides/gnupg.md).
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
  No `wg` is absent when every `PATH` entry is absolute and none has one,
  and the app that brings no `wg` to `PATH` is not there either
  (`/Applications/WireGuard.app` on macOS, `%ProgramFiles%\WireGuard` on
  Windows). On Linux it also needs `/etc/wireguard`, `/run/wireguard` and
  `/var/run/wireguard` not to exist (looked at, never listed or read) and
  no interface in `/sys/class/net` whose `uevent` has
  `DEVTYPE=wireguard`; a place that cannot be read stays counted. On any
  other system the finding is never absent.
  [Guide](docs/guides/wireguard.md).
- `disk.filevault`, `disk.bitlocker`, `disk.luks`: whether the system
  volume is encrypted, from `/usr/bin/fdesetup status` (macOS),
  `manage-bde -status` for the system drive (Windows; needs an
  administrator, else `unknown`; run only from the `SystemRoot` the
  registry names, so a registry that cannot be read is `unknown`) or `/proc/self/mountinfo` and
  `/sys/class/block` (Linux, no program runs; a btrfs root counts only if
  every member device listed in `/sys/fs/btrfs/<uuid>/devices` is LUKS). Other volumes, the cipher,
  key storage and recovery escrow are not inspected. A device that a
  running `btrfs replace` is copying to was not observed. Never absent: a
  missing tool says nothing about the disk. [Guide](docs/guides/disk.md).
- `messaging.imessage` (macOS) and `messaging.signal`: the macOS version
  and Signal Desktop's version, read from files (binary property lists
  through `plutil -extract … raw -o -`) or `dpkg-query` without starting
  either app. Never `protected` or `capable`. iMessage below macOS 14.4, where
  PQ3 starts, is `unprotected`; everything else, Signal included, is
  `unknown`. iMessage is absent when `/System/Applications/Messages.app`
  does not exist; Signal when every place was looked in and has nothing
  (no `dpkg-query`, or one that exits 1 for the package; no snap; no
  Flatpak; an absolute home; on Linux also no `signal-desktop` in any
  `PATH` entry, every entry absolute). [Guide](docs/guides/messaging.md).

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
reading the ssh configuration for github.com with /usr/bin/ssh -G (no SSH connection)
connecting to github.com:22
[unprotected] SSH key exchange with github.com
  evidence: negotiated ecdh-sha2-nistp256; connected to 140.82.121.4:22
  client:   /usr/bin/ssh
  version:  OpenSSH_9.9p2, LibreSSL 3.3.6
  detail:   your client's order negotiates a classical exchange with this server; the host name was resolved with pqcheck's resolver; ssh may reach another address; one connection, no authentication was attempted
  identity: not checked; pqcheck reads no known_hosts file and checks no host key authenticity
```

How it works:

1. It runs `ssh -v -G <host>` with the first `ssh` on PATH, or the one given
   with `--ssh`, to read the key exchange order, host name, port and host
   key algorithms. This opens no SSH connection (OpenSSH may perform DNS
   lookups if CanonicalizeHostname is enabled). Without an
   `ssh` client the result is `unknown` and nothing is contacted. The same
   scan as `audit` runs first (see below), and the same file check after:
   when a file ssh read was not scanned and cannot be, the result is
   `unknown` and nothing is contacted. The order itself is ssh's own answer
   for this host.
2. It prints `connecting to host:port` and makes one connection. The
   evidence names the address the connection went to, `connected to
   ip:port`; when the host name `ssh -G` printed is not an IP address, the
   detail notes that pqcheck's own resolver chose it and that ssh may
   reach another. It offers
   your order minus the algorithms it cannot run, in the same order, and
   likewise the names of your `HostKeyAlgorithms` it can run, in the order
   you list them. When either list has nothing left,
   the result is `unknown` and nothing is contacted. The
   server picks the first offered algorithm it also lists (RFC 4253 §7.1);
   pqcheck reads both lists from the plaintext key exchange messages.
3. It stops inside the host key callback, right after x/crypto verified
   the server's signature over the exchange hash and before `NEWKEYS` and
   user authentication: whether the offered key belongs to the server you
   meant (your known_hosts, a CA, `RevokedHostKeys`) is never checked, and
   pqcheck sends
   no user name, key, password or agent request and reads none from your
   machine. It identifies itself as `SSH-2.0-pqcheck`.

The verdict:

- Call the negotiated algorithm X, and the algorithms that come before X in
  your order but that pqcheck could not offer P.
- `protected` needs both: X is a hybrid and P is empty.
- A classical X with an empty P is `unprotected`. So is a classical X when
  every name in P is classical too.
- Anything else is `unknown`: P holds a hybrid or an unlisted name, no
  algorithm is shared, or the connection fails.
- Every finding carries an `identity` line (`host_identity` in JSON):
  pqcheck reads no known_hosts file, runs no `KnownHostsCommand`, honours
  no `HostKeyAlias` and checks no host key authenticity or certificate, so
  the result makes no claim about the server's identity.

Limits:

- Handshakes use `golang.org/x/crypto/ssh`, which cannot run
  `sntrup761x25519-sha512`, `mlkem768nistp256-sha256` or
  `mlkem1024nistp384-sha384` (see [docs/FACTS.md](docs/FACTS.md)). When one
  of them comes before the negotiated algorithm, confirm with `ssh -v`.
- A server may answer differently depending on the client version string;
  pqcheck's is `SSH-2.0-pqcheck`, not OpenSSH's.
- The check covers the key exchange only. Nothing in the result says the
  server is the one you meant: pqcheck reads no known_hosts file, runs no
  `KnownHostsCommand`, applies no `HostKeyAlias`, `RevokedHostKeys`,
  `CheckHostIP`, `RequiredRSASize`, `CASignatureAlgorithms` or
  `VerifyHostKeyDNS`, and checks no host key authenticity or host
  certificate. A
  `protected` result says the key exchange that completed is hybrid —
  nothing more. Use `ssh -v` for the host key check.
- It is `unknown` before any connection when the config sets `ProxyJump`
  or `ProxyCommand` (ssh would route the connection through a command or
  host pqcheck cannot run), `BindAddress` or `BindInterface` (ssh would
  connect from another local address), or when the host name or port
  `ssh -G` prints is not one pqcheck would dial itself: an empty name or
  port, a name over 253 bytes or holding white space, a control,
  invisible or non-ASCII character or a bracket, or a port that is not a
  decimal 1–65535 without a leading zero. The name must also be a
  canonical dotted IPv4 address, a bare IPv6 address (a zone of
  `[A-Za-z0-9._-]` stays) or an ASCII DNS name of 1–63-byte labels of
  `[A-Za-z0-9_-]` that do not start or end with `-`, at most one trailing
  dot, and a last label that is not all digits and does not start with
  `0x` — so `0177.0.0.1`, `127.1`, `2130706433`, `0x7f000001` and
  `127.0.0.1.` are refused, the inet_aton forms OpenSSH reads as an IPv4
  address while Go's dialer would ask DNS (RFC 3986 §3.2.2).
  `GSSAPIKeyExchange yes` makes a
  hybrid result `unknown` too, because ssh may then run a classical
  `gss-*` exchange pqcheck does not see; a classical result stays
  `unprotected`. A set `ControlPath` (any value but `none`) makes a
  hybrid result `unknown` as well: with a ControlMaster session open
  ssh reuses that connection and runs no new key exchange — close it
  with `ssh -O exit <host>` and verify again. pqcheck never opens or
  stats the path itself.
- It offers the names of `HostKeyAlgorithms` that x/crypto can run, in
  the order you list them; an empty `HostKeyAlgorithms` leaves the
  library's default order. OpenSSH may order host key algorithms by what
  known_hosts holds, which can pick a different host key type than
  pqcheck sees — that changes nothing about the negotiated key exchange.
- It dials over IPv4 only with `AddressFamily inet` and over IPv6 only
  with `inet6`, as ssh does; any other value than these and `any` is
  `unknown` before any connection. For a name with several addresses it
  makes one handshake with the first address it reaches; ssh may reach
  another, and pqcheck does not compare their order. ssh resolves with
  the system resolver while pqcheck's resolver depends on the platform
  and how the binary was built (`CGO_ENABLED` and the `netgo` tag), so
  the address the
  evidence names is the one pqcheck connected to, not necessarily the one
  ssh would pick; the detail says so for a host name that is not an IP
  address.
- OpenSSH 9.0 to 9.9 put sntrup761 first by default
  (`sntrup761x25519-sha512@openssh.com`, from 9.9 also `sntrup761x25519-sha512`). pqcheck
  cannot run it, so `verify ssh` gives `unknown` with those clients. Check
  with `ssh -v <host> 2>&1 | grep 'kex: algorithm'`.

## `fix`

`fix` changes one thing: the user SSH config of each ssh client it finds,
so that the hybrid key exchanges come first for hosts without settings of
their own. That is exactly what `audit` measures, and its goal is
`capable`: the client is set to offer a hybrid first. Whether a server
then agrees shows only in a handshake, so after a write `fix` prints
`pqcheck verify ssh <host>` to prove it. Browsers and every other item have
no automatic fix; `fix` says so.

What it writes, and where:

- First, `fix`, `fix --apply` and `fix --undo` compare the home of every
  user config they would show, write or restore with the environment home
  (`$HOME`; on Windows `%USERPROFILE%` when `HOME` is empty). When that is
  empty, relative, or not the directory above `.ssh` of each file, they
  show, write and restore nothing (no diff, no backup, no directory), print
  one warning naming both homes, and exit 1. ssh takes its home from the
  account database, not from `$HOME`, so with `$HOME` moved (for a test,
  say) pqcheck would otherwise change your real config. Run it again with
  `HOME` set to the home ssh reports to change that file.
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
  that is not yet `capable`, in that order (`ssh -F none -o
  CanonicalizeHostname=no -G pqcheck.invalid`, which reads no config file
  and opens no connection), then the rest in the order of pqcheck's table
  (`internal/sshcheck/algos.go`). The order `ssh -Q kex` lists names in is
  not a preference and is not used. When `-F none -G` fails or prints no
  `kexalgorithms` line, the table order alone is used and the plan says so.
- The smallest edit: if a `KexAlgorithms` line already sets the default
  (before any `Host` or `Match` line, or in a `Host *` block), its value
  gets the hybrids in front of its own names, its `^` kept; otherwise one
  line is added at the end (in a trailing `Host *` block, or a new one).
  Only a `Host` line whose patterns are all a bare `*` counts as a
  `Host *` block here: a line that mixes `*` with other patterns, such as
  `Host * !ad`, leaves some hosts out, so a `KexAlgorithms` line inside
  such a block is not edited and `fix` prints the line to add by hand, as
  it does for a `Host *` pattern written with quotes or escapes (such as
  `Host "*"`). A line added at the end opens a new `Host *` block, which
  covers the hosts a negated block leaves out.
  Named `Host` blocks and their lines stay where they are. A value written
  with `+` or `-` or a pattern in the list is not
  edited; `fix` prints the line to add by hand.
  `fix` edits a file only when every line is blank, a `#` comment, or
  `keyword value` / `keyword=value` with the keyword ASCII letters and
  digits only: OpenSSH forms outside that set — a line starting with `=`,
  a quoted keyword, a `Host` or `Match` line holding a quote, a
  backslash or a byte outside printable ASCII and TAB, a `Host` value
  with `=`, a `Match` line with `=`, an ASCII control byte on a
  non-comment line, a keyword with no value, a bare carriage return or
  a NUL byte —
  are forms real `ssh` accepts but reads differently than a text-level
  edit would assume, so `fix` writes nothing and prints the line to add
  by hand (docs/FACTS.md). Every other byte is kept:
  CRLF or LF line endings, a missing final newline, a byte order mark.
- A new `.ssh` is created 0700 and a new config 0600. An existing file
  keeps its permission bits; see below for what else it keeps.

On POSIX, `fix`, `fix --apply` and `fix --undo` refuse, before they show,
write or restore anything, when `.ssh` or an existing `pqcheck-backup` is
writable by group or others (any mode with `g+w` or `o+w`, such as 0770,
0707 or 0777; 0700, 0750 and 0755 pass). The refusal names the directory,
its mode and the command that clears it, `chmod go-w <dir>`, and exits 1.
Another user who can write there could replace or plant a config, a backup
or an undo record between pqcheck's checks and its write. The sticky bit
(mode 1777, say) does not lift the rule: it stops others from removing or
renaming what they do not own, not from creating a name that is missing
(docs/FACTS.md). A `.ssh` that is a symlink is judged by the directory it
resolves to, which the refusal names; `--apply` and `--undo` refuse the
symlink itself (step 1). This rule reads mode bits only; ownership of
`.ssh` and `pqcheck-backup` is the rule of steps 1 and 2. Windows is out of
scope: Go reports no such mode bits there and pqcheck reads no ACL.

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
2. Checks an existing `.ssh` once more (a plain directory, yours and, on
   POSIX, not writable by group or others), so a `.ssh` replaced or
   loosened since the first checks gets no file. Then copies the file to
   `.ssh/pqcheck-backup/config.<UTC time>.bak` with the
   same permission bits, and writes an undo record beside it, with the
   SHA-256 digest of the original and of what it writes. An existing
   `pqcheck-backup` must be a plain directory and, on POSIX, yours and not
   writable by group or others. If a file with this run's backup or record
   name exists already, `fix` writes nothing and leaves that file alone.
3. Reads the file again right before it replaces it: if it is no longer
   the file pqcheck read (the same file, not a hard link or symlink to
   another one with the same bytes) with the content pqcheck read, it
   writes nothing, removes the backup and the record, and exits 1. The
   message names what it found: the file "was removed", pqcheck "cannot
   read" it (with the system's error), it "is not a regular file now", or
   it "changed after pqcheck read it" (other content or another file).
   pqcheck takes the file's identity
   from an open handle when it reads the file: on Windows Go's `os.Lstat`
   keeps only the path, and comparing it later would look at whatever is
   there then. A new file is created with a hard link that fails when the
   name exists ("appeared"). This narrows the window for a concurrent edit; it
   does not close it: an edit between that last read and the write is lost.
   - POSIX: the new content goes to a temporary file in `.ssh`, then a
     rename, so an interrupted write leaves the old file whole. The result
     is a new file: extended attributes, a POSIX ACL, the group and other
     hard links of the old file are not carried over.
   - Windows: the new content goes to a temporary file in `.ssh`, which
     replaces the config through `ReplaceFileW` with no flags, so the
     config keeps its DACL, creation time, short name and named streams
     (a DACL it cannot carry over is a failure, not a silent loss). The
     old file goes to a second temporary name first (`ReplaceFileW`'s
     backup), so a failed replacement leaves it at the config's name or
     at that name. When nothing is at the backup name and the new file
     is still at its temporary name, the config was not written (exit 1),
     even if another program changed it meanwhile; if pqcheck cannot read
     the config then, it says so with the `ReplaceFileW` error and the
     read error instead of calling it changed. When the old file is
     at the backup name with the bytes pqcheck read, pqcheck puts it back
     (by a hard link, or a rename where hard links fail) and exits 1.
     Otherwise pqcheck puts nothing back, leaves every file where it is
     and names only the files that are there (`CHECK`, exit 3); if the
     file put back reads differently right after, it stays too. There is
     no fallback: when `ReplaceFileW` fails, the file is not written. A
     config with the read-only attribute is not written (exit 1), nor is
     one another program holds open without delete sharing. The result is a new file (the replacement's
     file ID); its owner is you, as the creator of the temporary file.
     Microsoft does not document `ReplaceFileW` as atomic.
   A temporary file pqcheck cannot remove is named in a `note` line.
4. Asks every client that reads the file: it must report reading exactly
   that file, its audit must be `capable`, and the named hosts the file
   holds are checked — a literal `Host` pattern, a negated one such as
   `!ad`, or a `host` or `originalhost` `Match` argument, up to 32 names
   (negated ones kept first). One whose order differed
   from the default keeps its order, and one that used the default, such
   as a host a `Host * !ad` block leaves out, now offers a hybrid exchange
   first. Each checked host that keeps a classical order of its own is
   named (`host <name>: <first> (unchanged; has its own setting)`), the
   count line splits checked names into `hybrid` and `stayed classical`,
   and when any stay classical the summary says so instead of claiming
   every client offers a hybrid first. Hosts in `Include` files, wildcard
   patterns (`*.corp` matches no literal name to probe), and names past
   the 32-host limit are not checked; `fix --apply` prints how many named
   hosts it checked and which of those three categories it did not. The
   same check runs on the "no change" path, where a file pqcheck would
   refuse to edit reports `named hosts: not checked` instead. If one
   check fails, the old file is put back (or the new one and a `.ssh`
   `fix` created are removed), the line to add by hand is printed, and the
   exit code is 1. The client decides, not pqcheck's reading of the file.
   If the file changed while the clients were asked, it is left as it is
   with the backup and the record, `fix` prints a `CHECK` line naming the
   backup (the line pqcheck wrote may still be in the file), and exits 3.
   The result is printed only after this step, so the file's final state
   does not depend on any output being written.
5. From the first backup until step 4 is done, `SIGINT` (Ctrl-C),
   `SIGTERM` and `SIGHUP` do not end pqcheck: it stops asking the clients
   (a signal during the write means it does not start asking them),
   rolls the write back as in step 4, prints `interrupted`, writes no
   further file and exits 1 (3 if the rollback failed). A second signal
   does not stop the rollback. A signal before the first backup ends
   pqcheck with nothing written. On Windows, Go delivers Ctrl-C and
   Ctrl-Break as an interrupt and closing the console, logging off or
   shutting down as `SIGTERM`; for those three Windows ends the process
   soon after (go doc os/signal), so a slow rollback may not finish.
   `SIGKILL` and a power loss cannot be caught: then the backup and the
   undo record stay and `fix --undo` restores.

`fix --undo` finds the user config without letting ssh read it (each
client's `ssh -F none -G` home), so a config ssh now refuses can still be
undone. It looks at the account database's home only when no client
reports a home: a home only the account database gives (on Windows it can
differ from the one Git's ssh reports) is not looked at, so `--undo` is not
refused for a home `--apply` did not write to. A client that reports no
home gets a `note` line. With `--ssh <path>` it looks only in the home that client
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
bits, and removes the backup. It does not restore an ACL, owner, group or
extended attribute: on POSIX the file `--apply` wrote is a new file and
had already lost them; on Windows the file is replaced through
`ReplaceFileW` both ways and keeps its DACL; a file `--apply` created is removed, with a `.ssh` it
created when that is empty. A file that changed since `--apply` wrote it,
or that was replaced by another file since `--undo` read it, is left
alone; `fix --undo` names the backup instead and exits 1. A file it cannot
read, one that is no longer a regular file and one removed right before
the write are named as such, not as changed. The file's
identity is taken when `--undo` (or the rollback of step 4) reads it, not
when `--apply` wrote it: a file swapped in between with the bytes pqcheck
wrote is not told apart.
So does a backup pqcheck does not accept: a missing backup, one that is a
symlink, is not yours (POSIX) or does not have the recorded digest. Each
case has its own message, which names the backup and what to do by hand.

`--apply` writes the undo record under a temporary name
(`.partial-config.<time>.json`), syncs it and only then gives it its name
with a hard link, which fails when the name exists: a record is never
overwritten, and one cut short by a crash never carries a record's name.
On a file system without hard links (exFAT, FAT32, some SMB, FUSE and VM
shares) the link fails with another error; then, when the name does not
exist, a rename gives it. A record that appeared between that check and
the rename would be replaced; an existing name is never replaced. Creating
a config where there was none still needs a hard link: on such a file
system that `--apply` is not written and exits 1.
A record's name is the time its `--apply` ran, and a clock that went back
names the newest run with an older name. Each record therefore also
carries a sequence number (one more than the highest number a readable
record in the directory holds, and than the count of records there) and
the names of every record that existed when it was written. With more
than one record, `--undo` takes the newest by that proven order — a
record another one names came before it, and a record that does not name
an unreadable one came before it — never by the names alone, and never
by a sequence number alone, which a tampered record can claim. When the
records do not prove their order (two cut records, records without
sequence numbers, records that name each other, a record with a
sequence number but no `prior`) `--undo` changes nothing, exits 1 and
suggests no
backup to copy, because picking one could restore bytes from before the
wrong `--apply`.
An undo record pqcheck does not accept (cut short, empty, another record
version, a backup name other than the record's own `config.<time>.bak`, a
mode with more than permission bits or, for a file that existed, without
the owner's read bit, a `prior` that does not list record names once
each) is named in a warning and left in place. `--undo`
then looks at the backup with the same time, `config.<time>.bak`. When
it holds the bytes the file has now (that `--apply`
stopped before it changed the file), `--undo` looks at the record before
it. When there is no backup — that `--apply` may have created the file
(`fix --apply` on a missing file makes none), or the backup is gone —
`--undo` stops, changes and removes nothing, exits 1 and suggests no
backup to copy: it cannot tell what that `--apply` wrote. The same when
the backup differs from the file: that `--apply` may have changed it, and
going back to an older record would skip it: `--undo` stops, exits 1 and
names the backup (the file as it was before that
`--apply`; copy it over the file to restore by hand) and the older record
it did not use. A backup or a file pqcheck cannot read counts as
different. An older record applies only through the rules above: pqcheck
writes only over the bytes a record names. When no record is usable,
`--undo` exits 1 and names the newest run's backup to copy by hand when
there is one.

A file that already has the content it had before `--apply` (an undo that
stopped after it put the file back) is already undone: `--undo` removes
the backup and the record and exits 0. So is a file `--apply` created that
is gone. A file `--apply` changed that is gone is not created again:
`--undo` exits 1 and names the backup to copy by hand. Without a backup it
exits 1. Run it again to undo an earlier `--apply`.

Windows limits: pqcheck reads no ACL, so ownership of `.ssh`, `config`,
`pqcheck-backup` and the backup is not checked there; `ReplaceFileW` is
not documented as atomic; and a `Match exec` in a file Windows' own OpenSSH reads but the
scan missed may run once (see "How pqcheck runs your ssh").

`--ssh <path>` limits `fix` to the file that client reads; other found
clients that read the same file still count. After `fix --apply --ssh <path>`,
undo with `pqcheck fix --undo --ssh <path>`. `--apply` prints that command
with the path quoted for the shell. A path with a control character is
not printed. On Windows the path must pass an allow-list that cmd and
PowerShell both read safely: bare, ASCII letters and digits and
`_ . / : \ -`; in double quotes, also the space, `+ = , @ ( )` and
letters and digits outside ASCII. Any other character (quote-like
characters, dashes and other punctuation outside ASCII included), or a
path that ends in `\`, means the path is not printed. When the clients report
more than one home, `fix`, `--apply` and `--undo` refuse; run them with
`--ssh <path>` for one client, with `HOME` set to its home.

What it does not prove: a crash at each step of a write (temporary file
written, before the replacement, after it) is tested on every system
through a hook, not with a killed process or a power loss; on POSIX the
Windows style runs with a stand-in for `ReplaceFileW` (a hard link and a
rename), so only the Windows CI job runs the real call. Its failure paths
(the file put back, or left at the backup name) are tested with injected
failures, not with a failing disk. That a hard link swapped in before the replacement is seen on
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

Each ssh run keeps at most 1 MiB of standard output and 1 MiB of standard
error. Past either limit pqcheck stops ssh and the result is `unknown`; cut
output is never parsed. Once ssh has exited or been stopped, pqcheck waits at
most 2 seconds for its output pipes, so a child of ssh that keeps them open
does not hold pqcheck. At a timeout or a limit pqcheck stops only the program
it started. It runs your ssh only as `ssh -V`, `ssh -Q kex` and `ssh -G`
(with `-v`, `-F` and `-o` options); OpenSSH prints and exits on each of them
before it would connect, so no `ProxyCommand`, `ProxyJump` or
`KnownHostsCommand` starts. What can keep running after pqcheck has returned
is a process started by the ssh program pqcheck runs when that program is not
OpenSSH itself: a wrapper script you gave with `--ssh`, or one pqcheck found
as `ssh` on `PATH` or in the other places it looks; or the command of a
`Match exec` in a file the scan missed, on Windows' own OpenSSH (see below).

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

## Threat model

pqcheck looks for one risk: traffic recorded today and decrypted later by a
quantum computer ("harvest now, decrypt later"). It reports whether the key
exchange of each tool it knows is hybrid post-quantum, and `verify` shows
what one real handshake negotiated.

The release itself is protected differently:

- `SHA256SUMS` is signed with a classical Ed25519 SSH signature. A signature
  is about authenticity, not secrecy: it says who made the file, and nothing
  secret is sent, so there is nothing to record now and decrypt later. A
  forged signature would need a quantum computer at the time of the forgery.
  pqcheck will move to a post-quantum or hybrid signature once `ssh-keygen`
  and the Go standard library offer one.
- The install scripts check the binary's SHA-256 against `SHA256SUMS` from
  the same release. That catches a damaged or cut-short download, not
  someone who can change the release, since such a person can change both
  files.
- The signature check in "Check the signature yourself" catches a release
  file changed without the signing key. Its `allowed_signers` file is in
  this repository, on the same GitHub account as the release, so it shares
  that trust root: whoever controls the account can change both.
- The release builds are reproducible. Rebuilding a tag and comparing
  `SHA256SUMS` byte for byte, as [docs/RELEASING.md](docs/RELEASING.md)
  shows, checks a release without trusting the signing key or GitHub's
  build machines.

## Limits of the tool

- pqcheck implements no cryptography. It inspects and configures the tools
  already on your machine, and every handshake in `verify` comes from the Go
  standard library and `golang.org/x/crypto`.
- A `protected` or `capable` result covers the item checked and nothing
  else. `capable` says what the software can do or is set to offer, not
  that a connection used it. An item
  pqcheck does not know is not reported at all.
- `unknown` is a common and valid answer: pqcheck says it whenever it
  cannot observe the protection, and exits 4 when nothing is
  `unprotected`. A version number alone never gives
  `protected` or `capable`.
- `audit` sees this machine's settings. Whether a server you connect to
  offers post-quantum key exchange shows only in `verify`, which contacts
  one host you name.
- For SSH, `audit`'s status and exit code describe only the default key
  exchange order — what a host without settings of its own gets. The
  finding also resolves each named host in the user config — literal
  `Host` patterns, negated ones and `host`/`originalhost` `Match`
  arguments — with `ssh -G`, up to 32 names, and reports which stayed
  classical; a classical named host, or named hosts the check could not
  run, changes neither the status nor the exit code. Named hosts in
  system configs (`ssh_config`), `Include` files, wildcard patterns and
  names past the limit are not checked; `verify ssh <host>` tests one
  host. A `Host` or `Match` token holding a user prefix or URI
  (`user@host`, `ssh://host`) is passed to `ssh -G` as written, so ssh
  resolves the stripped host name and may count it alongside the bare
  name; a token `ssh -G` rejects as a destination (`@foo`, `a;b`)
  leaves the file's named hosts not checked.
- `fix` changes the user's own SSH configuration only. Browsers, VPNs,
  disk encryption and messaging apps are reported, not changed.
- Data already recorded before a fix stays readable to whoever recorded it
  if classical key exchange is broken later. A fix protects what comes
  after it.
- `verify ssh` checks only which key exchange completed. It reads no
  known_hosts file and checks no host key authenticity, so a `protected`
  result is not proof that the server is the one you meant — the
  `identity:` line on the finding says so.
- The Windows build is tested in CI, not on a Windows machine at hand.

## License

Apache-2.0. See [LICENSE](LICENSE).
