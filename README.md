# pqcheck

Check whether your computer is protected against "harvest now, decrypt later",
fix what can be fixed safely, and verify the result with a real handshake.

Status: early. The SSH audit and `verify ssh` work; other items follow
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
| `pqcheck fix` | Not implemented yet. |

Exit codes: 0 every item protected, 1 some item unprotected or unknown,
2 usage error or output that could not be written. `--help` after any
command prints the usage and exits 0.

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
  get different orders. For a particular host use `verify ssh`.
  For a host with its own settings use `verify ssh`.
- The evidence holds the first preference and the whole effective order.
  The suggested fix names only hybrid exchanges that client already lists;
  when it lists none, pqcheck suggests no `KexAlgorithms` line.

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

1. It runs `ssh -G <host>` with the first `ssh` on PATH, or the one given with
   `--ssh`, to read the key exchange order, host name, port, host key
   algorithms and known_hosts files. This opens no connection. Without an
   `ssh` client the result is `unknown` and nothing is contacted.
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

## Your SSH configuration is not executed

`ssh -G` would run the command of a `Match exec` line. pqcheck scans your ssh
config files (with `Include`) for `Match ... exec` first and, if it finds one,
reports `unknown` without running `ssh -G`. It also runs ssh with `SHELL`
pointing at a file that does not exist, so OpenSSH refuses a `Match exec` the
scan missed. Windows' own OpenSSH ignores `SHELL` (it uses `system()`); there
the scan is the guard.

The scan reads only the forms it understands. A `Match` line containing
`exec` anywhere, and any `Include` line outside a plain form, give `unknown`.
It assumes `$HOME` (on Windows `%USERPROFILE%`) is the account's home
directory, which is where ssh looks for `~/.ssh`.

## What pqcheck is not

pqcheck implements no cryptography. It inspects and configures the tools
already on your machine. A `protected` result covers the item checked and
nothing else.

## License

Apache-2.0. See [LICENSE](LICENSE).
