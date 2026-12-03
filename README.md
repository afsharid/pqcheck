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
| `pqcheck verify ssh [--json] <host>` | Runs real SSH key exchanges with one host and reports the one your client would negotiate. |
| `pqcheck fix` | Not implemented yet. |

Exit codes: 0 every item protected, 1 some item unprotected or unknown,
2 usage error.

## `verify ssh`

```console
$ pqcheck verify ssh github.com
connecting to github.com:22 (offering ecdh-sha2-nistp256)
[unprotected] SSH key exchange with github.com
  evidence: negotiated ecdh-sha2-nistp256; host key ssh-ed25519 SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU
  ...
```

How it works:

1. It runs `ssh -G <host>` to read your client's effective key exchange
   order, host name and port. This opens no connection. Without an `ssh`
   client the result is `unknown` and nothing is contacted.
2. It walks that order. For each algorithm it can run, it prints
   `connecting to host:port` on stderr, connects, and offers that one key
   exchange. The first algorithm the server accepts is the one your `ssh`
   would negotiate (RFC 4253 §7.1).
3. It stops each connection as soon as the exchange has finished and the
   server's host key signature has verified. That is before user
   authentication: pqcheck sends no user name, key, password or agent request
   and reads none from your machine.

What it sends: the SSH version string, a key exchange offer and the client's
half of one key exchange per connection. When your order starts with an
algorithm pqcheck cannot run, or with `curve25519-sha256`, it may open one
more connection offering `diffie-hellman-group1-sha1` to read the server's
algorithm list.

Limits:

- Handshakes use `golang.org/x/crypto/ssh`, which cannot run
  `sntrup761x25519-sha512`, `mlkem768nistp256-sha256` or
  `mlkem1024nistp384-sha384` (see [docs/FACTS.md](docs/FACTS.md)). When your
  ssh would pick one of them, pqcheck reports `unknown`, never `protected`,
  and tells you to confirm with `ssh -v`.
- It connects directly to the host name and port from `ssh -G`, even when your
  config sets `ProxyJump` or `ProxyCommand`; the result then covers the target
  server only.
- It does not check the host key against `known_hosts`. The fingerprint is in
  the evidence so you can compare it.

## What pqcheck is not

pqcheck implements no cryptography. It inspects and configures the tools
already on your machine. A `protected` result covers the item checked and
nothing else.

## License

Apache-2.0. See [LICENSE](LICENSE).
