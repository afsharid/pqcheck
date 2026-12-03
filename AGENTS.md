# pqcheck

A single-binary CLI for macOS, Windows and Linux. It tells an individual user
whether their machine is protected against "harvest now, decrypt later", applies
the safe fix, and proves the result with a real handshake.

## Check

Run before calling any change done:

```bash
make check
```

On Windows, where `make` is absent: `go vet ./... && go test ./... && go build ./cmd/pqcheck`.

## Evidence rule

Every check returns a `finding.Finding` with one of three statuses.

- `protected`: the check observed post-quantum protection. `Evidence` holds the
  observed value: a negotiated group, an effective config line, a key header.
- `unprotected`: the check observed classical-only protection. `Evidence` holds
  the observed value.
- `unknown`: the check could not observe either. This is a valid result. Return
  it whenever the tool is missing, the command fails or the output is unparsed.

A version number alone supports `unknown` or `unprotected`, never `protected`.
A wrong `protected` harms the user more than a missing check does.

## Command contracts

- `audit` reads. It writes no file and opens no network connection.
- `fix` prints the change by default. `fix --apply` copies the target file to a
  timestamped backup first, then writes. `fix --undo` restores the backup byte
  for byte. `fix` writes user-level configuration only (for example
  `~/.ssh/config`); system paths such as `/etc/ssh` stay untouched.
- `verify` is the only command that uses the network. It prints each host it
  contacts before it connects.

## Cryptography

- Use the Go standard library and `golang.org/x/crypto` for every primitive and
  handshake. pqcheck contains no cryptographic implementation of its own.
- Recommend hybrid constructions (classical + post-quantum) everywhere. Keep
  algorithm names in data tables, one table per protocol, so one edit replaces
  an algorithm.
- Each algorithm table and each rule cites its source in `docs/FACTS.md`.

## Work process

1. Read `docs/PLAN.md` and take the first phase whose checklist is open.
2. Read `docs/FACTS.md` before writing any claim about an algorithm, a tool
   version or an operating system default. Move a claim from "Unverified" to
   "Verified" only with a command output or a primary source link.
3. Work on a branch named `phase-N-<slug>`. Commit small, staged by explicit path.
4. A phase is done when every "Done when" line in `docs/PLAN.md` holds and
   `make check` exits 0. Tick the boxes in the same commit.
5. Merge to `main` with `git merge --no-ff --no-edit <branch>`.
6. The repository has no remote yet. Creating one, pushing and publishing a
   release are the owner's decisions; stop and ask.

## Writing

Repository content is English. Reports to the owner are Turkish. Each report
starts with the commands run and their exit codes, then lists assumptions made
and what the checks leave unproven.
