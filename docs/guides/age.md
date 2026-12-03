# age identities (`files.age`)

## What the finding means

[age](https://age-encryption.org) encrypts files to a recipient. Since
v1.3.0 it has hybrid post-quantum keys (ML-KEM-768 + X25519): their
identities start with `AGE-SECRET-KEY-PQ-1` and their recipients with
`age1pq1`. The older keys start with `AGE-SECRET-KEY-1` and `age1`; they
use X25519 alone, so a file encrypted to them today could be decrypted
later by a quantum computer. age v1.4.0 makes `age-keygen` create hybrid
keys by default.

age itself has no default identity file, so pqcheck reads the files that
two common tools read by default:

- SOPS: the file named by `SOPS_AGE_KEY_FILE`, and `sops/age/keys.txt` in
  the user configuration directory (`$XDG_CONFIG_HOME` or `~/.config` on
  Linux; `$XDG_CONFIG_HOME` or `~/Library/Application Support` on macOS;
  `%AppData%` on Windows).
- passage: `$PASSAGE_IDENTITIES_FILE`, else `~/.passage/identities`.

It reads each file whole (up to 1 MiB) into memory, judges each line only
by how it starts, and keeps no line text. Any
`AGE-SECRET-KEY-1` line gives `unprotected`. `protected` needs at least one
identity, every identity a hybrid one, and every file readable. A plugin
identity (`AGE-PLUGIN-…`, for example a YubiKey), an encrypted identity
file, a default file under a home directory pqcheck cannot place (empty
or relative `$HOME`), or no identity at all gives `unknown`. The `age` version on PATH is
shown but not judged. pqcheck changes nothing.

Sources: [FACTS](../FACTS.md), "age".

## Check by hand

Count the identities of each kind without printing them. Set `f` to the
file you use (below, the SOPS default on Linux); the first `grep` counts
hybrid identities, the second X25519-only ones:

```sh
f=~/.config/sops/age/keys.txt
grep -c '^AGE-SECRET-KEY-PQ-1' "$f"
grep -c '^AGE-SECRET-KEY-1' "$f"
age --version
```

## What to do

1. Install age 1.3 or later (1.4 or later creates hybrid keys by
   default).
2. Make a new hybrid identity and add it next to the old one, on its own
   line in the same identity file. Do not overwrite or delete the old
   identity: files still encrypted to the old recipient need it until
   step 4. SOPS and passage read every identity in the file. Copy the
   file first; the copy holds your secret keys too, so delete it after
   step 4. Append with `>>`: a single `>` replaces the file.

   Set `f` to your identity file: `~/.config/sops/age/keys.txt` is the
   SOPS default on Linux, and
   `"$HOME/Library/Application Support/sops/age/keys.txt"` on macOS. The
   commands after it run only while each one succeeds: they stop when
   `$f` is not a file, copy it to `$f.backup`, make the new identity in
   `new-keys.txt`, end the file's last line if it has no newline, append
   the new identity, and only then delete `new-keys.txt`.

   ```sh
   f=~/.config/sops/age/keys.txt
   [ -f "$f" ] &&
     cp -p "$f" "$f.backup" &&
     age-keygen -pq -o new-keys.txt &&
     { [ -z "$(tail -c 1 "$f")" ] || echo >> "$f"; } &&
     cat new-keys.txt >> "$f" &&
     rm new-keys.txt
   ```

   If it stops early, the commands after the failed one did not run:
   compare `$f` with `$f.backup`, and if `new-keys.txt` exists it is your
   only copy of the new identity, so append it by hand rather than run
   `age-keygen` again (it does not overwrite `new-keys.txt`).

   Until step 4 the file holds both kinds, so pqcheck reports it
   `unprotected`.

3. Re-encrypt every file to the new `age1pq1…` recipient. Old copies, such
   as backups or copies in version control, stay readable with the old key.
   - SOPS: put the new recipient in the `age` key of your `.sops.yaml`
     creation rule, then run `sops updatekeys <file>` and
     `sops rotate -i <file>` for each file; `rotate` makes a new data key.
   - passage: put the new recipient in `.age-recipients`, then run
     `passage reencrypt`.
4. Remove the old identity only when nothing still needs it.

## Limits

- Identities kept elsewhere, in `SOPS_AGE_KEY` or `SOPS_AGE_KEY_CMD`, or
  inside a plugin or hardware token are not seen.
- A hybrid identity does not protect a file already encrypted to an X25519
  recipient; only re-encrypting does.
- Every recipient of a file matters: one X25519 recipient leaves the file
  exposed.
