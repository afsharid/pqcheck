# GnuPG encryption keys (`files.gnupg`)

## What the finding means

People who send you encrypted mail or files with OpenPGP encrypt to your
encryption subkey. RSA, ElGamal, ECDH (such as `cv25519`) and X25519
subkeys are classical: a message encrypted to them today could be
decrypted later by a quantum computer. GnuPG 2.5 adds composite subkeys
that combine ML-KEM (Kyber) with an elliptic curve, shown as
`ky768_cv25519` or `ky768_bp256`.

pqcheck runs the first `gpg` on PATH with `--version`, and for GnuPG 2.2,
2.4 and 2.5 lists the public keys of `$GNUPGHOME` (when absolute) or
`~/.gnupg` with options that write no file and start no agent. A key is
yours when `private-keys-v1.d` holds a file named after each of its
keygrips; pqcheck checks that the file exists (following a symlink) and
does not open it. It
skips revoked, expired and disabled keys and never reads user IDs.

- `unprotected`: one of your usable encryption keys is RSA, ElGamal,
  ECDH or X25519.
- `protected`: you have at least one usable encryption key, and every one
  is an ML-KEM hybrid.
- `unknown`: no such key, another algorithm, keys that may be kept by
  keyboxd (`use-keyboxd` in `common.conf`, a `common.conf` pqcheck cannot
  read, or `public-keys.d/pubring.db`), another GnuPG version or build
  (the first line of `gpg --version` must be exactly
  `gpg (GnuPG) X.Y.Z`), a key file name that is not a regular file, an
  unknown home directory, Windows, or a listing pqcheck could not read.

pqcheck changes nothing.

Sources: [FACTS](../FACTS.md), "GnuPG".

## Check by hand

```sh
gpg --version | head -1
gpg --list-secret-keys --keyid-format long
```

In the output, look at each `ssb` line marked `[E]`: `rsa…`, `elg…`,
`cv25519`, `nistp…` or `brainpool…` alone are classical; a name
starting with `ky` (such as `ky768_cv25519`) is hybrid. Lines marked `[revoked]` or `[expired]` no longer
count.

## What to do

1. Install GnuPG 2.5 or later (`gpg --version` shows `Kyber` under
   `Pubkey`).
2. Add a hybrid encryption subkey to your key:

   ```sh
   gpg --quick-add-key <fingerprint> ky768_cv25519 encr 2y
   ```

3. Publish the updated public key the way you published it before, so
   people who write to you get the new subkey.
4. When your contacts have it, let the old encryption subkey expire or
   revoke it (`gpg --edit-key <fingerprint>`, then `key N`, `expire` or
   `revkey`, `save`). Keep its secret part: you need it to read old
   messages.

Older OpenPGP software that does not know Kyber cannot encrypt to the new
subkey; check what your contacts use first.

## Limits

- pqcheck does not see which subkey a sender's software picks, and
  messages already encrypted to a classical subkey stay readable by anyone
  who stored them, once quantum computers can break that subkey.
- Keys kept by keyboxd, on GnuPG for Windows (Gpg4win), or in another
  keyring are not judged.
- Signing keys are not judged; "harvest now, decrypt later" concerns
  encryption.
