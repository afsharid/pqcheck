# OpenSSL: ML-KEM availability (`openssl.mlkem`)

## What the finding means

pqcheck runs each `openssl` on your PATH with `version`,
`list -kem-algorithms` and `list -signature-algorithms`, and looks for
ML-KEM names in the key encapsulation list (ML-KEM-512/768/1024,
X25519MLKEM768, X448MLKEM1024, SecP256r1MLKEM768, SecP384r1MLKEM1024).

- `protected`: this binary lists an ML-KEM algorithm. The evidence quotes
  the lines.
- `unprotected`: the list was read and has no ML-KEM entry.
- `unknown`: the list could not be read. LibreSSL, which macOS ships as
  `/usr/bin/openssl`, has no `list -kem-algorithms` command.

OpenSSL added ML-KEM in 3.5.0, whose default TLS key shares are
X25519MLKEM768 and X25519 (see [FACTS](../FACTS.md), "OpenSSL").

## Check by hand

```sh
which -a openssl          # Windows: where openssl
openssl version
openssl list -kem-algorithms
```

Look for `ML-KEM-768` or `X25519MLKEM768` in the last command's output.

## What to do

- Install OpenSSL 3.5 or later from your system's package manager.
- A program that bundles its own OpenSSL (or another TLS library) is not
  changed by that. Update the program from its vendor.
- To see what a server really negotiates, run
  `pqcheck verify tls <host>`.

## Limits

- A listed algorithm shows what the binary can do, not that any connection
  uses it.
- Only the `openssl` executables on PATH are checked, not the libraries
  other programs load.
