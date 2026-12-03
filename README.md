# pqcheck

Check whether your computer is protected against "harvest now, decrypt later",
fix what can be fixed safely, and verify the result with a real handshake.

Status: early skeleton. Only the SSH key exchange audit works. See
[docs/PLAN.md](docs/PLAN.md).

## Build

```bash
make check
./bin/pqcheck audit
```

## Commands

| Command | What it does |
|---|---|
| `pqcheck audit` | Read-only. Reports each item as `protected`, `unprotected` or `unknown`. |
| `pqcheck fix` | Shows the change that would protect an item. `--apply` writes it after a backup. |
| `pqcheck verify` | Opens real connections and reports the negotiated algorithms. |

## What pqcheck is not

pqcheck implements no cryptography. It inspects and configures the tools
already on your machine. A `protected` result covers the item checked and
nothing else.

## License

Apache-2.0. See [LICENSE](LICENSE).
