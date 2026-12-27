# oswatcher-plugins

Extractors that run on the files of a captured commit (MIME types, registry, symbols, syscalls). neogit stores what
they yield as graph nodes. Published on PyPI and used by `osw-builder`.

## Commands

Requires Python 3.11+, Poetry, and the `neogit` repository checked out next to this one.

| Command | Notes |
|---|---|
| `poetry install` | |
| `poetry run poe fmt` | black |
| `poetry run poe lint` | flake8, then isort: **isort rewrites files** |
| `poetry run poe typing` | mypy |
| `poetry run poe ccode` | `fmt` and `lint`, without `typing` or tests |
| `poetry run poe test-unit` | Everything not marked `integration`. This is what CI runs |
| `poetry run poe test-integration` | Needs Docker: fixtures from `neogit.testing` start their own databases |
| `poetry run poe test` / `poetry run poe test-cov` | All tests |

## Run the extractors

```bash
poetry run runner extract [-d] [-f] [--retry-unavailable] <commit_hash> [<extractor>...]
poetry run runner migrate    # once, on a graph written by version 0.14 or older
```

Without a name, all of them run. `-f` extracts again what is already recorded. The exit status is 1 if a file failed.

| Extractor | File in `plugins/plugins/` | Notes |
|---|---|---|
| `filetype` | `filetype.py` | MIME type of every file |
| `winreg` | `registry.py` | SAM, SECURITY, SOFTWARE, SYSTEM, DEFAULT and BCD hives |
| `symbols` | `symbols.py` | Selects by MIME type, so needs `filetype` once. Downloads the PDBs of six binaries |
| `symbols` | `linux_symbols.py` | Ubuntu kernels only. Downloads debug packages (1 GB per kernel); needs `dwarf2json`, `ar` and `zstd` on `PATH` |
| `syscalls` | `syscalls.py` | x86-64 Linux kernels. Downloads the table of the upstream version from GitHub |

## Environment

Database and storage settings come from `neogit`, through `NEOGIT_*` variables. The full list with
defaults is in [`../osw-builder/AGENTS.md`](../osw-builder/AGENTS.md) (repo `OSWatcher/osw-builder`).

The storage settings must be the ones used for the capture. By default neogit reads blobs from local
disk, so a commit whose blobs are in MinIO needs:

```bash
export NEOGIT_OBJECT__PROVIDER=minio NEOGIT_OBJECT__HOST=127.0.0.1 NEOGIT_OBJECT__PORT=9000
export NEOGIT_OBJECT__SECURE=false NEOGIT_OBJECT__KEY=<user> NEOGIT_OBJECT__SECRET_KEY=<password>
```

This repo's own Dynaconf prefix, `GPLUGINS`, currently has no settings. To run Neo4j and MinIO, see
[`../oswatcher/AGENTS.md`](../oswatcher/AGENTS.md) (repo `OSWatcher/oswatcher`).

## Code map

| Path | Contents |
|---|---|
| `plugins/__main__.py` | `runner` CLI |
| `plugins/plugins/__init__.py` | `EXTRACTORS`: register new extractors here |
| `plugins/plugins/symbols_service.py` | The `symbols` manifest and its items, shared by Windows and Linux |
| `plugins/linux_kernel.py` | Version and architecture of a kernel image, shared by `linux_symbols` and `syscalls` |
| `plugins/migrate.py` | Migration of the graphs written before the manifests |
| `tests/golden.py`, `tests/data/golden*` | Rows stored by version 0.14.2, that the extractors must still give |

An extractor yields `Item` trees and never accesses the database: neogit (`neogit/resource/`) selects the files, hashes,
stores and records. See [create-extractor.md](docs/how-to/create-extractor.md) and
[data-model.md](docs/reference/data-model.md).

## Gotchas

- **Never change a stored hash.** `winreg` and `symbols` have their own SHA-1 functions, older than the manifests. A
  different hash makes every node look changed between two commits. The golden tests check it.
- The `winreg` and `symbols` manifests are read by the other repositories, and must stay equal to
  `docs/adr/manifests/` in `OSWatcher/oswatcher`.
- `Struct` hashes depend on the order of the fields.
- An extractor only gets the bytes and one path of a file: a blob shared by several commits is extracted once.
- An unhandled exception opens an interactive `ipdb` prompt. An unattended run that never returns is probably waiting
  there. An exception inside an extractor does not: it is logged, and the file is reported as failed.
- `runner extract` on a graph that was not migrated fails on the constraint of `MimeType.mime`.
