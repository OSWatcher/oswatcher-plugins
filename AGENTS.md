# oswatcher-plugins

Analyzers that run on a captured commit: read it from Neo4j, download its blobs, and write parsed data
(MIME types, registry, symbols) back as graph nodes. Published on PyPI and used by `osw-builder`.

## Commands

Requires Python 3.11+ and Poetry.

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

## Run a plugin

```bash
poetry run runner [-d] [-f] <commit_hash> <plugin_type>
```

`-d` is debug output, `-f` reruns a plugin already recorded on the commit.

| Type | File in `plugins/plugins/` | Notes |
|---|---|---|
| `filetype` | `filetype.py` | MIME type of every blob. Run it first |
| `winreg` | `registry.py` | SAM, SECURITY, SOFTWARE, SYSTEM, DEFAULT and BCD hives |
| `symbols` | `symbols.py` | Needs `filetype`. Downloads PDBs for the six binaries in `FILTER_FILENAME` |
| `linux_symbols` | `linux_symbols.py` | Ubuntu kernels only. Downloads debug packages; needs `dwarf2json`, `ar` and `zstd` on `PATH` |
| `syscalls` | `syscalls.py` | Clones `torvalds/linux` into the user cache. **Writes nothing to Neo4j yet** |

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
| `plugins/plugins/__init__.py` | `PluginType` enum and `MAP_PLUGIN`: register new plugins here |
| `plugins/types.py` | `AbstractPlugin`: `run()`, `constraints_data()`, `downloaded_file()`, `self.neogit` |
| `plugins/plugins/symbols_repository.py`, `symbols_service.py` | Cypher and parsing for symbols, shared with `linux_symbols` |
| `plugins/syscalls/` | Kernel source parsing |

Trees are stored with neogit's Merkle visitors: a `Node` is visited, hashed, and becomes a `MerkleNode`.
See [merkle-pattern.md](docs/explanation/merkle-pattern.md),
[data-model.md](docs/reference/data-model.md) and [create-plugin.md](docs/how-to/create-plugin.md).

## Gotchas

- An unhandled exception opens an interactive `ipdb` prompt (`post_mortem` in `plugins/__main__.py`).
  An unattended run that never returns is probably waiting there: read the traceback above the prompt.
- An unknown plugin type logs an error but **exits 0**. Check the log, not the exit code.
- Write the type in lowercase. The name is stored as typed, and neogit's `PluginRun` node only has
  `filetype`, `winreg` and `symbols`. `SYMBOLS`, `linux_symbols` and `syscalls` run but are never
  recorded, so they run again every time.
- `AbstractPlugin` creates its `Neogit()` client at import. Set `NEOGIT_*` before importing `plugins`.
- `symbols` continues after a failed file, then raises, so the run is not recorded and can be retried. A
  PDB missing from the symbol server (404) is only a warning.
- Failures inside `linux_symbols` are logged per file and the run continues. A finished run is not proof
  that data was written.
