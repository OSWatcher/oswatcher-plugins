# OSWatcher Plugins

Extractors for [OSWatcher](https://github.com/OSWatcher): they read the files of captured operating systems (registry, PDB symbols, syscalls, MIME types), and [neogit](https://github.com/OSWatcher/neogit) stores the result as a queryable graph in Neo4j.

## Installation

```bash
pip install oswatcher-plugins
```

On the `next` branch, use `poetry install`, with the [neogit](https://github.com/OSWatcher/neogit) repository on its `next` branch, cloned next to this one.

## Extractors

| Extractor | Files | Result |
|--------|-------------|---|
| `filetype` | All | MIME type |
| `winreg` | System registry hives of Windows | Keys and values |
| `symbols` | Windows kernel and main system DLLs, Ubuntu kernels | Symbols and type layouts, from the published debug symbols |
| `syscalls` | Linux x86-64 kernels | Syscall table |

## Usage

```bash
runner extract <commit_hash>                   # all the extractors
runner extract <commit_hash> winreg symbols    # some of them
```

What is already extracted is skipped. Options and exit status: [CLI reference](docs/reference/cli.md).

A graph written by version 0.14 or older must be migrated once, with `runner migrate`.

## Requirements

- Python 3.11+
- A running Neo4j instance (configured via `neogit` settings), and the object storage used for the capture
- `libmagic`
- For the symbols of Ubuntu kernels: [`dwarf2json`](https://github.com/volatilityfoundation/dwarf2json), `ar` and `zstd` on `PATH`

## Documentation

- [Create an extractor](docs/how-to/create-extractor.md)
- [Data model](docs/reference/data-model.md)
- [Query data](docs/how-to/query-data.md)

## License

Apache 2.0 — see [LICENSE](LICENSE).
