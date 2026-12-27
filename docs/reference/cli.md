# CLI reference

The storage settings of neogit (`NEOGIT_*` variables) must be the ones used for the capture.

## `runner extract [OPTIONS] COMMIT_HASH [EXTRACTORS]...`

Runs extractors on the files of a commit: `filetype`, `winreg`, `symbols`, `syscalls`, or all of them if there is no
name. The order of the names does not matter: `symbols` always runs after `filetype`, whose MIME types it needs.

| Option | Effect |
|---|---|
| `-f`, `--force` | Extract again what is already extracted |
| `--retry-unavailable` | Extract again the files recorded as unavailable, such as a binary without a PDB on the symbol server |
| `-d`, `--debug` | Debug output |

It prints one line per extractor, with the number of files: extracted, already done, unavailable, failed.

The exit status is 1 if a file failed. A failure does not stop the other files, and the next run tries the file again.

## `runner migrate [OPTIONS]`

Brings a graph written by version 0.14 or older up to date. Run it once, before `runner extract`: it stores the
manifests, records which files are already extracted, gives the `MimeType` nodes a hash, names the `HAS_MIME_TYPE`
relationships, and deletes the `PluginRun` nodes. It prints the number of changes of each step.

It can be interrupted: run it again to finish. On a migrated graph, it changes nothing.

## Debugging

An unhandled exception opens an `ipdb` prompt. A file that fails does not: its traceback is in the log.
