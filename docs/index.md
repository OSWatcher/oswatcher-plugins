# OSWatcher Plugins documentation

OSWatcher Plugins extracts resources (MIME types, Windows registry, debug symbols, syscalls) from the files of
[neogit](https://github.com/OSWatcher/neogit) commits, and neogit stores them in Neo4j.

| I want to... | Go to |
|--------------|-------|
| Run the extractors on a commit | [Getting started](tutorials/getting-started.md) |
| Query what they stored | [Query data](how-to/query-data.md) |
| Extract a new kind of resource | [Create an extractor](how-to/create-extractor.md) |
| Know the nodes and relationships | [Data model](reference/data-model.md) |
| Know the commands | [CLI](reference/cli.md) |

The contract between the extractors, neogit and what reads the graph is
[ADR 0001](https://github.com/OSWatcher/oswatcher/blob/next/docs/adr/0001-resource-contract.md).
