# Getting started

You need a Neo4j database with a neogit commit, and the object storage that has its files.

```bash
poetry install
```

Get the hash of a commit:

```cypher
MATCH (c:Commit) RETURN c.hash, c.name LIMIT 5
```

Run all the extractors on it:

```bash
poetry run runner extract <commit_hash>
```

```
filetype: 21358 extracted, 0 already done, 0 unavailable, 0 failed
winreg: 0 extracted, 0 already done, 0 unavailable, 0 failed
symbols: 0 extracted, 0 already done, 1 unavailable, 0 failed
syscalls: 1 extracted, 0 already done, 0 unavailable, 0 failed
```

Look at the result:

```cypher
MATCH (m:MimeType)
RETURN m.mime, count { ()-[:HAS_MIME_TYPE]->(m) } AS files
ORDER BY files DESC
```

Run the command again: every file is already done. A file shared by several commits is only extracted once.

Next: [query data](../how-to/query-data.md), [create an extractor](../how-to/create-extractor.md).
