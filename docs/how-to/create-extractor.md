# Create an extractor

An extractor turns a file into a tree of items. neogit does the rest: it selects and downloads the files, computes the
hashes, writes the nodes, and records what is done. An extractor never accesses the database.

This is a complete one, `plugins/plugins/hosts.py`:

```python
from typing import Iterator

from neogit.resource import Edge, Item, Manifest, Prop, Select, Source


class HostsExtractor:
    manifest = Manifest(
        name="hosts",
        version=1,
        kinds={"HostsFile": {}, "HostsEntry": {"address": Prop("string")}},
        edges=(
            Edge("Blob", "HAS_HOSTS", "HostsFile", display="tree", title="Hosts"),
            Edge("HostsFile", "HAS_ENTRY", "HostsEntry"),
        ),
    )
    select = Select(paths=("/etc/hosts", "/Windows/System32/drivers/etc/hosts"))

    def extract(self, src: Source) -> Iterator[Item]:
        with src.local_path() as path:
            lines = [line.split() for line in path.read_text().splitlines() if line.strip()]
        yield Item("HostsFile", "hosts", children=[Item("HostsEntry", name, {"address": ip}) for ip, name in lines])
```

Add `HostsExtractor()` to `EXTRACTORS` in `plugins/plugins/__init__.py`. That is all: the command line, `neogit fsck`,
the API and the UI read the list and the manifest.

## Rules

- **Select** by path (globs, ignoring case), by MIME type, or both. An extractor that selects by MIME type runs after
  `filetype`.
- **The bytes decide:** a file is extracted once, whatever the commits and the paths that have it. Do not use the other
  files of the commit.
- **Errors:** raise `Unavailable` when trying again is useless (not the expected format, no debug symbols published).
  Let any other exception go: the file is reported as failed, and the next run tries it again.
- **Large trees:** `children` can be a generator. It is read while the rows are written.
- **Version:** increase `Manifest.version` when the extractor gives something else for the same file. The next run
  extracts the files again.
- **Hashes:** do not set `Manifest.hashers`. Only the kinds older than the manifests have their own function.
- An edge without `display` and `title` is an attribute of the file (`MimeType`), not a resource to browse.

## Test it without a database

`tests/golden.py` has a `Source` for a local file:

```python
def test_hosts(tmp_path):
    (tmp_path / "hosts").write_text("127.0.0.1 localhost\n")
    (hosts,) = HostsExtractor().extract(FileSource(tmp_path / "hosts", PurePosixPath("/etc/hosts")))
    assert [(entry.name, entry.props) for entry in hosts.children] == [("localhost", {"address": "127.0.0.1"})]
```
