"""The migration, on a graph like the ones written by oswatcher-plugins 0.14.2"""

import pytest
from neogit.resource import hash_v1, stored_manifests
from neogit.service import Neogit

from plugins import migrate as migrate_module
from plugins.migrate import migrate
from plugins.plugins import MANIFESTS

pytestmark = pytest.mark.integration

OLD_GRAPH = """
CREATE (c:Commit {hash: 'commit'})-[:HAS_PLUGIN_RUN]->(:PluginRun {filetype: datetime()}), (:PluginRun)
CREATE (pe:MimeType {mime: 'pe'}), (text:MimeType {mime: 'text/plain'})
CREATE (hive:Blob {hash: 'hive', sha1sum: 'hive'})-[:HAS_MIME_TYPE]->(text)
CREATE (hive)-[:HAS_WINREG {name: 'SAM'}]->(:WinRegKey {hash: 'key'})
    -[:HAS_CHILD {name: 'v'}]->(:WinRegValue {hash: 'value', type: 17, value: 'x'})
CREATE (kernel:Blob {hash: 'kernel'})-[:HAS_MIME_TYPE]->(pe)
CREATE (kernel)-[:HAS_SYMBOL {name: 'NtClose'}]->(:Symbol {hash: 'symbol', address: '1'})
CREATE (types:Blob {hash: 'types'})-[:HAS_MIME_TYPE]->(pe)
CREATE (types)-[:HAS_STRUCT {name: '_A'}]->(:Struct {hash: 'struct', size: 1, kind: 'Struct'})
CREATE (:Blob {hash: 'new'})
"""


@pytest.fixture
def driver(clean_neo4j_db, fake_ts_object_storage):
    driver = Neogit(fake_ts_object_storage).db.driver
    with driver.session() as session:
        session.run("CREATE CONSTRAINT IF NOT EXISTS FOR (n:MimeType) REQUIRE n.mime IS UNIQUE").consume()
        session.run(OLD_GRAPH).consume()
    return driver


def query(driver, text):
    with driver.session() as session:
        return sorted(tuple(record) for record in session.run(text))


RECORDS = """
MATCH (b:Blob)
RETURN b.hash, coalesce(b.extracted_filetype, 0), coalesce(b.extracted_winreg, 0), coalesce(b.extracted_symbols, 0),
       coalesce(b.extracted_syscalls, 0)
"""


def test_migration(driver, monkeypatch):
    # more batches than one
    monkeypatch.setattr(migrate_module, "BATCH_SIZE", 1)
    changes = migrate(driver, MANIFESTS)
    assert changes == {
        "MIME types hashed": 2,
        "MIME type edges named": 3,
        "registry value types converted": 1,
        "filetype run records": 3,
        "winreg run records": 1,
        "symbols run records": 2,
        "syscalls run records": 0,
        "plugin runs deleted": 2,
    }
    assert {m.name for m in stored_manifests(driver)} == {"filesystem", *(m.name for m in MANIFESTS)}
    assert query(driver, RECORDS) == [
        ("hive", 1, 1, 0, 0),
        ("kernel", 1, 0, 1, 0),
        ("new", 0, 0, 0, 0),
        ("types", 1, 0, 1, 0),
    ]
    assert query(driver, "MATCH (m:MimeType) RETURN m.mime, m.hash") == [
        (mime, hash_v1("MimeType", {"mime": mime}, b"", ())) for mime in ("pe", "text/plain")
    ]
    assert query(driver, "MATCH ()-[r:HAS_MIME_TYPE]->() RETURN DISTINCT r.name") == [("mime",)]
    assert query(driver, "MATCH (v:WinRegValue) RETURN v.type") == [("17",)]

    assert set(migrate(driver, MANIFESTS).values()) == {0}


def test_migration_continues_after_an_interruption(driver, monkeypatch):
    def interrupted(*args, **kwargs):
        raise KeyboardInterrupt

    with monkeypatch.context() as patch:
        patch.setattr(migrate_module, "_in_batches", interrupted)
        with pytest.raises(KeyboardInterrupt):
            migrate(driver, MANIFESTS)
    changes = migrate(driver, MANIFESTS)
    assert changes["MIME types hashed"] == 0
    assert changes["MIME type edges named"] == 3
