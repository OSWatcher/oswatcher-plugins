# Copyright 2021-2026 Mathieu Tarral
# SPDX-License-Identifier: Apache-2.0

"""Brings a graph written before the resource manifests up to date

Every step only selects what is left to do: an interrupted migration continues where it stopped.
"""

import logging
from typing import Dict, Iterable

from neo4j import Driver
from neogit.resource import FILESYSTEM, Manifest, register

logger = logging.getLogger(__name__)

BATCH_SIZE = 10_000


def _in_batches(driver: Driver, match: str, variable: str, write: str, **params) -> int:
    """Run a write clause on every row of a match, and return the number of rows"""
    query = f"{match} CALL ({variable}) {{{write}}} IN TRANSACTIONS OF {BATCH_SIZE} ROWS RETURN count(*) AS rows"
    with driver.session() as session:
        record = session.run(query, **params).single(strict=True)
        return record["rows"]


def _hash_mime_types(driver: Driver, manifest: Manifest) -> int:
    with driver.session() as session:
        mimes = session.run("MATCH (m:MimeType) WHERE m.hash IS NULL RETURN m.mime").value()
        session.run(
            "UNWIND $rows AS row MATCH (m:MimeType {mime: row[0]}) SET m.hash = row[1]",
            rows=[[mime, manifest.hash("MimeType", {"mime": mime})] for mime in mimes],
        ).consume()
    return len(mimes)


def migrate(driver: Driver, manifests: Iterable[Manifest]) -> Dict[str, int]:
    """Returns the number of changes of each step"""
    by_name = {manifest.name: manifest for manifest in (FILESYSTEM, *manifests)}
    for manifest in by_name.values():
        register(driver, manifest)

    changes: Dict[str, int] = {}

    def done(step: str, count: int):
        changes[step] = count
        logger.info("%s: %d", step, count)

    done("MIME types hashed", _hash_mime_types(driver, by_name["filetype"]))
    done(
        "MIME type edges named",
        _in_batches(
            driver, "MATCH (:Blob)-[r:HAS_MIME_TYPE]->() WHERE r.name IS NULL", "r", "SET r.name = $name", name="mime"
        ),
    )
    # the types unknown to regipy were stored as integers, the manifest only allows strings
    done(
        "registry value types converted",
        _in_batches(
            driver, "MATCH (v:WinRegValue) WHERE v.type IS :: INTEGER NOT NULL", "v", "SET v.type = toString(v.type)"
        ),
    )
    for manifest in manifests:
        rels = "|".join(edge.rel for edge in manifest.entry_points)
        extracted = f"MATCH (b:Blob) WHERE b.{manifest.run_record} IS NULL AND (b)-[:{rels}]->()"  # noqa: E231
        done(
            f"{manifest.name} run records",
            _in_batches(
                driver,
                extracted,
                "b",
                # what wrote these edges is version 1, whatever the current one is
                f"SET b.{manifest.run_record} = 1",
            ),
        )
    done("plugin runs deleted", _in_batches(driver, "MATCH (p:PluginRun)", "p", "DETACH DELETE p"))
    return changes
