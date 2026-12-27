"""What an extractor stores, in the format of the golden files

The golden files are what oswatcher-plugins 0.14.2 stored in Neo4j for the same files, before the extractors.
"""

import json
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path, PurePosixPath
from typing import Iterator, List

from attrs import frozen
from neogit.resource import Extractor, Item, Manifest, Node, rows

DATA = Path(__file__).parent / "data"


@frozen
class FileSource:
    file: Path
    path: PurePosixPath
    hash: str = ""

    @contextmanager
    def local_path(self) -> Iterator[Path]:
        yield self.file


def stored_lines(manifest: Manifest, items: Iterator[Item]) -> List[str]:
    """The nodes and the relationships, one JSON document per line"""
    lines = set()
    for row in rows(manifest, "Blob", "", items):
        if isinstance(row, Node):
            values = ["node", row.kind, {"hash": row.hash, **row.props}]
        else:
            values = ["edge", *row]
        lines.add(json.dumps(values, sort_keys=True, ensure_ascii=False))
    return sorted(lines)


def extract_lines(extractor: Extractor, file: Path, path: str) -> List[str]:
    return stored_lines(extractor.manifest, iter(extractor.extract(FileSource(file, PurePosixPath(path)))))


def digest(lines: List[str]) -> str:
    return sha256("".join(f"{line}\n" for line in lines).encode()).hexdigest()


def golden_lines(name: str) -> List[str]:
    return (DATA / name).read_text(encoding="utf-8").splitlines()
