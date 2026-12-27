"""Regression test of the stored hashes, on real files

Downloads the files, and compares the rows with what oswatcher-plugins 0.14.2 stored for them. No database.
"""

import gzip
import json
import tarfile
from hashlib import sha1

import pytest
import requests

from plugins.plugins.registry import WinRegExtractor
from plugins.plugins.symbols import SymbolsExtractor
from tests.golden import DATA, digest, extract_lines

pytestmark = [pytest.mark.integration, pytest.mark.slow]

GOLDEN = json.loads((DATA / "golden.json").read_text())


def check(extractor, file, path, golden):
    assert sha1(file.read_bytes()).hexdigest() == golden["sha1"]
    lines = extract_lines(extractor, file, path)
    assert [len(lines), digest(lines)] == [golden["rows"], golden["sha256"]]


@pytest.mark.parametrize("name", GOLDEN["symbols"])
def test_symbols(tmp_path, name):
    golden = GOLDEN["symbols"][name]
    response = requests.get(golden["url"], timeout=300)
    response.raise_for_status()
    (tmp_path / name).write_bytes(response.content)
    check(SymbolsExtractor(), tmp_path / name, f"/Windows/System32/{name}", golden)


def test_registry_hives(tmp_path):
    """The hives of a Windows container image: 120 MB"""
    golden = GOLDEN["winreg"]
    folder = "Files/Windows/System32/config"
    with requests.get(golden["url"], timeout=300, stream=True) as response:
        response.raise_for_status()
        with tarfile.open(fileobj=gzip.GzipFile(fileobj=response.raw), mode="r|") as layer:
            for member in layer:
                if member.name.rpartition("/")[0] == folder and member.name.rpartition("/")[2] in golden["hives"]:
                    member.name = member.name.rpartition("/")[2]
                    layer.extract(member, tmp_path, filter="data")
    for name, hive in golden["hives"].items():
        check(WinRegExtractor(), tmp_path / name, f"/Windows/System32/config/{name}", hive)
