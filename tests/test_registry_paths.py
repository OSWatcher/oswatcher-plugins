"""Integration tests for the lookup of registry hives in a captured filesystem."""

from contextlib import contextmanager
from unittest.mock import patch

import pytest
from neogit.core.model.merkle import MerkleLabel, MerkleNode

from plugins.plugins.registry import WinRegistryPlugin
from tests.fixtures_linux_fs import make_hash


def make_tree(path, blob_hash):
    """Build the chain of directories leading to a single file"""
    *directories, filename = path.split("/")
    node = MerkleNode(blob_hash, MerkleLabel.Blob)
    name = filename
    for directory in reversed(directories):
        node = MerkleNode(make_hash(f"{directory}{node.hash}"), MerkleLabel.Tree, children={name: node})
        name = directory
    return MerkleNode(make_hash(f"root{node.hash}"), MerkleLabel.Tree, children={name: node})


@pytest.mark.integration
@pytest.mark.parametrize(
    "path",
    [
        "Windows/System32/config/SOFTWARE",
        "WINDOWS/system32/config/software",
        "WINNT/system32/config/software",
        "Boot/BCD",
        "EFI/Microsoft/Boot/BCD",
    ],
)
def test_hive_is_found_whatever_the_case(make_linux_fs, path):
    commit = make_linux_fs(make_tree(path, make_hash("hive")))
    downloaded = []

    @contextmanager
    def downloaded_file(self, blob_hash):
        downloaded.append(blob_hash)
        yield "/nonexistent"

    with (
        patch.object(WinRegistryPlugin, "downloaded_file", downloaded_file),
        patch.object(WinRegistryPlugin, "dump_hive", return_value=None),
    ):
        WinRegistryPlugin().run(commit)

    assert downloaded == [make_hash("hive")]
