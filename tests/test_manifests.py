"""The other repositories read the manifests: they must stay equal to docs/adr/manifests in OSWatcher/oswatcher"""

import json
from importlib.metadata import entry_points

import pytest

from plugins.plugins import EXTRACTORS, MANIFESTS

WINREG = """
{
  "name": "winreg",
  "version": 1,
  "kinds": {
    "WinRegKey": {"props": {}},
    "WinRegValue": {"props": {"type": {"type": "string"}, "value": {"type": "string"}}}
  },
  "edges": [
    {"from": "Blob", "rel": "HAS_WINREG", "to": "WinRegKey", "display": "tree", "title": "Registry"},
    {"from": "WinRegKey", "rel": "HAS_CHILD", "to": "WinRegKey"},
    {"from": "WinRegKey", "rel": "HAS_CHILD", "to": "WinRegValue"}
  ]
}
"""
SYMBOLS = """
{
  "name": "symbols",
  "version": 1,
  "kinds": {
    "Symbol": {"props": {"address": {"type": "string", "format": "hex"}}},
    "Struct": {"props": {"size": {"type": "int", "format": "hex"}, "kind": {"type": "string"}}},
    "StructField": {"props": {
      "offset": {"type": "int", "format": "hex"}, "data_type": {"type": "string", "format": "json"}
    }}
  },
  "edges": [
    {"from": "Blob", "rel": "HAS_SYMBOL", "to": "Symbol", "display": "table", "title": "Symbols"},
    {"from": "Blob", "rel": "HAS_STRUCT", "to": "Struct", "display": "struct", "title": "Structs"},
    {"from": "Struct", "rel": "HAS_FIELD", "to": "StructField"}
  ]
}
"""


@pytest.mark.parametrize("expected", [WINREG, SYMBOLS], ids=["winreg", "symbols"])
def test_manifest_is_the_normative_one(expected):
    document = json.loads(expected)
    (manifest,) = [m for m in MANIFESTS if m.name == document["name"]]
    assert json.loads(manifest.to_json()) == document


def test_extractors_with_the_same_name_have_the_same_manifest():
    """The manifests are stored by name: the last one would win"""
    assert all(extractor.manifest in MANIFESTS for extractor in EXTRACTORS)


def test_manifests_are_published_for_fsck():
    (entry_point,) = entry_points(group="neogit.manifests", name="oswatcher-plugins")
    assert entry_point.load() is MANIFESTS
