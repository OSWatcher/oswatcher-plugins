"""Unit tests for the insertion of registry keys (no database)."""

from pathlib import PurePath
from unittest.mock import Mock

from regipy import Value

from plugins.plugins.registry import WinRegistryPlugin, WinRegKeyNode, WinRegMerkleVisitor


def make_key(name, subkeys=(), values=()):
    key = Mock(iter_subkeys=lambda: iter(subkeys), iter_values=lambda **kwargs: iter(values))
    key.name = name
    return key


def test_subkey_and_value_with_same_name_are_both_inserted():
    """EventLog/Security holds both a subkey and a value named Security."""
    security = make_key(
        "Security",
        subkeys=[make_key("Security")],
        values=[Value(name="Security", value="0100", value_type="REG_BINARY")],
    )
    merkle_node = WinRegMerkleVisitor().visit(WinRegKeyNode(PurePath("EventLog"), key=security)).return_value
    plugin = WinRegistryPlugin()
    plugin.neogit = Mock()

    plugin.insert_from_visited_node_cypher(merkle_node)

    params = plugin.neogit.db.cypher_query.call_args.args[1]
    assert [child["name"] for child in params["child_keys"]] == ["Security"]
    assert [child["name"] for child in params["child_values"]] == ["Security"]
