"""Unit tests for the decoding and hashing of registry values, on a synthetic hive."""

import struct
from io import BytesIO
from pathlib import PurePath
from types import SimpleNamespace

from regipy import NKRecord

from plugins.plugins.registry import WinRegKeyNode, WinRegMerkleVisitor

REG_SZ, REG_BINARY, REG_DWORD, REG_MULTI_SZ = 1, 3, 4, 7
# offsets in a hive are relative to the end of its header, and skip the size of the cell
CELLS_START = 4096 + 4


def visit_values(*values):
    """Write (name, type, data) values the way Windows does, and return their merkle nodes by name"""
    hive = BytesIO(b"\xaa" * 8192)

    def write(offset, data):
        hive.seek(CELLS_START + offset)
        hive.write(data)

    for i, (name, value_type, data) in enumerate(values):
        record_offset, data_offset = 0x100 + i * 0x40, 0x400 + i * 0x400
        size = len(data)
        if size <= 4:
            # stored inline, in place of the offset
            size |= 0x80000000
            data_offset = int.from_bytes(data, "little")
        else:
            write(data_offset, data)
        write(i * 4, struct.pack("<I", record_offset))
        record = struct.pack("<2sHIIIHH", b"vk", len(name), size, data_offset, value_type, 1, 0)
        write(record_offset, record + name.encode())

    key = NKRecord.__new__(NKRecord)
    key.name = "key"
    key.values_count = len(values)
    key.header = SimpleNamespace(subkey_count=0, values_list_offset=0)
    key._stream = hive
    children = WinRegMerkleVisitor().visit(WinRegKeyNode(PurePath("/"), key=key)).return_value.children
    return {node.value.name: node for node in children.values()}


def test_inline_values():
    nodes = visit_values(
        ("string", REG_SZ, "0\0".encode("utf-16-le")),
        ("empty_string", REG_SZ, b"\0\0"),
        ("empty_list", REG_MULTI_SZ, b"\0\0"),
        ("binary", REG_BINARY, b"\x01\x00"),
        ("dword", REG_DWORD, b"\x05\0\0\0"),
    )

    assert {name: node.value.value for name, node in nodes.items()} == {
        "string": "0",
        "empty_string": "",
        "empty_list": [],
        "binary": "0100",
        "dword": 5,
    }


def test_long_value_is_stored_short_but_hashed_in_full():
    before = visit_values(("binary", REG_BINARY, b"\x01" * 300))["binary"]
    after = visit_values(("binary", REG_BINARY, b"\x01" * 299 + b"\x02"))["binary"]

    assert before.value.value == after.value.value == "01" * 128
    assert before.hash != after.hash
