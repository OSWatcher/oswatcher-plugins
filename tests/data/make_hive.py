"""Writes golden.hive, a registry hive with every type of value

Needs the Python bindings of hivex (Debian: python3-hivex), and the empty hive of its sources (images/minimal):
python3 make_hive.py minimal golden.hive
"""

import struct
import sys

from hivex import Hivex

SZ, EXPAND_SZ, BINARY, DWORD, DWORD_BE, LINK, MULTI_SZ, RESOURCE_LIST, FULL_RESOURCE, REQUIREMENTS, QWORD = range(1, 12)


def utf16(text: str) -> bytes:
    return (text + "\0").encode("utf-16-le")


def main(source: str, output: str):
    hive = Hivex(source, write=True)

    def key(parent, name, *values):
        node = hive.node_add_child(parent, name)
        hive.node_set_values(node, [{"key": k, "t": t, "value": v} for k, t, v in values])
        return node

    root = hive.root()
    key(
        root,
        "Types",
        ("", SZ, utf16("the default value")),
        ("none", 0, b"\x01\x02\x03\x04\x05"),
        ("sz", SZ, utf16("text")),
        ("inline sz", SZ, utf16("a")),
        ("empty sz", SZ, b"\0\0"),
        ("no data", SZ, b""),
        ("expand", EXPAND_SZ, utf16("%SystemRoot%\\system32")),
        ("binary", BINARY, bytes(range(16))),
        ("inline binary", BINARY, b"\x01\x00"),
        ("dword", DWORD, struct.pack("<I", 0xFFFFFFFF)),
        ("dword big endian", DWORD_BE, struct.pack(">I", 1)),
        ("link", LINK, utf16("\\Registry\\Machine")),
        ("multi", MULTI_SZ, utf16("one") + utf16("two") + b"\0\0"),
        ("empty multi", MULTI_SZ, b"\0\0"),
        ("resource list", RESOURCE_LIST, bytes(range(20))),
        ("full resource", FULL_RESOURCE, bytes(range(20))),
        ("requirements", REQUIREMENTS, bytes(range(20))),
        ("qword", QWORD, struct.pack("<Q", 42)),
        ("qword above 2^63", QWORD, struct.pack("<Q", 2**64 - 1)),
    )
    # stored truncated, hashed in full: the two values only differ after the limit
    key(root, "Long", ("binary a", BINARY, b"\1" * 400 + b"a"), ("binary b", BINARY, b"\1" * 400 + b"b"))
    key(root, "Long text", ("text", SZ, utf16("0123456789" * 40)))
    homonyms = key(root, "Security", ("Security", BINARY, b"\1\0\0\0\0"), ("A", SZ, utf16("after the subkeys")))
    key(homonyms, "Security", ("x", SZ, utf16("x")))
    key(root, "Clé é", ("Température", SZ, utf16("élevée 🌞")), ("日本語", SZ, utf16("日本語")))
    # the same content at another place is the same node
    deep = key(root, "Deep")
    for name in ("one", "two", "Three", "four"):
        deep = key(deep, name, ("level", SZ, utf16(name)))
    key(deep, "empty")
    key(root, "Same", ("Security", BINARY, b"\1\0\0\0\0"))
    hive.commit(output)


if __name__ == "__main__":
    main(*sys.argv[1:])
