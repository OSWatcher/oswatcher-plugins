# Copyright 2021-2026 Mathieu Tarral
# SPDX-License-Identifier: Apache-2.0

"""Windows registry hives"""

from hashlib import sha1
from typing import Iterator, Mapping, Sequence

from neogit.resource import Child, Edge, Item, Manifest, Prop, Select, Source, Unavailable
from regipy import NKRecord, RegistryHive, Value
from regipy.registry import VKRecord
from regipy.utils import MAX_LEN

# Windows NT and 2000 use WINNT
CONFIG_DIRS = ("/Windows/System32/config", "/WINNT/System32/config")
BCD_PATHS = ("/Boot/BCD", "/EFI/Microsoft/Boot/BCD")

# name of the root key, by filename
SYSTEM_HIVES = {
    "SAM": "SAM",
    "SECURITY": "SECURITY",
    "SOFTWARE": "SOFTWARE",
    "SYSTEM": "SYSTEM",
    "DEFAULT": ".Default",
}
ROOT_KEYS = {**SYSTEM_HIVES, "BCD": "BCD00000000"}

"""Set in the data size of a value whose data is stored inline"""
INLINE_DATA_FLAG = 0x80000000
"""REG_DWORD and REG_QWORD"""
INTEGER_TYPES = (4, 11)

regipy_read_value = NKRecord.read_value


def read_value(vk, stream) -> VKRecord:
    """NKRecord.read_value, fixed for inline data

    Data of 4 bytes or less is stored in the data_offset field itself, but regipy uses it as an offset in the hive.
    """
    if vk.data_size < INLINE_DATA_FLAG:
        return regipy_read_value(vk, stream)
    size = vk.data_size - INLINE_DATA_FLAG
    data = vk.data_offset.to_bytes(4, "little")[:size]
    if int(vk.data_type) & 0xFFFF not in INTEGER_TYPES:
        # without the flag, regipy decodes the data we return instead of using data_offset as the value
        vk.data_size = size
    return VKRecord(value_type=vk.data_type, value_type_str=str(vk.data_type), value=data, size=size)


NKRecord.read_value = staticmethod(read_value)


def hash_key(props: Mapping, content, children: Sequence[Child]) -> str:
    # subkeys first: a key can hold a subkey and a value of the same name
    ordered = sorted(children, key=lambda child: (child.kind != "WinRegKey", child.name))
    return sha1("".join(f"{child.name}{child.hash}\n" for child in ordered).encode()).hexdigest()


def hash_value(props: Mapping, content: str, children: Sequence[Child]) -> str:
    return sha1(content.encode()).hexdigest()


def value_item(value: Value) -> Item:
    data = value.value.hex() if isinstance(value.value, bytes) else value.value
    # the hash covers the full value, but only the beginning is stored
    stored = data[:MAX_LEN] if isinstance(data, str) else data
    # Neo4j integers are signed 64 bits numbers, a REG_QWORD is unsigned: store text.
    # regipy returns the unknown types as integers
    props = {"type": str(value.value_type), "value": str(stored)}
    return Item("WinRegValue", value.name, props, content=f"{value.name}{data}{value.value_type}")


def key_children(key: NKRecord) -> Iterator[Item]:
    for subkey in key.iter_subkeys():
        yield Item("WinRegKey", subkey.name, children=key_children(subkey))
    for value in key.iter_values(trim_values=False):
        yield value_item(value)


class WinRegExtractor:
    manifest = Manifest(
        name="winreg",
        version=1,
        kinds={"WinRegKey": {}, "WinRegValue": {"type": Prop("string"), "value": Prop("string")}},
        edges=(
            Edge("Blob", "HAS_WINREG", "WinRegKey", display="tree", title="Registry"),
            Edge("WinRegKey", "HAS_CHILD", "WinRegKey"),
            Edge("WinRegKey", "HAS_CHILD", "WinRegValue"),
        ),
        hashers={"WinRegKey": hash_key, "WinRegValue": hash_value},
    )
    select = Select(paths=(*(f"{folder}/{name}" for folder in CONFIG_DIRS for name in SYSTEM_HIVES), *BCD_PATHS))

    def extract(self, src: Source) -> Iterator[Item]:
        with src.local_path() as path:
            try:
                hive = RegistryHive(str(path))
            except OSError:
                raise
            except Exception as e:
                # regipy fails in many ways on a file that is not a hive
                raise Unavailable(f"not a registry hive: {e!r}") from e
        yield Item("WinRegKey", ROOT_KEYS[src.path.name.upper()], children=key_children(hive.root))
