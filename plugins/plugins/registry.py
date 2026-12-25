# Copyright 2021-2026 Mathieu Tarral
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import hashlib
from pathlib import Path, PurePath
from typing import Dict, Iterator, List

from attrs import define, field
from neogit.core.merkle import MerkleVisitor
from neogit.core.model import MerkleLabel, MerkleNode, Node
from neogit.core.visitor import VisitedNode
from neogit.model.merkle import Blob
from neogit.model.neo import Commit, Tree
from regipy import NKRecord, RegistryHive, Subkey, Value
from regipy.registry import VKRecord
from regipy.utils import MAX_LEN

from plugins.types import AbstractPlugin, UniqueConstraint

"""Directory paths to system-wide hives files (Windows NT and 2000 use WINNT)"""
S32_CONFIG_DIRS = (PurePath("/Windows/System32/config"), PurePath("/WINNT/System32/config"))

"""HKEY_LOCAL_MACHINE root key path"""
HKLM = PurePath("HKEY_LOCAL_MACHINE")
"""HKEY_LOCAL_MACHINE root key path"""
HKU = PurePath("HKEY_USERS")
"""registry key name of the BCD mount point in HKLM"""
BCD_MOUNT_NAME = "BCD00000000"

"""Mapping from filename in the system-wide hives directory to corresponding registry hive"""
SYSTEM_HIVES: Dict[str, PurePath] = {
    # HKLM hives
    "SAM": HKLM / "SAM",
    "SECURITY": HKLM / "SECURITY",
    "SOFTWARE": HKLM / "SOFTWARE",
    "SYSTEM": HKLM / "SYSTEM",
    # HKEY_USERS hives
    "DEFAULT": HKU / ".Default",
}

"""Mapping from filepath to corresponding registry hive. Paths are matched ignoring case"""
HIVE_MAPPING: Dict[PurePath, PurePath] = {
    **{config_dir / name: hive for config_dir in S32_CONFIG_DIRS for name, hive in SYSTEM_HIVES.items()},
    # BCD
    #    Bios boot
    PurePath("/Boot/BCD"): HKLM / BCD_MOUNT_NAME,
    #    EFI boot
    PurePath("/EFI/Microsoft/Boot/BCD"): HKLM / BCD_MOUNT_NAME,
}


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


@define(auto_attribs=True)
class CommonWinRegNode(Node):
    path: PurePath = field()

    @property
    def name(self) -> str:
        raise NotImplementedError

    @property
    def fullpath(self) -> PurePath:
        return self.path / self.name


@define(auto_attribs=True)
class WinRegValueNode(CommonWinRegNode):
    value: Value = field()

    @property
    def name(self) -> str:
        return self.value.name


@define(auto_attribs=True)
class WinRegKeyNode(CommonWinRegNode):
    key: NKRecord = field()

    @property
    def name(self) -> str:
        return self.key.name

    def iter_child_nodes(self) -> Iterator[Node]:
        for sub_key in self.key.iter_subkeys():
            yield WinRegKeyNode(self.fullpath, sub_key)
        for value in self.key.iter_values(trim_values=False):
            if isinstance(value.value, bytes):
                value.value = value.value.hex()
            yield WinRegValueNode(self.fullpath, value)


@define(auto_attribs=True)
class WinRegValueMerkleNode(MerkleNode):
    value: Value = field(kw_only=True)


@define(auto_attribs=True)
class WinRegKeyMerkleNode(MerkleNode):
    key: Subkey = field(kw_only=True)


class WinRegMerkleVisitor(MerkleVisitor):

    def visit_WinRegValueNode(self, node: WinRegValueNode, hash_obj: hashlib._Hash, *args, **kwargs) -> VisitedNode:
        hash_obj.update(f"{node.value.name}{node.value.value}{node.value.value_type}".encode())
        # the hash covers the full value, but only the beginning is stored
        if isinstance(node.value.value, str):
            node.value.value = node.value.value[:MAX_LEN]
        merkle_node = WinRegValueMerkleNode(  # type: ignore[call-arg]
            hash=hash_obj.hexdigest(), label=MerkleLabel.Blob, value=node.value
        )
        return VisitedNode(node, merkle_node)

    def visit_WinRegKeyNode(self, node: WinRegKeyNode, hash_obj: hashlib._Hash, *args, **kwargs) -> VisitedNode:
        self.logger.debug("Visiting Key %s", node.fullpath)
        merkle_children = {}
        # sort by 2 criterias
        # - keys first
        # - values second
        # then name
        for child_node in sorted(node.iter_child_nodes(), key=lambda e: (not isinstance(e, WinRegKeyNode), e.name)):
            visited_node = self.visit(child_node)
            merkle_node = visited_node.return_value
            data = f"{child_node.name}{merkle_node.hash}\n".encode()
            hash_obj.update(data)
            # clear out the current merkle node children Dict
            # so we don't end up with a giant tree in memory
            # TODO: this breaks the plugin: when the node is about to be inserted, he apparently has no children anymore
            # merkle_node.children.clear()
            # a key can hold a subkey and a value of the same name
            merkle_children[(merkle_node.label, child_node.name)] = merkle_node
        # compute final hash
        merkle_node = WinRegKeyMerkleNode(  # type: ignore[call-arg]
            hash=hash_obj.hexdigest(), children=merkle_children, label=MerkleLabel.Tree, key=node.key
        )
        return VisitedNode(node, merkle_node)


@define(auto_attribs=True)
class WinRegistryPlugin(AbstractPlugin):

    def constraints_data(self) -> List[UniqueConstraint]:
        return [
            UniqueConstraint(label="WinRegKey", property_list=["hash"]),
            UniqueConstraint(label="WinRegValue", property_list=["hash"]),
        ]

    def run(self, commit: Commit):
        fs: Tree = commit.filesystem.single()
        failed = []
        for hive_path, root_hive in HIVE_MAPPING.items():
            try:
                blob = self.get_blob_ignoring_case(fs, hive_path)
                with self.downloaded_file(blob.hash) as hive_local_path:
                    self.logger.info("Dumping %s", hive_path)
                    node = self.dump_hive(hive_path, hive_local_path, root_hive)
                    if node is not None:
                        # attach Key to blob
                        self.attach_root_key_to_blob(blob, node.return_value, root_hive.name)
            except FileNotFoundError:
                self.logger.warning("Not found: %s", hive_path)
            except Exception:
                self.logger.exception("Failed to dump %s", hive_path)
                failed.append(str(hive_path))
        if failed:
            raise RuntimeError(f"Failed to dump {len(failed)} hive(s): {', '.join(failed)}")

    def get_blob_ignoring_case(self, fs: Tree, path: PurePath) -> Blob:
        """Tree.get_blob_at_path, matching names like Windows does"""
        query = """
        MATCH (p:Tree {hash: $parent_hash})-[r:HAS_CHILD_TREE|HAS_CHILD_BLOB]->(c)
        WHERE toLower(r.name) = toLower($name)
        RETURN c
        """
        parent_hash = fs.hash
        for name in path.parts[1:]:
            rows, _ = self.neogit.db.cypher_query(query, {"parent_hash": parent_hash, "name": name})
            if not rows:
                raise FileNotFoundError(f"Child not found: {name}")
            child = rows[0][0]
            parent_hash = child["hash"]
        if "Blob" not in child.labels:
            raise FileNotFoundError(f"Path is not a blob: {path}")
        return Blob.inflate(child)

    def dump_hive(self, hive_win_path: PurePath, hive_local_path: Path, root_hive: PurePath):
        """Dump a Windows registry hive

        :param hive_local_path: host path to the download hive file
        """
        # load hive
        try:
            hive = RegistryHive(hive_local_path)
        except Exception as e:
            self.logger.warning("Failed to load hive %s", hive_win_path)
            self.logger.debug(e)
            return
        root_node = WinRegKeyNode(root_hive, key=hive.root)
        with WinRegMerkleVisitor(thread=True) as visitor:
            visitor.run_visit(root_node)
            last_node = None
            for node in visitor.as_gen():
                if isinstance(node.return_value, WinRegKeyMerkleNode):
                    self.insert_from_visited_node_cypher(node.return_value)
                    last_node = node
                    # clear children to save RAM
                    node.return_value.children.clear()
            return last_node

    def insert_from_visited_node_cypher(self, node: WinRegKeyMerkleNode):
        query = """
        MERGE (p:WinRegKey {hash: $parent_hash})
        WITH p
        FOREACH (cv IN $child_values |
            MERGE (v:WinRegValue {hash: cv.hash, value: cv.value, type: cv.type})
            MERGE (p)-[:HAS_CHILD {name: cv.name}]->(v)
        )
        WITH p
        FOREACH (ck IN $child_keys |
            MERGE (k:WinRegKey {hash: ck.hash})
            MERGE (p)-[:HAS_CHILD {name: ck.name}]->(k)
        )
        """
        # note: Neo4j can store integer as signed 64 bits number
        # however the Windows registry can contain REG_QWORD values up to 2^64 - 1
        # so we need to ensure the value is casted as a string here
        child_values = [
            {
                "name": child_name,
                "hash": child_node.hash,
                "value": str(child_node.value.value),
                "type": child_node.value.value_type,
            }
            for (_, child_name), child_node in node.children.items()
            if child_node.label == MerkleLabel.Blob
        ]
        child_keys = [
            {
                "name": child_name,
                "hash": child_node.hash,
            }
            for (_, child_name), child_node in node.children.items()
            if child_node.label == MerkleLabel.Tree
        ]
        self.neogit.db.cypher_query(
            query,
            {
                "parent_hash": node.hash,
                "child_values": child_values,
                "child_keys": child_keys,
            },
        )

    def attach_root_key_to_blob(self, blob: Blob, root_node: WinRegKeyMerkleNode, root_name: str):
        query = """
        MATCH (b:Blob {hash: $blob_hash})
        WITH b
        MATCH (k:WinRegKey {hash: $root_hash})
        WITH b, k
        MERGE (b)-[:HAS_WINREG {name: $name}]->(k)
        """
        self.neogit.db.cypher_query(query, {"blob_hash": blob.hash, "root_hash": root_node.hash, "name": root_name})
