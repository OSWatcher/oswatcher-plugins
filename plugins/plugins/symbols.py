# Copyright 2021-2026 Mathieu Tarral
# SPDX-License-Identifier: Apache-2.0

"""Symbols and types of the main Windows binaries, from the PDBs of the Microsoft symbol server"""

import fcntl
import logging
from binascii import hexlify
from pathlib import Path
from typing import Iterator, Tuple
from urllib.error import HTTPError

import lief
from neogit.resource import Item, Select, Source, Unavailable
from volatility3.framework import constants
from volatility3.framework.contexts import Context
from volatility3.framework.layers.resources import ResourceAccessor
from volatility3.framework.symbols.windows.pdbconv import PdbReader

from plugins.plugins.symbols_service import MANIFEST, stabilize_anonymous_types, symbol_items, type_items


def parse_code_view(pe_path: str) -> Tuple[str, int, str]:
    """GUID, age and name of the PDB of a PE"""
    pe = lief.PE.parse(pe_path)
    if pe is None:
        raise Unavailable("not a valid PE")
    for debug_dir in pe.debug:
        if isinstance(debug_dir, lief.PE.CodeViewPDB):
            part1_bin = debug_dir.signature[:4]
            part1_bin.reverse()
            part1 = bytearray(part1_bin)
            part2_bin = debug_dir.signature[4:6]
            part2_bin.reverse()
            part2 = bytearray(part2_bin)
            part3_bin = debug_dir.signature[6:8]
            part3_bin.reverse()
            part3 = bytearray(part3_bin)
            part4_bin = debug_dir.signature[8:]
            part4 = bytearray(part4_bin)

            guid = (
                f"{hexlify(part1).decode()}{hexlify(part2).decode()}{hexlify(part3).decode()}{hexlify(part4).decode()}"
            )
            return guid, debug_dir.age & 0xF, debug_dir.filename
    raise Unavailable("no CodeView")


def _pdb_progress_callback(percentage, description):
    logging.debug(f"PDB download progress: {percentage: .1f}% - {description}")


def retrieve_pdb(guid, age, pdb_name) -> str:
    logging.debug("Retrieving PDB: %s - GUID: %s - Age: %s", pdb_name, guid, age)
    file_name = ".".join(pdb_name.split(".")[:-1] + ["pdb"])
    # volatility downloads straight into its cache: without a lock, another process reads the partial file
    with open(Path(constants.CACHE_PATH) / f"{guid}{age}.lock", "w") as lock_file:
        fcntl.flock(lock_file, fcntl.LOCK_EX)
        # volatility's PdbRetreiver hides why a download failed, so open the URLs here.
        # a compressed PDB is published as .pd_
        for suffix in (file_name, f"{file_name[:-1]}_"):
            location = f"{constants.SYMBOL_SERVER_URL}/{file_name}/{guid}{age}/{suffix}"
            try:
                # fills the cache read by PdbReader
                with ResourceAccessor(_pdb_progress_callback).open(location):
                    return location
            except HTTPError as e:
                if e.code != 404:
                    raise
    raise Unavailable(f"PDB {pdb_name} is not published on the symbol server")


class SymbolsExtractor:
    manifest = MANIFEST
    select = Select(
        # only process these files for now
        paths=("ntoskrnl.exe", "ntdll.dll", "kernel32.dll", "win32kfull.sys", "win32kbase.sys", "win32k.sys"),
        # WinSxS has binary patches with the same names
        mime_types=("application/vnd.microsoft.portable-executable",),
    )

    def extract(self, src: Source) -> Iterator[Item]:
        with src.local_path() as path:
            code_view = parse_code_view(str(path))
        pdb = stabilize_anonymous_types(PdbReader(Context(), retrieve_pdb(*code_view)).get_json())
        # ? and $ start the mangled and compiler-generated names
        yield from symbol_items(pdb, hidden_prefixes=("?", "$"))
        yield from type_items(pdb)
