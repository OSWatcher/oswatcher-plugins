# Copyright 2021-2026 Mathieu Tarral
# SPDX-License-Identifier: Apache-2.0

"""Pure functions for symbols plugin business logic."""

import functools
import hashlib
import json
import re
from pathlib import PurePath
from typing import Any, Dict, List, Tuple

# volatility names anonymous types after their index in the PDB, which changes with every build
ANONYMOUS_TYPE_PATTERN = re.compile(r"__(?:unnamed|anonymous)_[0-9a-f]+")


def filter_valid_filenames(
    blob_results: List[Tuple[PurePath, str]], allowed_filenames: List[str]
) -> List[Tuple[PurePath, str]]:
    """Filter blob results to only include allowed filenames.

    This is a pure function with no side effects.

    Args:
        blob_results: List of (path, blob_hash) tuples
        allowed_filenames: List of allowed filenames to keep

    Returns:
        Filtered list of (path, blob_hash) tuples
    """
    return [(path, blob_hash) for path, blob_hash in blob_results if path.name in allowed_filenames]


def stabilize_anonymous_types(j_pdb: Dict) -> Dict:
    """Rename the anonymous types of a PDB JSON after their content.

    An unchanged type gets the same name in every build, so the types using it keep the same hash.

    Args:
        j_pdb: PDB JSON in volatility3 format

    Returns:
        Copy of j_pdb with "enums" and "user_types" renamed, definitions and references
    """
    types = {**j_pdb["enums"], **j_pdb["user_types"]}

    @functools.lru_cache(maxsize=None)
    def stable_name(name: str) -> str:
        if name not in types or not ANONYMOUS_TYPE_PATTERN.fullmatch(name):
            return name
        # keep the field order: the struct hash depends on it too
        content = json.dumps(rename_references(types[name]))
        return f"__unnamed_{hashlib.sha1(content.encode()).hexdigest()[:16]}"

    def rename_references(value: Any) -> Any:
        if isinstance(value, dict):
            return {
                # a type reference: {"kind": "struct", "name": "__unnamed_1463"}
                k: stable_name(v) if k == "name" and isinstance(v, str) else rename_references(v)
                for k, v in value.items()
            }
        return value

    return {
        **j_pdb,
        **{
            section: {stable_name(name): rename_references(data) for name, data in j_pdb[section].items()}
            for section in ("enums", "user_types")
        },
    }


def parse_symbols_from_json(symbols_dict: Dict) -> List[Dict[str, str]]:
    """Parse symbols from PDB JSON, filtering mangled names.

    This is a pure function with no side effects.

    Filters out symbols starting with '?' or '$' (compiler-generated).

    Args:
        symbols_dict: Dictionary mapping symbol names to symbol data

    Returns:
        List of symbol dictionaries with name, address, and hash fields
    """
    entries = []
    for sym, value in sorted(symbols_dict.items()):
        # Skip mangled/compiler symbols
        if sym.startswith("?") or sym.startswith("$"):
            continue

        address = str(value["address"])
        entries.append({"name": sym, "address": address, "hash": hashlib.sha1(address.encode()).hexdigest()})

    return entries
