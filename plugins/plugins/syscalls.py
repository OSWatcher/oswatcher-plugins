# Copyright 2021-2026 Mathieu Tarral
# SPDX-License-Identifier: Apache-2.0

"""Syscalls of the x86-64 Linux kernels, from the upstream sources of their version"""

import json
import re
from typing import Dict, Iterator, Optional, Union

import requests
from neogit.resource import Edge, Item, Manifest, Prop, Select, Source, Unavailable

from plugins.linux_kernel import read_kernel

SOURCES_URL = "https://raw.githubusercontent.com/torvalds/linux"
# moved in v4.2. There is no table before v3.3
TABLE_PATHS = ("arch/x86/entry/syscalls/syscall_64.tbl", "arch/x86/syscalls/syscall_64.tbl")
HEADER_PATH = "include/linux/syscalls.h"

# <number> <abi> <name> [<entry point>[/<qualifier>]] [<compat entry point>]
TABLE_LINE = re.compile(r"(\d+)\s+(common|64|x32)\s+(\w+)(?:\s+(\w+))?")


def fetch_source(version: str, path: str) -> Optional[str]:
    response = requests.get(f"{SOURCES_URL}/{version}/{path}", timeout=60)  # noqa: E231
    if response.status_code == 404:
        return None
    response.raise_for_status()
    return response.text


def parse_parameters(header: str, entry_point: str) -> Optional[str]:
    """The parameters of a syscall as a JSON list, or None if the header does not declare it"""
    match = re.search(rf"(?:asmlinkage|unsigned) long {entry_point}\(([^)]+)\)", header)  # noqa: E231
    if not match:
        return None
    parameters = [" ".join(parameter.replace("__user ", "").split()) for parameter in match[1].split(",")]
    return json.dumps([] if parameters == ["void"] else parameters)


def parse_syscalls(table: str, header: str) -> Iterator[Item]:
    for line in table.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = TABLE_LINE.match(line)
        if not match:
            raise ValueError(f"Invalid syscall table line: {line}")
        number, abi, name, entry_point = match.groups()
        if abi == "x32":
            continue
        # some old syscalls have no entry point, and the ones of v4.17 to v5.6 have a prefix
        entry_point = (entry_point or f"sys_{name}").removeprefix("__x64_")
        props: Dict[str, Union[str, int]] = {"index": int(number), "entry_point": entry_point}
        parameters = parse_parameters(header, entry_point)
        if parameters is not None:
            props["parameters"] = parameters
        yield Item("Syscall", name, props)


class SyscallsExtractor:
    manifest = Manifest(
        name="syscalls",
        version=1,
        kinds={
            "Syscall": {
                "index": Prop("int"),
                "entry_point": Prop("string"),
                "parameters": Prop("string", "json"),
            }
        },
        edges=(Edge("Blob", "HAS_SYSCALL", "Syscall", display="table", title="Syscalls"),),
    )
    select = Select(paths=("/boot/vmlinuz-*",))

    def extract(self, src: Source) -> Iterator[Item]:
        with src.local_path() as path:
            kernel = read_kernel(path)
        if kernel.arch != "amd64":
            raise Unavailable(f"no syscall table for {kernel.arch}")
        # the sources of a stable version have the same syscalls
        version = "v" + ".".join(kernel.release.split(".")[:2])
        table = next(filter(None, (fetch_source(version, path) for path in TABLE_PATHS)), None)
        header = fetch_source(version, HEADER_PATH)
        if table is None or header is None:
            raise Unavailable(f"no syscall table in the sources of Linux {version}")
        yield from parse_syscalls(table, header)
