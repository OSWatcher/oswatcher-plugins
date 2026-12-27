# Copyright 2021-2026 Mathieu Tarral
# SPDX-License-Identifier: Apache-2.0

"""Symbols and types of the Ubuntu kernels, from their debug packages"""

import logging
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Iterator

from neogit.resource import Item, Select, Source

from plugins.linux_kernel import read_kernel
from plugins.plugins.linux_symbols_service import (
    download,
    extract_vmlinux_from_ddeb,
    find_debug_package,
    run_dwarf2json,
)
from plugins.plugins.symbols_service import MANIFEST, symbol_items, type_items

logger = logging.getLogger(__name__)


class LinuxSymbolsExtractor:
    manifest = MANIFEST
    select = Select(paths=("/boot/vmlinuz-*",))

    def extract(self, src: Source) -> Iterator[Item]:
        with src.local_path() as path:
            url = find_debug_package(read_kernel(path))
        logger.info("Downloading %s", url)
        with TemporaryDirectory() as tmp_dir:
            package = Path(tmp_dir, "debug.ddeb")
            download(url, package)
            isf = run_dwarf2json(extract_vmlinux_from_ddeb(package, Path(tmp_dir)))
        yield from symbol_items(isf, hidden_prefixes=("__",))
        yield from type_items(isf)
