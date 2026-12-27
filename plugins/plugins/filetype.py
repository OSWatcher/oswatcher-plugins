# Copyright 2021-2026 Mathieu Tarral
# SPDX-License-Identifier: Apache-2.0

"""MIME type of every file"""

from typing import Iterator

import magic
from neogit.resource import Edge, Item, Manifest, Prop, Select, Source

MAX_BUFFER_SIZE = 50 * 1024 * 1024


class FileTypeExtractor:
    manifest = Manifest(
        name="filetype",
        version=1,
        kinds={"MimeType": {"mime": Prop("string")}},
        edges=(Edge("Blob", "HAS_MIME_TYPE", "MimeType"),),
    )
    select = Select()

    def extract(self, src: Source) -> Iterator[Item]:
        with src.local_path() as path:
            if path.stat().st_size > MAX_BUFFER_SIZE:
                mime = magic.from_file(str(path), mime=True)
            else:
                # not the same answer as from_file for some files, such as the empty ones
                mime = magic.from_buffer(path.read_bytes(), mime=True)
        yield Item("MimeType", "mime", {"mime": mime})
