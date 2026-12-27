from pathlib import PurePosixPath

import pytest

from plugins.plugins.filetype import FileTypeExtractor
from tests.golden import FileSource


@pytest.mark.parametrize(
    "content, size, mime",
    [
        (b"%PDF-1.7\n", 9, "application/pdf"),
        # over the size that is read in memory
        (b"%PDF-1.7\n", 51 * 1024 * 1024, "application/pdf"),
        # libmagic says inode/x-empty when it gets a path
        (b"", 0, "application/x-empty"),
    ],
    ids=["small", "large", "empty"],
)
def test_mime_type(tmp_path, content, size, mime):
    file = tmp_path / "file"
    with open(file, "wb") as f:
        f.write(content)
        f.truncate(size)
    (item,) = FileTypeExtractor().extract(FileSource(file, PurePosixPath("/file")))
    assert (item.kind, item.name, item.props) == ("MimeType", "mime", {"mime": mime})
