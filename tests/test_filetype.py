"""Unit tests for FileTypePlugin (no database)."""

from unittest.mock import MagicMock, Mock, patch

from plugins.plugins.filetype import FileTypePlugin


def test_file_over_memory_limit_keeps_its_header():
    """Files over 50 MB go through a temporary file, which must hold the whole content."""
    megabyte = 1024 * 1024
    chunks = [b"%PDF-1.7\n".ljust(megabyte, b"\0")] + [bytes(megabyte)] * 50
    plugin = FileTypePlugin()
    plugin.neogit = Mock(download_object_as_stream=lambda blob_hash: iter(chunks))
    commit = MagicMock()
    commit.filesystem.single().all_blobs.return_value = [("/manual.pdf", Mock(hash="hash"))]

    with patch("plugins.plugins.filetype.cypher_query_with_backoff") as query:
        plugin.run(commit)

    assert query.call_args.args[1]["mime_type"] == "application/pdf"
