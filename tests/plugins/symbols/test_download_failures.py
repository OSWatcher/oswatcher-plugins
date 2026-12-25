"""Unit tests for the handling of failed PDB downloads (no network, no database)."""

from pathlib import PurePath
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError, URLError

import pytest

from plugins.plugins.symbols import SymbolsPlugin

BLOB = (PurePath("/Windows/System32/ntoskrnl.exe"), "hash")


def run_plugin(download_error):
    plugin = SymbolsPlugin()
    plugin.neogit = MagicMock()
    plugin._repository = MagicMock()
    plugin._repository.query_pe_blobs.return_value = [BLOB]
    with (
        patch("plugins.plugins.symbols.parse_code_view", return_value=("0" * 32, 1, "ntkrnlmp.pdb")),
        # pypeln workers are forked, so they inherit the patches
        patch("volatility3.framework.layers.resources.ResourceAccessor.open", side_effect=download_error),
    ):
        plugin.run(MagicMock())


@pytest.mark.parametrize("error", [URLError("timed out"), HTTPError("url", 503, "unavailable", None, None)])
def test_failed_download_fails_the_run(error):
    """The run must raise, otherwise it is recorded as done and never retried."""
    with pytest.raises(RuntimeError, match="1 PDB"):
        run_plugin(error)


def test_unpublished_pdb_is_not_a_failure():
    run_plugin(HTTPError("url", 404, "not found", None, None))
