"""Unit tests for the error handling of WinRegistryPlugin (no database)."""

from unittest.mock import MagicMock, patch

import pytest
from regipy.exceptions import RegistryParsingException

from plugins.plugins.registry import HIVE_MAPPING, WinRegistryPlugin


def test_corrupted_hive_does_not_stop_the_others():
    plugin = WinRegistryPlugin()
    plugin.neogit = MagicMock()
    dumped = []

    def dump_hive(hive_path, *args):
        if hive_path.name == "SAM":
            raise RegistryParsingException("bad value")
        dumped.append(hive_path)

    with (
        patch.object(WinRegistryPlugin, "get_blob_ignoring_case"),
        patch.object(WinRegistryPlugin, "dump_hive", side_effect=dump_hive),
    ):
        # raises, so that the run is not recorded
        with pytest.raises(RuntimeError, match="SAM"):
            plugin.run(MagicMock())

    assert len(dumped) == len([path for path in HIVE_MAPPING if path.name != "SAM"])
