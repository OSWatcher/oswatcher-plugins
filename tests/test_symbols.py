import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import PurePosixPath
from unittest.mock import patch
from urllib.error import HTTPError, URLError

import pytest
from neogit.resource import Unavailable
from volatility3.framework import constants

from plugins.plugins.symbols import SymbolsExtractor, parse_code_view, retrieve_pdb
from plugins.plugins.symbols_service import stabilize_anonymous_types
from tests.golden import DATA, FileSource, extract_lines, golden_lines

NTOSKRNL = "/Windows/System32/ntoskrnl.exe"
PDB_SIZE = 1024 * 1024


def test_stored_rows_are_the_ones_of_the_previous_implementation(tmp_path):
    isf = json.loads((DATA / "golden.isf.json").read_text())
    with (
        patch("plugins.plugins.symbols.parse_code_view", return_value=("0" * 32, 1, "ntkrnlmp.pdb")),
        patch("plugins.plugins.symbols.retrieve_pdb"),
        patch("plugins.plugins.symbols.PdbReader") as reader,
    ):
        reader.return_value.get_json.return_value = isf
        lines = extract_lines(SymbolsExtractor(), tmp_path, NTOSKRNL)
    assert lines == golden_lines("golden.isf.windows.rows")


def extract_with(download_error):
    with (
        patch("plugins.plugins.symbols.parse_code_view", return_value=("0" * 32, 1, "ntkrnlmp.pdb")),
        patch("volatility3.framework.layers.resources.ResourceAccessor.open", side_effect=download_error),
    ):
        list(SymbolsExtractor().extract(FileSource(DATA, PurePosixPath(NTOSKRNL))))


@pytest.mark.parametrize("error", [URLError("timed out"), HTTPError("url", 503, "unavailable", None, None)])
def test_a_failed_download_is_tried_again(error):
    with pytest.raises(type(error)):
        extract_with(error)


def test_an_unpublished_pdb_is_unavailable():
    with pytest.raises(Unavailable, match="not published"):
        extract_with(HTTPError("url", 404, "not found", None, None))


def test_a_file_that_is_not_a_pe_is_unavailable(tmp_path):
    (tmp_path / "ntoskrnl.exe").write_bytes(b"PA30 binary patch")
    with pytest.raises(Unavailable):
        parse_code_view(str(tmp_path / "ntoskrnl.exe"))


@pytest.fixture
def slow_symbol_server(tmp_path, monkeypatch):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", str(PDB_SIZE))
            self.end_headers()
            self.wfile.write(bytes(PDB_SIZE // 2))
            time.sleep(0.5)
            self.wfile.write(bytes(PDB_SIZE // 2))

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.handle_error = lambda *args: None  # clients close the connection once the file is cached
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr(constants, "CACHE_PATH", str(tmp_path))
    monkeypatch.setattr(
        "volatility3.framework.symbols.windows.pdbconv.constants.SYMBOL_SERVER_URL",
        f"http://127.0.0.1:{server.server_port}",  # noqa: E231
    )
    yield
    server.shutdown()
    server.server_close()


def test_concurrent_download_waits_for_the_full_file(slow_symbol_server, tmp_path):
    first = threading.Thread(target=retrieve_pdb, args=("0" * 32, 1, "ntkrnlmp.pdb"))
    first.start()
    while first.is_alive() and not list(tmp_path.glob("*.cache")):
        time.sleep(0.01)

    retrieve_pdb("0" * 32, 1, "ntkrnlmp.pdb")

    (cached_pdb,) = tmp_path.glob("*.cache")
    assert cached_pdb.stat().st_size == PDB_SIZE
    first.join()


class TestStabilizeAnonymousTypes:
    """Tests for stabilize_anonymous_types function."""

    @staticmethod
    def make_pdb(inner: str, outer: str, enum: str, inner_size: int = 4):
        """PDB JSON where _VACB uses an anonymous union, which itself uses an anonymous struct and enum."""
        return {
            "symbols": {},
            "enums": {enum: {"base": "int", "size": 4, "constants": {"A": 0, "B": 1}}},
            "user_types": {
                inner: {
                    "kind": "struct",
                    "size": inner_size,
                    "fields": {"name": {"offset": 0, "type": {"kind": "enum", "name": enum}}},
                },
                outer: {
                    "kind": "union",
                    "size": 8,
                    "fields": {
                        "u": {
                            "offset": 0,
                            "type": {"kind": "array", "count": 2, "subtype": {"kind": "struct", "name": inner}},
                        }
                    },
                },
                "_VACB": {
                    "kind": "struct",
                    "size": 8,
                    "fields": {"Overlay": {"offset": 0, "type": {"kind": "union", "name": outer}}},
                },
            },
        }

    def test_same_types_get_same_names_in_every_build(self):
        """Should not depend on the type index."""
        first = self.make_pdb("__unnamed_1463", "__unnamed_1466", "__unnamed_1460")
        second = self.make_pdb("__unnamed_2a01", "__unnamed_2a04", "__unnamed_29ff")

        assert stabilize_anonymous_types(first) == stabilize_anonymous_types(second)

    def test_definitions_and_references_stay_linked(self):
        """Should rename a type and its references the same way."""
        result = stabilize_anonymous_types(self.make_pdb("__unnamed_1463", "__unnamed_1466", "__unnamed_1460"))

        overlay = result["user_types"]["_VACB"]["fields"]["Overlay"]["type"]["name"]
        inner = result["user_types"][overlay]["fields"]["u"]["type"]["subtype"]["name"]
        enum = result["user_types"][inner]["fields"]["name"]["type"]["name"]
        assert result["enums"][enum]["constants"] == {"A": 0, "B": 1}
        assert len(result["user_types"]) == 3

    def test_nested_change_renames_every_level(self):
        """Should give another name when the content of a nested anonymous type changes."""
        first = stabilize_anonymous_types(self.make_pdb("__unnamed_1", "__unnamed_2", "__unnamed_3"))
        second = stabilize_anonymous_types(self.make_pdb("__unnamed_1", "__unnamed_2", "__unnamed_3", inner_size=8))

        assert first["user_types"]["_VACB"] != second["user_types"]["_VACB"]

    def test_field_order_is_part_of_the_name(self):
        """Should not merge types whose struct hashes differ."""
        fields = {name: {"offset": 0, "type": {"kind": "base", "name": "int"}} for name in ("a", "b")}
        unions = {
            "__unnamed_1": {"kind": "union", "size": 4, "fields": fields},
            "__unnamed_2": {"kind": "union", "size": 4, "fields": dict(reversed(fields.items()))},
        }

        result = stabilize_anonymous_types({"enums": {}, "user_types": unions})

        assert len(result["user_types"]) == 2
