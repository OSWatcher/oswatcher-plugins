"""Unit tests for the download of PDBs (local HTTP server, no database)."""

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import PurePath
from unittest.mock import MagicMock, patch

import pytest
from volatility3.framework import constants

from plugins.plugins.symbols import SymbolsPlugin, retrieve_pdb

PDB_SIZE = 1024 * 1024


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
        f"http://127.0.0.1:{server.server_port}",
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


def test_blob_at_several_paths_is_processed_once():
    plugin = SymbolsPlugin()
    plugin._repository = MagicMock()
    plugin._repository.query_pe_blobs.return_value = [
        (PurePath("/Windows/System32/ntoskrnl.exe"), "hash"),
        (PurePath("/Windows/WinSxS/amd64_microsoft-windows-os-kernel/ntoskrnl.exe"), "hash"),
    ]

    with patch("plugins.plugins.symbols.pl.process.map", return_value=[]) as process_map:
        plugin.run(MagicMock())

    first_stage_input = process_map.call_args_list[0].args[1]
    assert [blob_hash for _, blob_hash in first_stage_input] == ["hash"]
