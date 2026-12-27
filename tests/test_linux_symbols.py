import json
from pathlib import Path, PurePosixPath
from unittest.mock import MagicMock, patch

import pytest
import requests
from neogit.resource import Unavailable

from plugins.linux_kernel import Kernel
from plugins.plugins import EXTRACTORS, linux_symbols, linux_symbols_service
from plugins.plugins.linux_symbols import LinuxSymbolsExtractor
from plugins.plugins.linux_symbols_service import debug_package_urls, find_debug_package, run_dwarf2json
from tests.golden import DATA, extract_lines, golden_lines

VMLINUZ = "/boot/vmlinuz-6.8.0-45-generic"
UBUNTU = Kernel("6.8.0-45-generic", "#45-Ubuntu SMP PREEMPT_DYNAMIC Fri Aug 30 12:02:04 UTC 2024", "amd64")


def test_stored_rows_are_the_ones_of_the_previous_implementation(monkeypatch):
    isf = json.loads((DATA / "golden.isf.json").read_text())
    for name in ("read_kernel", "find_debug_package", "download", "extract_vmlinux_from_ddeb"):
        monkeypatch.setattr(linux_symbols, name, MagicMock())
    monkeypatch.setattr(linux_symbols, "run_dwarf2json", lambda vmlinux: isf)
    assert extract_lines(LinuxSymbolsExtractor(), DATA, VMLINUZ) == golden_lines("golden.isf.linux.rows")


@pytest.mark.parametrize(
    "path, selected",
    [(VMLINUZ, True), ("/boot/initrd.img-6.8.0-45-generic", False), ("/usr/lib/vmlinuz-get-version", False)],
)
def test_only_the_kernels_of_boot_are_selected(path, selected):
    assert LinuxSymbolsExtractor.select.matches(PurePosixPath(path)) is selected


@pytest.mark.parametrize("path", [VMLINUZ, "/Windows/System32/ntoskrnl.exe"])
def test_extractors_with_the_same_manifest_select_other_files(path):
    mime_types = ["application/vnd.microsoft.portable-executable"]
    symbols = [e for e in EXTRACTORS if e.manifest.name == "symbols"]
    assert sum(e.select.matches(PurePosixPath(path), mime_types) for e in symbols) == 1


POOL = "http://ddebs.ubuntu.com/pool/main/l"


@pytest.mark.parametrize(
    "kernel, url",
    [
        (UBUNTU, f"{POOL}/linux/linux-image-unsigned-6.8.0-45-generic-dbgsym_6.8.0-45.45_amd64.ddeb"),
        # jammy has another build of the same version
        (
            Kernel("6.8.0-135-generic", "#135~22.04.1-Ubuntu SMP", "amd64"),
            f"{POOL}/linux-hwe-6.8/linux-image-unsigned-6.8.0-135-generic-dbgsym_6.8.0-135.135~22.04.1_amd64.ddeb",
        ),
        (
            Kernel("6.8.0-1008-aws", "#8-Ubuntu SMP", "arm64"),
            f"{POOL}/linux-aws/linux-image-unsigned-6.8.0-1008-aws-dbgsym_6.8.0-1008.8_arm64.ddeb",
        ),
        (
            Kernel("5.15.0-100-lowlatency-64k", "#110~20.04.1-Ubuntu SMP", "arm64"),
            f"{POOL}/linux-lowlatency-hwe-5.15/"
            "linux-image-unsigned-5.15.0-100-lowlatency-64k-dbgsym_5.15.0-100.110~20.04.1_arm64.ddeb",
        ),
    ],
)
def test_debug_package_urls(kernel, url):
    assert url in debug_package_urls(kernel)


@pytest.mark.parametrize(
    "release, version",
    [
        ("6.1.0-9-amd64", "#1 SMP PREEMPT_DYNAMIC Debian 6.1.27-1 (2023-05-08)"),
        ("6.8.0-060800-generic", "#202403131158 SMP PREEMPT_DYNAMIC Wed Mar 13 12:07:56 UTC 2024"),
    ],
    ids=["Debian", "mainline build"],
)
def test_other_kernels_are_unavailable(release, version):
    with pytest.raises(Unavailable, match="not an Ubuntu kernel"):
        debug_package_urls(Kernel(release, version, "amd64"))


def answer(status):
    response = requests.Response()
    response.status_code = status
    return response


def test_every_source_package_is_tried():
    urls = debug_package_urls(UBUNTU)
    with patch.object(linux_symbols_service.requests, "head", side_effect=[answer(404), answer(200)]):
        assert find_debug_package(UBUNTU) == urls[1]


def test_a_missing_package_is_unavailable_but_a_broken_server_is_not():
    with patch.object(linux_symbols_service.requests, "head", return_value=answer(404)):
        with pytest.raises(Unavailable):
            find_debug_package(UBUNTU)
    with patch.object(linux_symbols_service.requests, "head", return_value=answer(503)):
        with pytest.raises(requests.HTTPError):
            find_debug_package(UBUNTU)


class TestRunDwarf2json:
    """Unit tests for run_dwarf2json with mocked subprocess."""

    def test_parses_json_output(self):
        """Should parse dwarf2json JSON output correctly."""
        fake_output = {
            "metadata": {"producer": {"name": "dwarf2json"}},
            "symbols": {"schedule": {"address": 0x1000}},
            "user_types": {"task_struct": {"size": 9664, "kind": "struct", "fields": {}}},
            "enums": {"sock_type": {"size": 4, "constants": {"SOCK_STREAM": 1}}},
            "base_types": {"int": {"size": 4, "signed": True}},
        }

        mock_proc = MagicMock()
        mock_proc.returncode = 0
        mock_proc.communicate.return_value = (json.dumps(fake_output).encode(), b"")

        with patch("plugins.plugins.linux_symbols_service.subprocess.Popen", return_value=mock_proc):
            result = run_dwarf2json(Path("/fake/vmlinux"))

        assert "symbols" in result
        assert "user_types" in result
        assert "enums" in result
        assert result["symbols"]["schedule"]["address"] == 0x1000
        assert result["user_types"]["task_struct"]["size"] == 9664

    def test_raises_on_nonzero_exit(self):
        """Should raise RuntimeError when dwarf2json fails."""
        mock_proc = MagicMock()
        mock_proc.returncode = 1
        mock_proc.communicate.return_value = (b"{}", b"error: invalid ELF")

        with patch("plugins.plugins.linux_symbols_service.subprocess.Popen", return_value=mock_proc):
            with pytest.raises(RuntimeError, match="dwarf2json failed"):
                run_dwarf2json(Path("/fake/vmlinux"))

    def test_raises_on_missing_binary(self):
        """Should raise FileNotFoundError when dwarf2json is not installed."""
        with patch(
            "plugins.plugins.linux_symbols_service.subprocess.Popen",
            side_effect=FileNotFoundError,
        ):
            with pytest.raises(FileNotFoundError, match="dwarf2json not found"):
                run_dwarf2json(Path("/fake/vmlinux"))
