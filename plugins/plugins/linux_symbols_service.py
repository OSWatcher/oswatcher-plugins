# Copyright 2021-2026 Mathieu Tarral
# SPDX-License-Identifier: Apache-2.0

"""Debug symbols of Ubuntu kernels

- Finding the debug package of a kernel on ddebs.ubuntu.com
- Extracting vmlinux from it
- Parsing DWARF debug info via dwarf2json (Volatility Foundation Go binary)
"""

import json
import re
import subprocess
import tarfile
import tempfile
from itertools import accumulate
from pathlib import Path
from typing import Any, Dict, List, Optional

import requests
from neogit.resource import Unavailable

from plugins.linux_kernel import Kernel

POOL_URL = "http://ddebs.ubuntu.com/pool/main/l"

RELEASE_PATTERN = re.compile(r"(\d+\.\d+)\.\d+-\d+-(.+)")
# the build number of the package: #45-Ubuntu, #45~22.04.1-Ubuntu for a kernel backported to 22.04
BUILD_PATTERN = re.compile(r"#(\S+)-Ubuntu ")


def debug_package_urls(kernel: Kernel) -> List[str]:
    """Where the debug package of a kernel can be. The source package that built it is not known

    Only the unsigned package has the vmlinux, the signed variant is a stub.
    """
    release = RELEASE_PATTERN.fullmatch(kernel.release)
    build = BUILD_PATTERN.match(kernel.version)
    if not release or not build:
        raise Unavailable(f"not an Ubuntu kernel: {kernel.release} {kernel.version}")
    series, flavor = release.groups()
    abi = kernel.release.removesuffix(f"-{flavor}")
    package = f"linux-image-unsigned-{kernel.release}-dbgsym_{abi}.{build[1]}_{kernel.arch}.ddeb"
    sources = ["linux", f"linux-hwe-{series}", "linux-hwe", "linux-hwe-edge"]
    # aws, lowlatency-64k, nvidia-tegra-igx-rt: the source package can have the name of a part of the flavor
    for name in accumulate(flavor.split("-"), "{}-{}".format):
        sources += [f"linux-{name}{suffix}" for suffix in ("", f"-{series}", f"-hwe-{series}", "-edge")]
    return [f"{POOL_URL}/{source}/{package}" for source in sources]


def find_debug_package(kernel: Kernel) -> str:
    for url in debug_package_urls(kernel):
        response = requests.head(url, timeout=60)
        if response.status_code != 404:
            response.raise_for_status()
            return url
    raise Unavailable(f"no debug package for {kernel.release} {kernel.version}")


def download(url: str, output: Path):
    with requests.get(url, timeout=300, stream=True) as response:
        response.raise_for_status()
        with open(output, "wb") as f:
            for chunk in response.iter_content(chunk_size=1024 * 1024):
                f.write(chunk)


def extract_vmlinux_from_ddeb(ddeb_path: Path, output_dir: Path) -> Path:
    """Extract vmlinux from ddeb archive.

    ddeb structure:
      - ddeb is an ar archive
      - Contains data.tar.xz (or data.tar.zst)
      - vmlinux is at usr/lib/debug/boot/vmlinux-*

    Args:
        ddeb_path: Path to downloaded ddeb file
        output_dir: Directory to extract vmlinux to

    Returns:
        Path to extracted vmlinux file

    Raises:
        ValueError: If vmlinux not found in archive
    """
    # Extract data.tar from ar archive using ar command
    # ar archives are simple and ar is universally available
    result = subprocess.run(
        ["ar", "-t", str(ddeb_path)],
        capture_output=True,
        text=True,
        check=True,
    )
    archive_members = result.stdout.strip().split("\n")

    # Find data.tar.* file
    data_tar_name = None
    for member in archive_members:
        if member.startswith("data.tar"):
            data_tar_name = member
            break

    if not data_tar_name:
        raise ValueError(f"No data.tar found in ddeb: {ddeb_path}")

    # Extract data.tar to temp location
    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir_path = Path(tmpdir)
        subprocess.run(
            ["ar", "-x", str(ddeb_path), data_tar_name],
            cwd=tmpdir_path,
            check=True,
        )

        data_tar_path = tmpdir_path / data_tar_name

        # tarfile doesn't support zstd until Python 3.14, decompress first
        if data_tar_name.endswith(".zst"):
            plain_tar_path = tmpdir_path / "data.tar"
            subprocess.run(
                ["zstd", "-d", str(data_tar_path), "-o", str(plain_tar_path)],
                check=True,
            )
            data_tar_path = plain_tar_path

        # Open data.tar (handles .xz, .gz, .bz2 and plain tar)
        with tarfile.open(data_tar_path, "r:*") as tar:
            # Find vmlinux file
            vmlinux_member: Optional[tarfile.TarInfo] = None
            tar_members: List[tarfile.TarInfo] = tar.getmembers()
            for tar_entry in tar_members:
                if tar_entry.name.endswith("/vmlinux") or "/boot/vmlinux-" in tar_entry.name:
                    if tar_entry.isfile():
                        vmlinux_member = tar_entry
                        break

            if vmlinux_member is None:
                # List all members for debugging
                members_list = [m.name for m in tar_members][:20]
                raise ValueError(f"Could not find vmlinux in ddeb. Members: {members_list}")

            # Extract vmlinux
            vmlinux_member.name = Path(vmlinux_member.name).name  # Flatten path
            tar.extract(vmlinux_member, path=output_dir)
            return output_dir / vmlinux_member.name


# --- DWARF/Symbol Parsing with dwarf2json ---


def run_dwarf2json(vmlinux_path: Path) -> Dict[str, Any]:
    """Run dwarf2json on vmlinux and return parsed ISF JSON.

    dwarf2json is a Go binary from the Volatility Foundation that extracts
    DWARF debug info into the Volatility3 Intermediate Symbol Format (ISF).

    Args:
        vmlinux_path: Path to vmlinux ELF file with debug symbols

    Returns:
        Dictionary with keys: "symbols", "user_types", "enums", "base_types", "metadata"

    Raises:
        FileNotFoundError: If dwarf2json binary is not found on PATH
        RuntimeError: If dwarf2json exits with non-zero status
    """
    try:
        proc = subprocess.Popen(
            ["dwarf2json", "linux", "--elf", str(vmlinux_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except FileNotFoundError:
        raise FileNotFoundError(
            "dwarf2json not found on PATH. " "Install from https://github.com/volatilityfoundation/dwarf2json"
        )

    stdout_bytes, stderr_bytes = proc.communicate()

    if proc.returncode != 0:
        stderr = stderr_bytes.decode("utf-8", errors="replace")
        raise RuntimeError(f"dwarf2json failed with exit code {proc.returncode}: {stderr}")

    return json.loads(stdout_bytes)
