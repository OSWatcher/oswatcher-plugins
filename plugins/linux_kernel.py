# Copyright 2021-2026 Mathieu Tarral
# SPDX-License-Identifier: Apache-2.0

"""What a Linux kernel image tells about itself"""

import re
import struct
import zlib
from pathlib import Path

import lief
from attrs import frozen
from neogit.resource import Unavailable

# "6.8.0-45-generic (buildd@lcy02-amd64-115) #45-Ubuntu SMP PREEMPT_DYNAMIC Fri Aug 30 12:02:04 UTC 2024"
BANNER_PATTERN = re.compile(r"(\d+\.\d+\S*) \(.*?\) (#.+)")

# by the name of lief, for an ELF or a PE
DEBIAN_ARCHS = {
    "x86_64": "amd64",
    "amd64": "amd64",
    "aarch64": "arm64",
    "arm64": "arm64",
    "arm": "armhf",
    "i386": "i386",
}


@frozen
class Kernel:
    # uname -r: 6.8.0-45-generic
    release: str
    # uname -v: #45-Ubuntu SMP PREEMPT_DYNAMIC Fri Aug 30 12:02:04 UTC 2024
    version: str
    # Debian name: amd64, arm64
    arch: str


def read_kernel(path: Path) -> Kernel:
    """Raises Unavailable if the file is not a kernel, or in an unsupported format"""
    match = BANNER_PATTERN.match(_banner(path.read_bytes()).decode("ascii", errors="replace"))
    if not match:
        raise Unavailable("no kernel version in this file")
    return Kernel(release=match[1], version=match[2], arch=_arch(path))


def _banner(image: bytes) -> bytes:
    if image[0x202:0x206] == b"HdrS":
        # x86: https://docs.kernel.org/arch/x86/boot.html
        (offset,) = struct.unpack_from("<H", image, 0x20E)
        return image[0x200 + offset :].split(b"\0", 1)[0]
    if image[4:8] == b"zimg":
        # EFI zboot, the format of arm64: https://docs.kernel.org/arch/arm64/booting.html
        offset, size = struct.unpack_from("<II", image, 8)
        image = image[offset : offset + size]
        if image[:2] == b"\x1f\x8b":
            image = zlib.decompressobj(wbits=31).decompress(image)
    match = re.search(rb"Linux version (\d[^\n\0]+)", image)
    return match[1] if match else b""


def _arch(path: Path) -> str:
    binary = lief.parse(str(path))
    # an ELF, or an image with an EFI stub, which is a PE
    if isinstance(binary, lief.ELF.Binary):
        machine = str(binary.header.machine_type).lower()
    elif isinstance(binary, lief.PE.Binary):
        machine = str(binary.header.machine).lower()
    else:
        raise Unavailable("unsupported kernel image format")
    # "arch.x86_64", "machine_types.amd64"
    try:
        return DEBIAN_ARCHS[machine.rsplit(".", 1)[-1]]
    except KeyError:
        raise Unavailable(f"unsupported architecture {machine}") from None
