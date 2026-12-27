import gzip
import struct

import pytest
from neogit.resource import Unavailable

from plugins.linux_kernel import read_kernel

BANNER = b"6.8.0-45-generic (buildd@lcy02-amd64-115) #45-Ubuntu SMP PREEMPT_DYNAMIC Fri Aug 30 12:02:04 UTC 2024"
LINUX_BANNER = (
    b"Linux version 6.8.0-45-generic (buildd@bos03-arm64-013) (aarch64-linux-gnu-gcc-13 (Ubuntu 13.2.0-23ubuntu4) "
    b"13.2.0, GNU ld (GNU Binutils for Ubuntu) 2.42) #45-Ubuntu SMP PREEMPT_DYNAMIC Fri Aug 30 12:02:04 UTC 2024\n"
)


def pe(machine: int) -> bytearray:
    """The smallest EFI stub that lief accepts"""
    image = bytearray(0x4000)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 0x3C, 0x40)
    struct.pack_into("<4sHHIIIHH", image, 0x40, b"PE\0\0", machine, 0, 0, 0, 0, 0xF0, 0x0202)
    struct.pack_into("<H", image, 0x58, 0x20B)
    return image


def elf(machine: int) -> bytearray:
    image = bytearray(0x1000)
    image[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HH", image, 16, 2, machine)
    return image


def x86_image(banner: bytes) -> bytearray:
    image = pe(0x8664)
    image[0x202:0x206] = b"HdrS"
    struct.pack_into("<H", image, 0x20E, 0x1000)
    image[0x1200 : 0x1200 + len(banner)] = banner
    return image


def raw_arm64_image() -> bytearray:
    image = pe(0xAA64)
    image[0x1000 : 0x1000 + len(LINUX_BANNER)] = LINUX_BANNER
    return image


def zboot_arm64_image() -> bytearray:
    payload = gzip.compress(bytes(100) + LINUX_BANNER + bytes(100))
    image = pe(0xAA64)
    image[4:8] = b"zimg"
    struct.pack_into("<II", image, 8, 0x1000, len(payload))
    image[0x1000 : 0x1000 + len(payload)] = payload
    return image


@pytest.mark.parametrize(
    "image, arch",
    [
        (x86_image(BANNER), "amd64"),
        (raw_arm64_image(), "arm64"),
        (zboot_arm64_image(), "arm64"),
        (elf(0x3E) + LINUX_BANNER, "amd64"),
    ],
    ids=["bzImage", "arm64 Image", "arm64 zboot", "vmlinux"],
)
def test_read_kernel(tmp_path, image, arch):
    (tmp_path / "vmlinuz").write_bytes(image)
    kernel = read_kernel(tmp_path / "vmlinuz")
    assert kernel.release == "6.8.0-45-generic"
    assert kernel.version.startswith("#45-Ubuntu SMP PREEMPT_DYNAMIC Fri Aug 30")
    assert kernel.arch == arch


@pytest.mark.parametrize(
    "image", [b"", b"#!/bin/sh\n", elf(0x3E), LINUX_BANNER], ids=["empty", "script", "no version", "no format"]
)
def test_other_files_are_unavailable(tmp_path, image):
    (tmp_path / "vmlinuz").write_bytes(image)
    with pytest.raises(Unavailable):
        read_kernel(tmp_path / "vmlinuz")
