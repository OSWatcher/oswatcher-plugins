import json
from pathlib import PurePosixPath

import pytest
from neogit.resource import Unavailable

from plugins.linux_kernel import Kernel
from plugins.plugins import syscalls
from plugins.plugins.syscalls import SyscallsExtractor, parse_syscalls
from tests.golden import DATA, FileSource

TABLE = """\
# 64-bit system call numbers and entry vectors
#
0\tcommon\tread\t\t\t__x64_sys_read
4       common  stat                    sys_newstat
15\t64\trt_sigreturn\t\t__x64_sys_rt_sigreturn/ptregs
39 common getpid sys_getpid

134\t64\tuselib
512\tx32\trt_sigaction\t\tcompat_sys_rt_sigaction
"""
HEADER = """
asmlinkage long sys_read(unsigned int fd, char __user *buf, size_t count);
asmlinkage long sys_stat(const char __user *filename, struct __old_kernel_stat __user *statbuf);
asmlinkage long sys_newstat(const char __user *filename,
\t\t\t\tstruct stat __user *statbuf);
asmlinkage long sys_getpid(void);
"""


def test_parse_syscalls():
    items = list(parse_syscalls(TABLE, HEADER))
    assert {item.kind for item in items} == {"Syscall"}
    assert {item.name: item.props for item in items} == {
        "read": {
            "index": 0,
            "entry_point": "sys_read",
            "parameters": json.dumps(["unsigned int fd", "char *buf", "size_t count"]),
        },
        "stat": {
            "index": 4,
            "entry_point": "sys_newstat",
            "parameters": json.dumps(["const char *filename", "struct stat *statbuf"]),
        },
        "rt_sigreturn": {"index": 15, "entry_point": "sys_rt_sigreturn"},
        "getpid": {"index": 39, "entry_point": "sys_getpid", "parameters": "[]"},
        "uselib": {"index": 134, "entry_point": "sys_uselib"},
    }


def test_an_unknown_table_format_is_an_error():
    with pytest.raises(ValueError):
        list(parse_syscalls("read = 0", HEADER))


def extract(monkeypatch, release, sources, arch="amd64"):
    monkeypatch.setattr(syscalls, "read_kernel", lambda path: Kernel(release, "#1 SMP", arch))
    monkeypatch.setattr(syscalls, "fetch_source", lambda version, path: sources.get((version, path)))
    source = FileSource(DATA, PurePosixPath(f"/boot/vmlinuz-{release}"))
    return [item.name for item in SyscallsExtractor().extract(source)]


@pytest.mark.parametrize("path", syscalls.TABLE_PATHS)
def test_the_table_is_the_one_of_the_upstream_version(monkeypatch, path):
    sources = {("v6.1", path): TABLE, ("v6.1", syscalls.HEADER_PATH): HEADER}
    assert "read" in extract(monkeypatch, "6.1.0-9-amd64", sources)


def test_unknown_versions_and_architectures_are_unavailable(monkeypatch):
    sources = {("v2.6", syscalls.HEADER_PATH): HEADER}
    with pytest.raises(Unavailable, match="v2.6"):
        extract(monkeypatch, "2.6.32-38-generic", sources)
    with pytest.raises(Unavailable, match="arm64"):
        extract(monkeypatch, "6.1.0-9-arm64", {}, arch="arm64")
