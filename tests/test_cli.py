from pathlib import PurePosixPath
from unittest.mock import patch

import pytest
from click.testing import CliRunner
from neogit.resource import Report

from plugins.__main__ import runner


def run(*args, reports=None):
    """The result of the command, and how Neogit.extract was called"""
    with patch("plugins.__main__.Neogit") as neogit:
        neogit.return_value.extract.return_value = reports or {}
        result = CliRunner().invoke(runner, args)
    return result, neogit.return_value.extract.call_args


def test_all_extractors_run_by_default():
    result, call = run("extract", "commit")
    assert result.exit_code == 0
    commit, extractors, force, retry_unavailable = call.args
    assert commit == "commit"
    assert [e.manifest.name for e in extractors] == ["filetype", "winreg", "symbols", "symbols", "syscalls"]
    assert not force and not retry_unavailable


def test_some_extractors_and_the_flags():
    _, call = run("extract", "--force", "--retry-unavailable", "commit", "SYSCALLS", "filetype")
    _, extractors, force, retry_unavailable = call.args
    assert [e.manifest.name for e in extractors] == ["filetype", "syscalls"]
    assert force and retry_unavailable


def test_unknown_extractor_is_an_error():
    result, call = run("extract", "commit", "registry")
    assert result.exit_code != 0
    assert call is None


@pytest.mark.parametrize("failed, exit_code", [({}, 0), ({PurePosixPath("/a"): OSError("disk full")}, 1)])
def test_a_failed_file_fails_the_command(failed, exit_code):
    result, _ = run("extract", "commit", reports={"winreg": Report(1, 2, 3, failed), "filetype": Report()})
    assert result.exit_code == exit_code
    assert f"winreg: 1 extracted, 2 already done, 3 unavailable, {len(failed)} failed" in result.output
