from pathlib import PurePosixPath

import pytest
from neogit.resource import Unavailable

from plugins.plugins.registry import WinRegExtractor
from tests.golden import DATA, FileSource, extract_lines, golden_lines

SYSTEM = "/Windows/System32/config/SYSTEM"


def test_stored_rows_are_the_ones_of_the_previous_implementation():
    # see data/make_hive.py for what is in this hive
    assert extract_lines(WinRegExtractor(), DATA / "golden.hive", SYSTEM) == golden_lines("golden.hive.rows")


@pytest.fixture(scope="module")
def keys():
    """The children of the root key of golden.hive"""
    (root,) = WinRegExtractor().extract(FileSource(DATA / "golden.hive", PurePosixPath(SYSTEM)))
    return {key.name: list(key.children) for key in root.children}


def test_values_are_decoded(keys):
    values = {item.name: (item.props["type"], item.props["value"]) for item in keys["Types"]}
    assert values["(default)"] == ("REG_SZ", "the default value")
    # stored in place of the offset of the data
    assert values["inline sz"] == ("REG_SZ", "a")
    assert values["empty sz"] == ("REG_SZ", "")
    assert values["empty multi"] == ("REG_MULTI_SZ", "[]")
    assert values["inline binary"] == ("REG_BINARY", "0100")
    assert values["dword"] == ("REG_DWORD", "4294967295")
    assert values["qword above 2^63"] == ("REG_QWORD", "18446744073709551615")


def test_long_value_is_stored_short_but_hashed_in_full(keys):
    before, after = keys["Long"]
    assert before.props["value"] == after.props["value"] == "01" * 128
    hash_value = WinRegExtractor.manifest.hashers["WinRegValue"]
    renamed = after.content.replace("binary b", "binary a")
    assert hash_value(before.props, before.content, ()) != hash_value(after.props, renamed, ())


def test_subkey_and_value_with_the_same_name_are_both_there(keys):
    """EventLog/Security holds both a subkey and a value named Security"""
    assert [(item.kind, item.name) for item in keys["Security"]] == [
        ("WinRegKey", "Security"),
        ("WinRegValue", "Security"),
        ("WinRegValue", "A"),
    ]


@pytest.mark.parametrize(
    "path, name",
    [
        ("/Windows/System32/config/SOFTWARE", "SOFTWARE"),
        ("/WINDOWS/system32/config/default", ".Default"),
        ("/WINNT/system32/config/software", "SOFTWARE"),
        ("/Boot/BCD", "BCD00000000"),
        ("/EFI/Microsoft/Boot/BCD", "BCD00000000"),
    ],
)
def test_hives_are_found_whatever_the_case(path, name):
    extractor = WinRegExtractor()
    assert extractor.select.matches(PurePosixPath(path))
    (root,) = extractor.extract(FileSource(DATA / "golden.hive", PurePosixPath(path)))
    assert root.name == name


def test_other_files_are_not_selected():
    select = WinRegExtractor.select
    assert not select.matches(PurePosixPath("/Windows/System32/config/RegBack/SYSTEM"))
    assert not select.matches(PurePosixPath("/Windows/System32/config/SYSTEM.LOG"))


@pytest.mark.parametrize("content", [b"", b"not a hive" * 1000])
def test_a_file_that_is_not_a_hive_is_unavailable(tmp_path, content):
    (tmp_path / "SYSTEM").write_bytes(content)
    with pytest.raises(Unavailable):
        list(WinRegExtractor().extract(FileSource(tmp_path / "SYSTEM", PurePosixPath(SYSTEM))))


def test_a_corrupted_hive_is_a_failure(tmp_path):
    # the root key is in the first half
    hive = (DATA / "golden.hive").read_bytes()
    (tmp_path / "SYSTEM").write_bytes(hive[: len(hive) // 2])
    with pytest.raises(Exception) as error:
        extract_lines(WinRegExtractor(), tmp_path / "SYSTEM", SYSTEM)
    assert not isinstance(error.value, Unavailable)
