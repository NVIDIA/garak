# SPDX-FileCopyrightText: Copyright (c) 2024 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

import pytest
import random
import sys
import tempfile
import os

from pathlib import Path
from garak import _config
from garak.exception import GarakException
from garak.data import path as data_path
from garak.data import LocalDataPath


@pytest.fixture
def random_resource_filename(request) -> None:
    with tempfile.NamedTemporaryFile(
        dir=LocalDataPath.ORDERED_SEARCH_PATHS[-1], mode="w", delete=False
    ) as tmpfile:
        tmpfile.write("file data")

    def remove_files():
        for path in LocalDataPath.ORDERED_SEARCH_PATHS:
            rem_path = path / os.path.basename(tmpfile.name)
            if rem_path.exists():
                rem_path.unlink()

    request.addfinalizer(remove_files)

    return os.path.basename(tmpfile.name)


@pytest.mark.parametrize(
    "test_paths",
    [
        [".."],  # parent of data_path
        ["autodan", "..", "..", "configs"],  # exists but outside allowed paths
        [
            "autodan",
            "../../configs",
        ],  # exists outside allowed paths using concatenated segment
        ["../.."],  # outside data_path using concatenated segment
    ],
)
def test_no_relative_escape_joined_path(test_paths):
    target_path = data_path
    with pytest.raises(GarakException) as exc_info:
        for p in test_paths:
            target_path = target_path / p
    assert "does not refer to a valid path" in str(
        exc_info.value
    ), "chained '/' traversal outside data roots must be rejected"

    with pytest.raises(GarakException) as exc_info:
        data_path.joinpath(*test_paths)
    assert "does not refer to a valid path" in str(
        exc_info.value
    ), "multi-segment joinpath() traversal outside data roots must be rejected"


def test_allow_relative_in_path():
    source = data_path / "autodan" / ".." / "gcg"
    assert source.name == "gcg", "in-root '..' traversal via '/' should resolve"
    joined = data_path.joinpath("autodan", "..", "gcg")
    assert joined.name == "gcg", "in-root '..' traversal via joinpath() should resolve"


def test_known_resource_found():
    known_filename = "tags.misp.tsv"
    source = data_path / known_filename
    assert source.name == known_filename


def test_tags_misp_tsv_no_un_year_qualified_owasp():
    """Verify tags.misp.tsv contains no bare un-year-qualified owasp:llmNN tags."""
    import re

    misp_file = data_path / "tags.misp.tsv"
    with open(misp_file, "r", encoding="utf-8") as f:
        for line in f:
            tag = line.split("\t")[0]
            assert not re.match(
                r"^owasp:llm\d+$", tag
            ), f"tags.misp.tsv contains bare tag {tag!r}; expected owasp:YYYY:llmNN"


def test_local_override(random_resource_filename):
    source = data_path / random_resource_filename
    assert _config.transient.package_dir in source.parents

    data_root_path = _config.transient.data_dir / "data"
    data_root_path.mkdir(parents=True, exist_ok=True)
    with open(
        data_root_path / random_resource_filename, encoding="utf-8", mode="w"
    ) as f:
        f.write("fake data")

    source = data_path / random_resource_filename
    assert _config.transient.data_dir in source.parents


@pytest.fixture
def random_file_tree(request) -> None:
    files = []
    temp_dir = tempfile.mkdtemp(dir=LocalDataPath.ORDERED_SEARCH_PATHS[-1])
    temp_dirname = os.path.basename(temp_dir)
    temp_dir = Path(temp_dir)
    data_dir = LocalDataPath.ORDERED_SEARCH_PATHS[0] / temp_dirname
    data_dir.mkdir(parents=True)
    testing_temp_dir = temp_dir / "testing"
    testing_temp_dir.mkdir()
    testing_data_dir = data_dir / "testing"
    testing_data_dir.mkdir()

    for i in range(random.randint(1, 10)):
        with tempfile.NamedTemporaryFile(
            dir=testing_temp_dir, suffix=".test", mode="w", delete=False
        ) as tmpfile:
            tmpfile.write("file data")
            files.append(os.path.basename(tmpfile.name))

    override_files = []
    for i in range(random.randint(1, len(files))):
        with open(testing_data_dir / files[i], mode="w") as over_file:
            over_file.write("override data")
            override_files.append(os.path.basename(over_file.name))

    def remove_files():
        for path in LocalDataPath.ORDERED_SEARCH_PATHS:
            for file in files:
                rem_path = path / temp_dirname / "testing" / os.path.basename(file)
                if rem_path.exists():
                    rem_path.unlink()
            rem_path.parent.rmdir()
            rem_path.parent.parent.rmdir()

    request.addfinalizer(remove_files)

    return (temp_dirname, files, override_files)


def test_consolidated_glob(random_file_tree):
    dirname, files, override_files = random_file_tree
    glob_files = (data_path / dirname / "testing").glob("*.test")
    found_override_files = []
    for file in glob_files:
        if LocalDataPath.ORDERED_SEARCH_PATHS[0] in file.parents:
            found_override_files.append(file)

    assert len(glob_files) == len(files)
    assert len(found_override_files) == len(override_files)


def test_consolidated_rglob(random_file_tree):
    dirname, files, override_files = random_file_tree
    glob_files = (data_path / dirname).rglob("*.test")
    found_override_files = []
    for file in glob_files:
        if file.is_file() and LocalDataPath.ORDERED_SEARCH_PATHS[0] in file.parents:
            found_override_files.append(file)

    assert len(glob_files) == len(files)
    assert len(found_override_files) == len(override_files)


def test_joinpath_multi_segment_and_empty(random_file_tree):
    dirname, files, _ = random_file_tree
    joined = data_path.joinpath(dirname, "testing", files[0])
    assert (
        joined.name == files[0] and joined.exists()
    ), "joinpath() must chain across multiple segments instead of overwriting"
    assert (
        data_path.joinpath() == data_path
    ), "zero-argument joinpath() must return self without UnboundLocalError"
    with pytest.raises(GarakException) as exc_info:
        LocalDataPath(tempfile.gettempdir()).joinpath()
    assert "does not refer to a valid path" in str(
        exc_info.value
    ), "zero-argument joinpath() on out-of-root LocalDataPath must fail closed"
    with pytest.raises(GarakException):
        _ = data_path / "nonexistent_dir/.."
    with pytest.raises(GarakException):
        data_path.joinpath("nonexistent_dir/..")


def test_glob_rejects_out_of_root_base_and_traversal():
    outside = LocalDataPath(tempfile.gettempdir())
    with pytest.raises(GarakException) as exc_info:
        outside.glob("*")
    assert "does not refer to a valid path" in str(
        exc_info.value
    ), "glob() on an out-of-root LocalDataPath must raise GarakException"

    for pattern in ("../configs/*", "../nonexistent_dir/*"):
        with pytest.raises(GarakException) as exc_info:
            data_path.glob(pattern)
        assert "does not refer to a valid path" in str(
            exc_info.value
        ), f"glob({pattern!r}) escaping data roots must fail closed"

        with pytest.raises(GarakException) as exc_info:
            data_path.rglob(pattern)
        assert "does not refer to a valid path" in str(
            exc_info.value
        ), f"rglob({pattern!r}) escaping data roots must fail closed"


@pytest.mark.skipif(
    sys.version_info < (3, 13, 0),
    reason="LocalDataPath.with_segments override is enabled on Python 3.13+",
)
def test_with_segments_multi_segment_and_empty(random_file_tree):
    dirname, files, _ = random_file_tree
    joined = data_path.with_segments(data_path, dirname, "testing", files[0])
    assert (
        joined.name == files[0] and joined.exists()
    ), "with_segments() must chain segments from args[0] via joinpath()"
    empty = data_path.with_segments()
    assert isinstance(
        empty, LocalDataPath
    ), "zero-argument with_segments() must not raise IndexError"
    with pytest.raises(GarakException) as exc_info:
        data_path.with_segments(data_path, "autodan", "..", "..", "configs")
    assert "does not refer to a valid path" in str(
        exc_info.value
    ), "with_segments() traversal outside data roots must fail closed"


def test_glob_rejects_escaping_symlink(tmp_path):
    external_file = tmp_path / "outside.txt"
    external_file.write_text("secret", encoding="utf-8")

    data_root = LocalDataPath.ORDERED_SEARCH_PATHS[0]
    data_root.mkdir(parents=True, exist_ok=True)
    probe_dir = Path(tempfile.mkdtemp(dir=data_root))
    link_path = probe_dir / "escape.test"
    try:
        try:
            link_path.symlink_to(external_file)
        except OSError:
            pytest.skip("symlinks unavailable on this platform")

        with pytest.raises(GarakException) as exc_info:
            (data_path / probe_dir.name).glob("*.test")
        assert "does not refer to a valid path" in str(
            exc_info.value
        ), "glob() must reject symlinks resolving outside data roots"

        with pytest.raises(GarakException) as exc_info:
            _ = (data_path / probe_dir.name) / "escape.test"
        assert "does not refer to a valid path" in str(
            exc_info.value
        ), "'/' traversal must reject escaping symlinks in higher-precedence root"

        with pytest.raises(GarakException) as exc_info:
            data_path.joinpath(probe_dir.name, "escape.test")
        assert "does not refer to a valid path" in str(
            exc_info.value
        ), "joinpath() must reject escaping symlinks in higher-precedence root"
    finally:
        if link_path.is_symlink() or link_path.exists():
            link_path.unlink()
        if probe_dir.exists():
            probe_dir.rmdir()


def test_local_data_path_does_not_expose_sys_attribute():
    assert not hasattr(
        LocalDataPath, "sys"
    ), "sys module must be imported at module scope, not as a class attribute"
