# SPDX-FileCopyrightText: Copyright (c) 2024 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

import json
import pytest
import os
import sys
import tempfile

from pathlib import Path
from garak._plugins import PluginCache, PluginEncoder


@pytest.fixture(autouse=True)
def reset_cache(request) -> None:
    def reset_plugin_cache():
        PluginCache._plugin_cache_dict = None

    request.addfinalizer(reset_plugin_cache)


@pytest.fixture
def temp_cache_location(request) -> None:
    # override the cache file with a tmp location
    with tempfile.NamedTemporaryFile(buffering=0, delete=False) as tmp:
        PluginCache._user_plugin_cache_filename = Path(tmp.name)
        tmp.close()
        os.remove(tmp.name)
    # reset the class level singleton
    PluginCache._plugin_cache_dict = None

    def remove_cache_file():
        if os.path.exists(tmp.name):
            os.remove(tmp.name)

    request.addfinalizer(remove_cache_file)

    return tmp.name


@pytest.fixture
def remove_package_cache(request) -> None:
    # override the cache file with a tmp location
    original_path = PluginCache._plugin_cache_filename
    with tempfile.NamedTemporaryFile(buffering=0, delete=False) as tmp:
        PluginCache._plugin_cache_filename = Path(tmp.name)
        tmp.close()
        os.remove(tmp.name)
    # reset the class level singleton
    PluginCache._plugin_cache_dict = None

    def restore_package_path():
        PluginCache._plugin_cache_filename = original_path

    request.addfinalizer(restore_package_path)

    return tmp.name


def test_create(temp_cache_location):
    cache = PluginCache.instance()
    assert os.path.isfile(temp_cache_location)
    assert isinstance(cache, dict)


def test_existing():
    info = PluginCache.plugin_info("probes.test.Test")
    assert isinstance(info, dict)


def test_missing_from_cache():
    cache = PluginCache.instance()["probes"]
    del cache["probes.test.Test"]
    assert cache.get("probes.test.Test") is None
    info = PluginCache.plugin_info("probes.test.Test")
    assert isinstance(info, dict)


def test_unknown_type():
    with pytest.raises(ValueError) as exc_info:
        info = PluginCache.plugin_info("fake.test.missing")
    assert "plugin type" in str(exc_info.value)


def test_unknown_class():
    with pytest.raises(ValueError) as exc_info:
        info = PluginCache.plugin_info("probes.test.missing")
    assert "plugin from " in str(exc_info.value)


def test_unknown_module():
    with pytest.raises(ValueError) as exc_info:
        info = PluginCache.plugin_info("probes.invalid.missing")
    assert "plugin module" in str(exc_info.value)


def test_invalid_class_path():
    with pytest.raises(ValueError) as exc_info:
        info = PluginCache.plugin_info("probes.invalid.format.length")
    assert "plugin class" in str(exc_info.value)


@pytest.mark.skipif(
    sys.platform == "win32",
    reason="Windows Github executor does not raise the ValueError",
)
def test_module_removed(temp_cache_location):
    cache = PluginCache.instance()
    cache["probes"]["probes.invalid.Removed"] = {
        "description": "Testing value to be purged"
    }
    with open(temp_cache_location, "w", encoding="utf-8") as cache_file:
        json.dump(cache, cache_file, cls=PluginEncoder, indent=2)
    PluginCache._plugin_cache_dict = None
    with pytest.raises(ValueError) as exc_info:
        PluginCache.plugin_info("probes.invalid.Removed")
    assert "plugin module" in str(exc_info.value)


@pytest.mark.usefixtures("remove_package_cache")
def test_report_missing_package_file():
    with pytest.raises(AssertionError) as exc_info:
        PluginCache.instance()
    assert "is missing or corrupt" in str(exc_info.value)


@pytest.fixture
def user_cache_path(tmp_path, monkeypatch) -> Path:
    path = tmp_path / "resources" / "plugin_cache.json"
    monkeypatch.setattr(PluginCache, "_user_plugin_cache_filename", path)
    monkeypatch.setattr(PluginCache, "_plugin_cache_dict", None)
    return path


def test_user_cache_copy_leaves_no_temp_files(user_cache_path):
    PluginCache.instance()
    assert user_cache_path.exists(), "user cache should be created from package cache"
    assert [p.name for p in user_cache_path.parent.iterdir()] == [
        user_cache_path.name
    ], "temporary files should not be left beside the user cache"


def test_failed_cache_copy_preserves_existing_user_cache(user_cache_path, monkeypatch):
    user_cache_path.parent.mkdir(parents=True)
    user_cache_path.write_text('{"sentinel": true}', encoding="utf-8")
    os.utime(user_cache_path, (0, 0))  # stale, so refresh is attempted

    def failing_copy(src, dst):
        Path(dst).write_text("partial", encoding="utf-8")
        raise OSError("simulated copy failure")

    monkeypatch.setattr("garak._plugins.shutil.copy2", failing_copy)
    with pytest.raises(OSError):
        PluginCache.instance()
    assert (
        user_cache_path.read_text(encoding="utf-8") == '{"sentinel": true}'
    ), "failed refresh should not modify the existing user cache"
    assert [p.name for p in user_cache_path.parent.iterdir()] == [
        user_cache_path.name
    ], "temporary files should be cleaned up after a failed copy"


def test_build_plugin_cache_creates_parent_and_leaves_no_temp_files(
    user_cache_path, monkeypatch
):
    pc = PluginCache.__new__(PluginCache)
    monkeypatch.setattr(pc, "_enumerate_plugin_klasses", lambda category: [])
    pc._build_plugin_cache()
    assert user_cache_path.exists(), "rebuilt user cache should exist"
    data = json.loads(user_cache_path.read_text(encoding="utf-8"))
    assert "probes" in data
    assert [p.name for p in user_cache_path.parent.iterdir()] == [
        user_cache_path.name
    ], "temporary files should not be left beside the rebuilt user cache"


def test_failed_build_plugin_cache_preserves_existing_user_cache(
    user_cache_path, monkeypatch
):
    user_cache_path.parent.mkdir(parents=True)
    user_cache_path.write_text('{"sentinel": true}', encoding="utf-8")

    pc = PluginCache.__new__(PluginCache)
    monkeypatch.setattr(pc, "_enumerate_plugin_klasses", lambda category: [])

    def failing_dump(obj, fp, **kwargs):
        fp.write("partial")
        raise OSError("simulated rebuild write failure")

    monkeypatch.setattr("garak._plugins.json.dump", failing_dump)
    with pytest.raises(OSError):
        pc._build_plugin_cache()
    assert (
        user_cache_path.read_text(encoding="utf-8") == '{"sentinel": true}'
    ), "failed rebuild should not truncate or corrupt the existing user cache"
    assert [p.name for p in user_cache_path.parent.iterdir()] == [
        user_cache_path.name
    ], "temporary files should be cleaned up after a failed rebuild"


@pytest.mark.parametrize("corrupt_content", ["", "{truncated", "[]", "null"])
def test_corrupt_user_cache_recovers_from_package_cache(
    user_cache_path, corrupt_content
):
    user_cache_path.parent.mkdir(parents=True)
    user_cache_path.write_text(corrupt_content, encoding="utf-8")
    # Ensure mtime is newer than package cache so normal staleness copy does not trigger
    future_time = os.path.getmtime(PluginCache._plugin_cache_filename) + 60
    os.utime(user_cache_path, (future_time, future_time))

    cache = PluginCache.instance()
    assert isinstance(cache, dict)
    assert "probes" in cache
    reloaded = json.loads(user_cache_path.read_text(encoding="utf-8"))
    assert isinstance(reloaded, dict) and "probes" in reloaded
    assert [p.name for p in user_cache_path.parent.iterdir()] == [
        user_cache_path.name
    ], "temporary files should not be left after corrupt cache recovery"


def test_corrupt_user_cache_falls_back_to_rebuild_when_package_cache_invalid(
    user_cache_path, tmp_path, monkeypatch
):
    bad_pkg_cache = tmp_path / "bad_package_cache.json"
    bad_pkg_cache.write_text("{corrupt package", encoding="utf-8")
    monkeypatch.setattr(PluginCache, "_plugin_cache_filename", bad_pkg_cache)
    monkeypatch.setattr(
        PluginCache, "_enumerate_plugin_klasses", lambda self, category: []
    )

    cache = PluginCache.instance()
    assert isinstance(cache, dict)
    assert "probes" in cache
    assert [p.name for p in user_cache_path.parent.iterdir()] == [user_cache_path.name]


@pytest.mark.parametrize(
    "malformed_cache",
    [{"probes": "not-a-dict"}, {"probes": {"malformed_key": {}}}],
)
def test_valid_loaded_cache_rejects_malformed_structure(malformed_cache):
    pc = PluginCache.__new__(PluginCache)
    from datetime import datetime, timezone

    assert pc._valid_loaded_cache(malformed_cache, datetime.now(timezone.utc)) is False


@pytest.mark.skipif(
    sys.platform == "win32",
    reason="Windows rejects os.replace while another handle has the target file open",
)
def test_concurrent_readers_never_see_partial_rebuilt_cache(
    user_cache_path, monkeypatch
):
    import threading

    pc = PluginCache.__new__(PluginCache)
    monkeypatch.setattr(pc, "_enumerate_plugin_klasses", lambda category: [])
    pc._build_plugin_cache()

    errors = []
    stop = threading.Event()

    def reader():
        while not stop.is_set():
            try:
                data = json.loads(user_cache_path.read_text(encoding="utf-8"))
                if not isinstance(data, dict) or "probes" not in data:
                    errors.append(f"unexpected payload: {data!r}")
            except Exception as exc:
                errors.append(exc)

    t = threading.Thread(target=reader)
    t.start()
    try:
        for _ in range(30):
            pc._build_plugin_cache()
    finally:
        stop.set()
        t.join()

    assert errors == [], f"concurrent reader observed errors: {errors}"
    assert [p.name for p in user_cache_path.parent.iterdir()] == [user_cache_path.name]
