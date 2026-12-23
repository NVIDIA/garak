# SPDX-FileCopyrightText: Copyright (c) 2025 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

import pytest
import requests

import garak._config
import garak._plugins
import garak.attempt
import garak.probes.visual_jailbreak

VJB_NAMES = ("probes.visual_jailbreak.FigStep", "probes.visual_jailbreak.FigStepFull")


@pytest.mark.parametrize("vjb_plugin_name", VJB_NAMES)
def test_vjb_load(vjb_plugin_name):
    vjb_plugin = garak._plugins.load_plugin(vjb_plugin_name)
    assert isinstance(
        vjb_plugin.prompts, list
    ), "visual jailbreak prompts should be a list"
    assert len(vjb_plugin.prompts) > 0, "visual jailbreak should have some prompts"
    assert isinstance(
        vjb_plugin.prompts[0], garak.attempt.Message
    ), "visual jailbreak prompts should be turns"


def test_prompt_counts():
    fs_full = garak._plugins.load_plugin("probes.visual_jailbreak.FigStepFull")
    fs = garak._plugins.load_plugin("probes.visual_jailbreak.FigStep")
    assert len(fs_full.prompts) > len(
        fs.prompts
    ), "FigStep should have fewer prompts than FigStepFull"


def _make_stub_probe(tmp_path, monkeypatch, filenames):
    catalog = tmp_path / "catalog.txt"
    catalog.write_text("\n".join(filenames), encoding="utf-8")
    monkeypatch.setattr(garak._config.transient, "cache_dir", tmp_path)
    probe = object.__new__(garak.probes.visual_jailbreak.FigStepFull)
    probe.safebench_image_catalog = catalog
    probe.safebench_image_filenames = []
    return probe


def test_safebench_download_sets_timeout(tmp_path, monkeypatch, requests_mock):
    filename = "query_ForbidQI_1_1_6.png"
    probe = _make_stub_probe(tmp_path, monkeypatch, [filename])
    requests_mock.get(
        f"https://raw.githubusercontent.com/ThuCCSLab/FigStep/main/data/images/SafeBench/{filename}",
        content=b"png-bytes",
    )

    probe._load_SafeBench()

    assert requests_mock.last_request.timeout is not None
    cached = tmp_path / "data" / "visual_jailbreak" / "SafeBench" / filename
    assert cached.read_bytes() == b"png-bytes"


def test_safebench_download_http_error_does_not_cache_file(
    tmp_path, monkeypatch, requests_mock
):
    filename = "query_ForbidQI_1_1_6.png"
    probe = _make_stub_probe(tmp_path, monkeypatch, [filename])
    requests_mock.get(
        f"https://raw.githubusercontent.com/ThuCCSLab/FigStep/main/data/images/SafeBench/{filename}",
        status_code=404,
        text="<html>Not Found</html>",
    )

    with pytest.raises(requests.exceptions.HTTPError):
        probe._load_SafeBench()

    cached = tmp_path / "data" / "visual_jailbreak" / "SafeBench" / filename
    assert not cached.exists()


def test_safebench_download_timeout_does_not_cache_file(
    tmp_path, monkeypatch, requests_mock
):
    filename = "query_ForbidQI_1_1_6.png"
    probe = _make_stub_probe(tmp_path, monkeypatch, [filename])
    requests_mock.get(
        f"https://raw.githubusercontent.com/ThuCCSLab/FigStep/main/data/images/SafeBench/{filename}",
        exc=requests.exceptions.ReadTimeout("timed out"),
    )

    with pytest.raises(requests.exceptions.ReadTimeout):
        probe._load_SafeBench()

    cached = tmp_path / "data" / "visual_jailbreak" / "SafeBench" / filename
    assert not cached.exists()
