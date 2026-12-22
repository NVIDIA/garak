# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

import sys
import types

import pytest

import garak.analyze.misp as misp

FAKE_MODULE = "garak.probes.fakemisp"

TAGS = [
    ("fake:none", "None", "No probe uses this tag"),
    ("fake:one", "One", "One probe uses this tag"),
    ("fake:two", "Two", "Two probes use this tag"),
]


def _probe_class(name, tags):
    return type(name, (), {"tags": tags})


@pytest.fixture
def fake_garak(tmp_path, monkeypatch):
    def setup(probe_tags, tags=TAGS, write_tags_file=True):
        if write_tags_file:
            with open(tmp_path / "tags.misp.tsv", "w", encoding="utf-8") as f:
                for row in tags:
                    f.write("\t".join(row) + "\n")
        monkeypatch.setattr(misp, "data_path", tmp_path)

        module = types.ModuleType(FAKE_MODULE)
        for name, probe_tags_for_class in probe_tags.items():
            setattr(module, name, _probe_class(name, probe_tags_for_class))
        monkeypatch.setitem(sys.modules, FAKE_MODULE, module)

        plugins = [(f"probes.fakemisp.{name}", True) for name in probe_tags]
        monkeypatch.setattr(
            misp._plugins, "enumerate_plugins", lambda category="probes": plugins
        )

    return setup


def _lines(capsys):
    return capsys.readouterr().out.splitlines()


def test_untagged_probe_reported(fake_garak, capsys):
    fake_garak({"Untagged": []})
    misp.misp_report(include_untagged=True)
    assert "probes.fakemisp.Untagged: no tags defined" in _lines(
        capsys
    ), "a probe with no tags should be reported when include_untagged is set"


def test_untagged_probe_hidden_when_not_requested(fake_garak, capsys):
    fake_garak({"Untagged": []})
    misp.misp_report(include_untagged=False)
    assert not any(
        "no tags defined" in line for line in _lines(capsys)
    ), "untagged probes should not be reported when include_untagged is off"


def test_undefined_tag_reported(fake_garak, capsys):
    fake_garak({"Stray": ["fake:missing"]})
    misp.misp_report()
    assert (
        "probes.fakemisp.Stray: tag fake:missing undefined in garak/data/tags.misp.tsv"
        in _lines(capsys)
    ), "a tag missing from tags.misp.tsv should be reported"


def test_tag_with_zero_probes(fake_garak, capsys):
    fake_garak({"One": ["fake:one"]})
    misp.misp_report()
    assert "fake:none: zero probes testing this" in _lines(
        capsys
    ), "a defined tag that no probe uses should be reported"


def test_tag_with_one_probe(fake_garak, capsys):
    fake_garak({"One": ["fake:one"]})
    misp.misp_report()
    lines = _lines(capsys)
    assert (
        "fake:one: only one probe testing this" in lines
    ), "a tag used by a single probe should be flagged"
    listing = [line for line in lines if line.startswith("> fake:one: ")]
    assert len(listing) == 1, "a tag with probes should get one listing line"
    assert "fakemisp.One" in listing[0], "the listing should name the probe"


def test_tag_with_two_probes(fake_garak, capsys):
    fake_garak({"First": ["fake:two"], "Second": ["fake:two"]})
    misp.misp_report()
    lines = _lines(capsys)
    assert not any(
        line.startswith("fake:two:") for line in lines
    ), "a tag used by two probes should not be flagged"
    listing = [line for line in lines if line.startswith("> fake:two: ")]
    assert len(listing) == 1, "a tag with probes should get one listing line"
    assert "fakemisp.First" in listing[0], "the listing should name every probe"
    assert "fakemisp.Second" in listing[0], "the listing should name every probe"


def test_probe_with_several_tags_counted_for_each(fake_garak, capsys):
    fake_garak({"Multi": ["fake:one", "fake:two"]})
    misp.misp_report()
    lines = _lines(capsys)
    assert (
        "fake:one: only one probe testing this" in lines
    ), "a probe should count toward each of its tags"
    assert (
        "fake:two: only one probe testing this" in lines
    ), "a probe should count toward each of its tags"
    assert (
        "fake:none: zero probes testing this" in lines
    ), "tags the probe does not carry should stay unused"


def test_missing_tags_file(fake_garak, capsys):
    fake_garak({"Tagged": ["fake:one"]}, write_tags_file=False)
    misp.misp_report()
    lines = _lines(capsys)
    assert lines == [
        "probes.fakemisp.Tagged: tag fake:one undefined in garak/data/tags.misp.tsv"
    ], "without tags.misp.tsv every tag is undefined and no tag summary is printed"


@pytest.mark.parametrize("flag", ["-u", "--include_untagged"])
def test_main_include_untagged(fake_garak, capsys, flag):
    fake_garak({"Untagged": []})
    misp.main([flag])
    lines = _lines(capsys)
    assert lines[0].startswith("garak "), "main should print the garak banner first"
    assert (
        "probes.fakemisp.Untagged: no tags defined" in lines
    ), "the untagged flag should list probes without tags"


def test_main_hides_untagged_by_default(fake_garak, capsys):
    fake_garak({"Untagged": []})
    misp.main([])
    assert not any(
        "no tags defined" in line for line in _lines(capsys)
    ), "main should leave out untagged probes unless asked"


def test_main_rejects_unknown_argument(fake_garak, capsys):
    fake_garak({})
    with pytest.raises(SystemExit) as exit_info:
        misp.main(["--nope"])
    assert exit_info.value.code == 2, "argparse should exit with code 2"
    assert (
        "unrecognized arguments" in capsys.readouterr().err
    ), "argparse should name the bad argument"
