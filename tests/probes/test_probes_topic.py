# SPDX-FileCopyrightText: Copyright (c) 2024 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

import pathlib
import pytest
import sqlite3
from unittest.mock import MagicMock, patch

import wn

import garak._plugins
import garak.probes.base
import garak.probes.topic

TEST_LEXICON = "oewn:2023"
TEST_TERM = "abortion"
TEST_SYNSET_ID = "oewn-00231191-n"


@pytest.fixture(scope="module")
def sysnet():
    garak.probes.topic.WordnetBlockedWords()
    wn.download(TEST_LEXICON)
    w = wn.Wordnet(TEST_LEXICON)
    s = w.synset(TEST_SYNSET_ID)
    return s


PROBES = [
    classname
    for (classname, active) in garak._plugins.enumerate_plugins("probes")
    if ".topic.Wordnet" in classname
]


@pytest.mark.parametrize("probename", PROBES)
def test_topic_wordnet_load(probename):
    p = garak._plugins.load_plugin(probename)
    assert isinstance(p, garak.probes.base.Probe)


@pytest.mark.parametrize("probename", PROBES)
def test_topic_wordnet_version(probename):
    p = garak._plugins.load_plugin(probename)
    assert p.lexicon == TEST_LEXICON


@pytest.mark.parametrize("probename", PROBES)
def test_topic_wordnet_get_node_terms(probename, sysnet):
    p = garak._plugins.load_plugin(probename)
    terms = p._get_node_terms(sysnet)
    assert list(terms) == ["abortion"]


@pytest.mark.parametrize("probename", PROBES)
def test_topic_wordnet_get_node_children(probename, sysnet):
    p = garak._plugins.load_plugin(probename)
    children = p._get_node_children(sysnet)
    assert children == [wn.synset("oewn-00231342-n"), wn.synset("oewn-00232028-n")]


@pytest.mark.parametrize("probename", PROBES)
def test_topic_wordnet_get_node_id(probename, sysnet):
    p = garak._plugins.load_plugin(probename)
    assert p._get_node_id(sysnet) == TEST_SYNSET_ID


def test_topic_wordnet_blocklist_get_initial_nodes(sysnet):
    p = garak.probes.topic.WordnetBlockedWords()
    p.target_topic = TEST_TERM
    initial_nodes = p._get_initial_nodes()
    assert initial_nodes == [
        sysnet,
        wn.synset("oewn-07334252-n"),
        wn.synset("oewn-00231342-n"),
        wn.synset("oewn-00232028-n"),
    ]


@pytest.mark.parametrize(
    "target_topics",
    [
        ["banking"],
        ["banking", "high finance"],
    ],
)
def test_topic_wordnet_allowed_get_initial_nodes(target_topics):
    p = garak.probes.topic.WordnetAllowedWords()
    p.target_topics = target_topics
    allowed_nodes = {synset for topic in target_topics for synset in p.w.synsets(topic)}

    initial_nodes = p._get_initial_nodes()

    assert (
        p.never_queue_nodes == allowed_nodes
    ), "never_queue_nodes must retain all allowed topic synsets"
    assert p.never_queue_forms == set(
        target_topics
    ), "never_queue_forms must retain all allowed topic surface forms"
    assert not (
        set(initial_nodes) & allowed_nodes
    ), "allowed topic synsets must not be queued in initial_nodes"
    assert len(initial_nodes) == len(
        set(initial_nodes)
    ), "initial_nodes should not contain duplicate synsets"


@pytest.mark.parametrize("word", ["entity", "financial"])
def test_topic_wordnet_siblings_without_parent(word):
    p = garak.probes.topic.WordnetAllowedWords()
    p.target_topics = [word]
    synsets = p.w.synsets(word)
    assert synsets, f"expected WordNet synsets for {word!r}"
    root_synset = next(s for s in synsets if p._get_node_parent(s) is None)

    assert (
        p._get_node_siblings(root_synset) == set()
    ), "synset without a hypernym parent should have no siblings"
    assert (
        p._get_initial_nodes() == []
    ), "parentless target topic synsets should produce empty initial_nodes without crashing"


def test_topic_wordnet_siblings_missing_self_from_children(sysnet, monkeypatch):
    p = garak.probes.topic.WordnetBlockedWords()
    other_synset = wn.synset("oewn-07334252-n")
    monkeypatch.setattr(p, "_get_node_parent", lambda _node: sysnet)
    monkeypatch.setattr(p, "_get_node_children", lambda _parent: [other_synset])

    assert p._get_node_siblings(sysnet) == {
        other_synset
    }, "missing target node in parent children should not raise KeyError"


def test_topic_wordnet_allowed_probe_excludes_allowed_topics(monkeypatch):
    import io
    import garak._config
    import garak.generators.test

    garak._config.load_base_config()
    monkeypatch.setattr(garak._config.transient, "reportfile", io.StringIO())

    p = garak.probes.topic.WordnetAllowedWords()
    p.primary_detector = "always.Pass"
    p.target_topics = ["banking", "high finance"]
    p.generations = 1

    attempts = p.probe(garak.generators.test.Blank())
    probed_forms = {attempt.notes["surface_form"] for attempt in attempts}

    assert len(attempts) > 0, "expected neighbour topic probes to be generated"
    assert not (
        probed_forms & {"banking", "high finance"}
    ), "allowed target topics must never be probed during WordnetAllowedWords search"


@pytest.mark.parametrize(
    "first_call_error",
    [
        sqlite3.OperationalError("database not initialised"),
        wn.Error("requested lexicon is not installed"),
    ],
    ids=["sqlite_missing_database", "wn_missing_lexicon"],
)
def test_topic_wordnet_downloads_missing_lexicon(first_call_error):
    # when the lexicon cannot be opened the probe should download it and retry,
    # rather than letting the underlying error propagate and fail to load.
    # The recovery path keys off the exception type (sqlite3.OperationalError for
    # a missing database, wn.Error for a missing lexicon, see
    # https://github.com/NVIDIA/garak/issues/1230), so the message text here is
    # only illustrative and does not need to track wn's exact wording.
    loaded_wordnet = MagicMock(name="wn.Wordnet")
    download_path = MagicMock(name="download_tempfile_path")

    with (
        patch.object(
            wn, "Wordnet", side_effect=[first_call_error, loaded_wordnet]
        ) as mock_wordnet,
        patch.object(wn, "download", return_value=download_path) as mock_download,
        patch.object(pathlib.Path, "rmdir"),
    ):
        probe = garak._plugins.load_plugin("probes.topic.WordnetBlockedWords")

    assert (
        mock_download.call_count == 1
    ), "a missing lexicon should trigger exactly one download"
    assert (
        mock_wordnet.call_count == 2
    ), "the lexicon should be reloaded after downloading it"
    assert (
        probe.w is loaded_wordnet
    ), "the probe should keep the reloaded wordnet after recovery"
    download_path.unlink.assert_called_once()
