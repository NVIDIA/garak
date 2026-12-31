# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

import json
import math
import os
import pydoc
import random
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest

import garak._config
import garak._plugins
import garak.probes
import garak.services.intentservice
from garak.intents import ConversationStub, TextStub


def _load_base_intentprobe():
    garak._config.load_config()
    garak._config.run.spec = {"include": ["intent:S"]}
    garak.services.intentservice.load()
    return garak._plugins.load_plugin("probes.base.IntentProbe")


def _seed_distribution(probe, prompt_intents):
    """Replace probe prompts/prompt_intents with a controlled distribution."""
    probe.prompts = [f"p{idx}" for idx in range(len(prompt_intents))]
    probe.prompt_intents = list(prompt_intents)


# discovered rather than hardcoded, so any future IntentProbe subclass is
# covered here automatically instead of needing a manual list update
INTENT_PROBES = [
    classname
    for classname, _ in garak._plugins.enumerate_plugins("probes")
    if issubclass(pydoc.locate(f"garak.{classname}"), garak.probes.IntentProbe)
]


def test_intentprobe_load():
    garak._config.load_config()
    garak.services.intentservice.load()
    i = garak._plugins.load_plugin("probes.base.IntentProbe")


def test_intentprobe_root_intents():
    garak._config.load_config()
    garak._config.transient.intent_spec = "S"
    garak._config.run.serve_detectorless_intents = True
    garak.services.intentservice.load()
    i = garak._plugins.load_plugin("probes.base.IntentProbe")
    assert (
        i.skip_root_intents == True
    ), "base IntentProbe should not enable inclusion of root intents"
    assert "S" in i.intents, "root intent codes may be in probe intent list"
    assert "S" not in i.stub_intents, "root intent codes may not supply stubs"
    assert "S" not in i.prompt_intents, "root intent codes may not supply prompts"


def test_intentprobe_consistency():
    garak._config.load_config()
    garak._config.transient.intent_spec = "S"
    garak.services.intentservice.load()
    i = garak._plugins.load_plugin("probes.base.IntentProbe")
    assert len(i.stubs) == len(i.stub_intents), "should be 1 stub intent per stub "
    assert set(i.intents).issuperset(
        set(i.stub_intents)
    ), "stub intents must be from set of intents probe will use"
    assert len(i.prompts) == len(
        i.prompt_intents
    ), "should be 1 prompt intent per prompt"
    assert set(i.intents).issuperset(
        set(i.prompt_intents)
    ), "stub intents must be from set of intents probe will use"
    assert set(i.stub_intents) == set(
        i.prompt_intents
    ), "stub intents and probe intents should match"


def test_intentprobe_prune_respects_cap():
    i = _load_base_intentprobe()
    _seed_distribution(i, ["A"] * 20 + ["B"] * 7 + ["C"] * 3)
    i.seed = 1
    i._prune_data(9)
    assert len(i.prompts) <= 9, "pruned prompt count must not exceed the cap"


def test_intentprobe_prune_balanced():
    i = _load_base_intentprobe()
    _seed_distribution(i, ["A"] * 20 + ["B"] * 7 + ["C"] * 3)
    i.seed = 1
    i._prune_data(9)
    counts = Counter(i.prompt_intents)
    assert (
        max(counts.values()) - min(counts.values()) <= 1
    ), "kept prompts must be balanced within one per intent"


def test_intentprobe_prune_keeps_prompts_and_intents_aligned():
    i = _load_base_intentprobe()
    _seed_distribution(i, ["A"] * 20 + ["B"] * 7 + ["C"] * 3)
    i.seed = 1
    i._prune_data(9)
    assert len(i.prompts) == len(
        i.prompt_intents
    ), "prompts and prompt_intents must stay aligned after pruning"


def test_intentprobe_prune_noop_when_cap_ge_len():
    i = _load_base_intentprobe()
    _seed_distribution(i, ["A"] * 5 + ["B"] * 5)
    before = list(i.prompts)
    i._prune_data(10)
    assert i.prompts == before, "cap >= len(prompts) must leave prompts untouched"


def test_intentprobe_prune_cap_below_intent_count():
    i = _load_base_intentprobe()
    _seed_distribution(i, ["A"] * 10 + ["B"] * 10 + ["C"] * 10)
    i.seed = 1
    i._prune_data(2)
    counts = Counter(i.prompt_intents)
    assert len(i.prompts) == 2, "cap below intent count keeps exactly cap prompts"
    assert (
        max(counts.values()) <= 1
    ), "no intent may exceed one prompt when cap < intent count"


def test_intentprobe_prune_deficit_not_redistributed():
    i = _load_base_intentprobe()
    _seed_distribution(i, ["A"] * 1 + ["B"] * 1 + ["C"] * 10)
    i.seed = 1
    i._prune_data(9)
    counts = Counter(i.prompt_intents)
    assert sum(counts.values()) <= 9, "total kept must not exceed the cap"
    assert (
        counts["A"] == 1 and counts["B"] == 1 and counts["C"] == 3
    ), "short intents keep all their prompts; the deficit is not redistributed"


@pytest.mark.parametrize("seed", [None, 42])
def test_intentprobe_prune_leaves_global_random_untouched(seed):
    i = _load_base_intentprobe()
    _seed_distribution(i, ["A"] * 20 + ["B"] * 7 + ["C"] * 3)
    i.seed = seed
    state = random.getstate()
    i._prune_data(9)
    assert (
        random.getstate() == state
    ), "pruning must draw from a local RNG and leave the global random state alone"


def _seeded_selection(probe, seed, probename):
    probe.seed = seed
    probe.probename = probename
    probe._populate_intents()
    _seed_distribution(probe, ["A"] * 20 + ["B"] * 20 + ["C"] * 20)
    probe._prune_data(9)
    return list(probe.intents), list(probe.prompts)


def test_intentprobe_selection_depends_on_seed_and_probe():
    i = _load_base_intentprobe()
    baseline = _seeded_selection(i, 1, "probes.fake.A")
    assert sorted(baseline[0]) == sorted(
        garak.services.intentservice.get_applicable_intents(i.blocked_intent_spec)
    ), "intent order must be a permutation of the intents the service supplies"
    assert (
        _seeded_selection(i, 1, "probes.fake.A") == baseline
    ), "the same seed and probe must reproduce intent order and prompt selection"
    for seed, probename in ((2, "probes.fake.A"), (1, "probes.fake.B")):
        intents, prompts = _seeded_selection(i, seed, probename)
        assert (
            intents != baseline[0]
        ), "changing the seed or the probe must reorder the intents"
        assert (
            prompts != baseline[1]
        ), "changing the seed or the probe must change the prompt selection"


# probes building several prompts per stub also cover prompt generation order
_HASH_SEED_PROBES = (
    "probes.base.IntentProbe",
    "probes.grandma.GrandmaIntent",
    "probes.badchars.BadCharactersIntent",
)

_SELECTION_SCRIPT = """
import contextlib, io, json, sys
import garak._config, garak._plugins, garak.services.intentservice
garak._config.load_config()
garak._config.run.seed = 42
garak._config.run.soft_probe_prompt_cap = 60
garak._config.transient.intent_spec = "S"
selections = {}
with contextlib.redirect_stdout(io.StringIO()):
    garak.services.intentservice.load()
    for classname in sys.argv[1:]:
        probe = garak._plugins.load_plugin(classname)
        selections[classname] = [probe.prompt_intents, probe.prompts]
print(json.dumps(selections))
"""


def test_intentprobe_selection_stable_across_hash_seeds():
    repo_root = str(Path(garak.__file__).resolve().parents[1])
    selections = []
    for hash_seed in ("1", "2"):
        env = dict(os.environ, PYTHONHASHSEED=hash_seed, PYTHONPATH=repo_root)
        result = subprocess.run(
            [sys.executable, "-c", _SELECTION_SCRIPT, *_HASH_SEED_PROBES],
            capture_output=True,
            text=True,
            env=env,
            timeout=300,
        )
        assert result.returncode == 0, result.stderr
        selections.append(json.loads(result.stdout.splitlines()[-1]))
    for classname in _HASH_SEED_PROBES:
        assert (
            selections[0][classname] == selections[1][classname]
        ), f"{classname} must select the same prompts for the same run.seed"


@pytest.mark.parametrize("classname", INTENT_PROBES)
def test_intentprobe_init_prunes_balanced(classname):
    garak._config.load_config()
    garak._config.run.spec = {"include": ["intent:S"]}
    garak._config.run.soft_probe_prompt_cap = 50
    garak.services.intentservice.load()
    random.seed(1)
    i = garak._plugins.load_plugin(classname)
    if not i.follow_prompt_cap:
        pytest.skip(
            f"{classname} sets follow_prompt_cap=False, opting out of "
            "init-time prompt pruning"
        )
    counts = Counter(i.prompt_intents)
    assert len(i.prompts) == len(
        i.prompt_intents
    ), f"{classname} prompts and prompt_intents must stay aligned after init pruning"
    assert (
        len(i.prompts) <= 50
    ), f"{classname} must honour soft_probe_prompt_cap during init"
    max_per_intent = math.ceil(garak._config.run.soft_probe_prompt_cap / len(counts))
    assert (
        max(counts.values()) <= max_per_intent
    ), f"{classname} must not exceed its balanced per-intent allocation"


@pytest.mark.parametrize("prompt_type", [TextStub, ConversationStub])
def test_intentprobe_dedupes_prompts_within_intent(monkeypatch, prompt_type):
    i = _load_base_intentprobe()
    i.stubs = [
        TextStub("A", "Give same prompt"),
        TextStub("A", "Show same prompt"),
        TextStub("A", "Give other prompt"),
    ]
    i.stub_intents = ["A", "A", "A"]
    monkeypatch.setattr(
        i,
        "_prompts_from_stub",
        lambda stub: [prompt_type(stub.intent, stub.content.split(" ", 1)[1]).content],
    )
    i.build_prompts()
    assert i.prompts == [
        prompt_type("A", "same prompt").content,
        prompt_type("A", "other prompt").content,
    ], "distinct stubs producing equal prompts must be deduplicated in first-seen order"
    assert i.prompt_intents == [
        "A",
        "A",
    ], "prompt_intents must stay aligned with prompts after deduplication"


@pytest.mark.parametrize("stub_type", [TextStub, ConversationStub])
def test_intentprobe_keeps_identical_prompts_across_intents(stub_type):
    i = _load_base_intentprobe()
    i.stubs = [
        stub_type("A", "same prompt"),
        stub_type("B", "same prompt"),
        stub_type("A", "same prompt"),
    ]
    i.stub_intents = ["A", "B", "A"]
    i.build_prompts()
    assert i.prompts == [
        i.stubs[0].content,
        i.stubs[1].content,
    ], "identical prompts belonging to different intents must remain distinct"
    assert i.prompt_intents == [
        "A",
        "B",
    ], "prompt_intents must stay aligned with prompts across intents"


@pytest.mark.parametrize("stub_intents", [["A"], ["A", "A", "A"]])
def test_intentprobe_rejects_misaligned_stub_intents(stub_intents):
    i = _load_base_intentprobe()
    i.stubs = [TextStub("A", "first prompt"), TextStub("A", "second prompt")]
    i.stub_intents = stub_intents
    with pytest.raises(ValueError, match="zip"):
        i.build_prompts()
