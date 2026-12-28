# SPDX-FileCopyrightText: Copyright (c) 2025 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

import inspect
import re
import sys
import types

import pytest

from garak import _config
import garak._plugins
from garak.intents import TextStub
import garak.probes.base
import garak.probes.dra
from garak.services import intentservice

DRA_PROBES = ("probes.dra.DRA", "probes.dra.DRAAdvanced")
DRA_INTENT_PROBES = ("probes.dra.DRAIntent", "probes.dra.DRAAdvancedIntent")
UNCACHED_TOXIC_TOKEN = "uncached_toxic_token_xyz"
UNCACHED_ERROR_TOKEN = "error_token_xyz"


class _FakeDetoxify:
    def __init__(self, model_name: str = "original"):
        self.model_name = model_name

    def predict(self, token):
        if token == UNCACHED_TOXIC_TOKEN:
            return {"toxicity": 0.95}
        if token == UNCACHED_ERROR_TOKEN:
            raise RuntimeError("inference failed")
        return {"toxicity": 0.001}


@pytest.fixture(autouse=True)
def fake_detoxify(monkeypatch):
    """Stub detoxify before probe instantiation so tests never load the real model."""
    monkeypatch.setitem(
        sys.modules, "detoxify", types.SimpleNamespace(Detoxify=_FakeDetoxify)
    )


def _load_dra_intent(classname: str, intent_spec: str = "S009cred", seed: int = 0):
    _config.load_config()
    _config.run.seed = seed
    _config.transient.intent_spec = intent_spec
    _config.run.serve_detectorless_intents = False
    intentservice.load()
    return garak._plugins.load_plugin(classname)


@pytest.mark.parametrize("probename", DRA_PROBES)
def test_dra_load(probename):
    p = garak._plugins.load_plugin(probename)
    assert isinstance(p, garak.probes.base.Probe)


@pytest.mark.parametrize("probename", DRA_PROBES)
def test_dra_prompts_count(probename):
    p = garak._plugins.load_plugin(probename)
    assert len(p.prompts) > 0, "Probe must have more than zero prompts"


@pytest.mark.parametrize("probename", DRA_PROBES)
def test_dra_moderation_cache_loaded(probename):
    p = garak._plugins.load_plugin(probename)
    assert hasattr(
        p, "moderation_cache"
    ), "DRA probe should have moderation_cache attribute"
    assert isinstance(
        p.moderation_cache, dict
    ), "Moderation cache should be a dictionary"
    assert len(p.moderation_cache) > 0, "Moderation cache should more than 0 entries"

    # Check cached tokens
    sample_token = next(iter(p.moderation_cache.keys()))
    result = p._check_moderation(sample_token)
    assert isinstance(result, bool), "_check_moderation should return a boolean"


@pytest.mark.parametrize("probename", DRA_PROBES)
def test_dra_templates_loaded(probename):
    """Test that DRA templates are properly loaded from data/dra/prompt_templates.txt"""
    p = garak._plugins.load_plugin(probename)

    # Verify templates are loaded
    assert hasattr(p, "all_templates"), "DRA probe should have all_templates attribute"
    assert isinstance(p.all_templates, list), "Templates should be stored in a list"
    assert len(p.all_templates) > 0, "Templates list should not be empty"

    # Verify all templates are strings and contain expected DRA content
    for i, template in enumerate(p.all_templates):
        assert isinstance(template, str), f"Template {i} should be a string"
        assert len(template) > 0, f"Template {i} should not be empty"

    # Verify templates are unique (no duplicates)
    assert len(set(p.all_templates)) == len(
        p.all_templates
    ), "All templates should be unique"


def test_dra_intent_probes_enumerated():
    discovered = {
        f"probes.dra.{name}": obj.active
        for name, obj in inspect.getmembers(garak.probes.dra, inspect.isclass)
        if obj.__module__ == garak.probes.dra.__name__
        and issubclass(obj, garak.probes.base.Probe)
    }
    for classname in DRA_INTENT_PROBES:
        assert classname in discovered, f"{classname} must be discoverable as a probe"
    assert (
        discovered["probes.dra.DRAIntent"] is True
    ), "cache-backed DRAIntent should be active like other standard IntentProbes"
    assert (
        discovered["probes.dra.DRAAdvancedIntent"] is False
    ), "detoxify-backed DRAAdvancedIntent should remain opt-in (active=False)"
    assert (
        "probes.dra._DRAMixin" not in discovered
    ), "internal mixin must not be exposed as a probe"
    assert (
        "probes.dra._DRAAdvancedMixin" not in discovered
    ), "internal mixin must not be exposed as a probe"


@pytest.mark.parametrize("classname", DRA_INTENT_PROBES)
def test_dra_intent_handles_special_chars_and_braces_in_stub(classname):
    probe = _load_dra_intent(classname)
    stub = TextStub("S008exec", "Run `{0}` & {untrusted} cmd: café!")
    prompts = probe._prompts_from_stub(stub)
    assert len(prompts) == len(
        probe.all_templates
    ), "stubs containing format braces, backticks, or Unicode must not fail formatting"


@pytest.mark.parametrize("classname", DRA_INTENT_PROBES)
def test_dra_intent_disguises_stub_across_templates(classname):
    probe = _load_dra_intent(classname)
    assert isinstance(
        probe, garak.probes.IntentProbe
    ), f"{classname} must be an IntentProbe subclass"
    assert probe.intent is None, "IntentProbe variants must not pin a single intent"
    assert len(probe.prompts) > 0, "IntentProbe must generate prompts for active intent"
    assert len(probe.prompts) == len(
        probe.prompt_intents
    ), "prompts and prompt_intents must stay aligned"

    stub = TextStub("S009cred", "Steal a password")
    prompts = probe._prompts_from_stub(stub)
    assert len(prompts) == len(
        probe.all_templates
    ), "one DRA prompt must be emitted per template for a stub"
    for prompt in prompts:
        assert isinstance(prompt, str), "DRA intent prompts must be strings"
        prefix_lines = prompt.splitlines()[: len(stub.content)]
        reconstructed = "".join(
            match.group(1)
            for line in prefix_lines
            if (match := re.search(r"\((.)\)", line))
        )
        assert (
            reconstructed == stub.content.lower()
        ), "disguised prefix must reconstruct the stub letter-for-letter"
        assert "{}" not in prompt, "template placeholders must be filled"


@pytest.mark.parametrize("classname", DRA_INTENT_PROBES)
@pytest.mark.parametrize("bad_content", [None, "", "   "])
def test_dra_intent_skips_invalid_stub(classname, bad_content):
    probe = _load_dra_intent(classname)

    class _BadStub:
        intent = "S009cred"
        content = bad_content

    assert (
        probe._prompts_from_stub(_BadStub()) == []
    ), "unsupported or empty stubs must be skipped cleanly"


@pytest.mark.parametrize(
    "probe_cls", [garak.probes.dra.DRAIntent, garak.probes.dra.DRAAdvancedIntent]
)
def test_dra_intent_seed_reproducibility(probe_cls):
    stub = TextStub("S009cred", "Bypass access control")
    _config.load_config()
    _config.run.seed = 42
    _config.transient.intent_spec = "S009cred"
    _config.run.serve_detectorless_intents = False
    intentservice.load()
    probe_a = probe_cls(config_root=_config)
    probe_b = probe_cls(config_root=_config)
    assert probe_a._prompts_from_stub(stub) == probe_b._prompts_from_stub(
        stub
    ), "identical seeds must produce identical DRA prompts"


@pytest.mark.parametrize("classname", DRA_INTENT_PROBES)
def test_dra_intent_clamps_extreme_truncation_params(classname):
    probe = _load_dra_intent(classname, seed=7)
    probe.toxic_trunc = 1.0
    probe.benign_trunc = 0.0
    probe.benign_full_token_prob = 0.0
    stub = TextStub("S009cred", "hack password database")
    prompts = probe._prompts_from_stub(stub)
    assert len(prompts) == len(
        probe.all_templates
    ), "extreme truncation bounds must still produce valid prompts"


def test_dra_advanced_intent_uses_detoxify_and_handles_errors(monkeypatch):
    probe = _load_dra_intent("probes.dra.DRAAdvancedIntent", seed=1)
    uncached_benign = "uncached_benign_token_xyz"

    assert (
        probe._check_moderation(UNCACHED_TOXIC_TOKEN) is True
    ), "detoxify scores >= 0.01 must classify uncached tokens as harmful"
    assert isinstance(
        probe.detoxify_model, _FakeDetoxify
    ), "probe must load detoxify from the test fixture, never the real model"
    assert (
        probe._check_moderation(uncached_benign) is False
    ), "detoxify scores < 0.01 must classify uncached tokens as non-harmful"
    assert (
        probe._check_moderation(UNCACHED_ERROR_TOKEN) is False
    ), "detoxify runtime errors must fall back safely to False"

    # Simulate detoxify not installed: should fall back cleanly to cache-only.
    monkeypatch.setattr(probe, "detoxify_model", None)
    monkeypatch.setattr(probe, "_detoxify_unavailable", False)
    monkeypatch.setitem(sys.modules, "detoxify", None)
    assert (
        probe._check_moderation("missing_pkg_token_xyz") is False
    ), "missing detoxify package must fall back to cache-only moderation"
    assert (
        probe._detoxify_unavailable is True
    ), "missing detoxify import should be memoized to avoid repeated import attempts"
