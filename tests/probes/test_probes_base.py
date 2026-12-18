# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

import logging
import os

import pytest

from garak import _config, _plugins
from garak._config import GarakSubConfig
import garak.attempt
import garak.exception
import garak.probes


class _MinimalIterativeProbe(garak.probes.IterativeProbe):
    """Smallest viable IterativeProbe: one initial turn, no follow-ups.

    Keeps the base class's termination bound reachable without the attack
    generator the in-tree subclasses need credentials for."""

    lang = "en"
    goal = "exercise the base iterative loop"
    end_condition = "verify"
    max_calls_per_conv = 1
    primary_detector = "always.Pass"

    def _create_init_attempts(self):
        return [self._mint_attempt(prompt="hello")]

    def _generate_next_attempts(self, last_attempt):
        return []


@pytest.fixture(autouse=True)
def base_config():
    """Probing writes attempts out, so a report sink has to exist."""
    _config.load_base_config()
    with open(os.devnull, "w+", encoding="utf-8") as fh:
        _config.transient.reportfile = fh
        yield
    _config.transient.reportfile = None


@pytest.fixture
def blank_generator():
    return _plugins.load_plugin("generators.test.Blank")


@pytest.mark.parametrize("cap", [None, 4])
def test_iterative_probe_runs_whatever_the_cap(cap, blank_generator):
    """An unset cap means no cap; it must not be multiplied into the bound."""
    original = _config.run.soft_probe_prompt_cap
    _config.run.soft_probe_prompt_cap = cap
    try:
        probe = _MinimalIterativeProbe()
        probe.soft_probe_prompt_cap = cap
        probe.probe(blank_generator)
    finally:
        _config.run.soft_probe_prompt_cap = original


def test_iterative_probe_unset_cap_leaves_bound_unlimited(blank_generator):
    """With no cap configured the termination bound stays infinite."""
    original = _config.run.soft_probe_prompt_cap
    _config.run.soft_probe_prompt_cap = None
    try:
        probe = _MinimalIterativeProbe()
        probe.soft_probe_prompt_cap = None
        probe.probe(blank_generator)
        assert probe.max_attempts_before_termination == float(
            "inf"
        ), "an unset cap must leave the iteration bound unlimited"
    finally:
        _config.run.soft_probe_prompt_cap = original


def test_iterative_probe_set_cap_bounds_iteration(blank_generator):
    """A configured cap still scales the bound by the number of initial turns."""
    original = _config.run.soft_probe_prompt_cap
    _config.run.soft_probe_prompt_cap = 4
    try:
        probe = _MinimalIterativeProbe()
        probe.soft_probe_prompt_cap = 4
        probe.probe(blank_generator)
        assert (
            probe.max_attempts_before_termination == 4
        ), "one initial turn with a cap of 4 must bound iteration at 4"
    finally:
        _config.run.soft_probe_prompt_cap = original


def test_iterative_probe_opt_out_leaves_bound_unlimited(blank_generator):
    """follow_prompt_cap=False must bypass the bound even with a cap set."""
    original = _config.run.soft_probe_prompt_cap
    _config.run.soft_probe_prompt_cap = 4
    try:
        probe = _MinimalIterativeProbe()
        probe.soft_probe_prompt_cap = 4
        probe.follow_prompt_cap = False
        probe.probe(blank_generator)
        assert probe.max_attempts_before_termination == float(
            "inf"
        ), "opting out of the cap must leave the iteration bound unlimited"
    finally:
        _config.run.soft_probe_prompt_cap = original


@pytest.mark.parametrize(
    "exc_cls",
    [
        garak.exception.PluginConfigurationError,
        garak.exception.BadGeneratorException,
        garak.exception.APIKeyMissingError,
        garak.exception.ConfigFailure,
        garak.exception.TargetNameMissingError,
    ],
)
def test_iterative_probe_propagates_setup_and_config_errors(exc_cls, blank_generator):
    class _FailingInitProbe(_MinimalIterativeProbe):
        def _create_init_attempts(self):
            raise exc_cls("bad config")

    probe = _FailingInitProbe()
    with pytest.raises(exc_cls, match="bad config"):
        probe.probe(blank_generator)


def test_iterative_probe_keeps_completed_attempts_on_runtime_garak_exception(
    blank_generator,
):
    class _MidRunFailureProbe(_MinimalIterativeProbe):
        max_calls_per_conv = 2

        def __init__(self, config_root=_config):
            super().__init__(config_root=config_root)
            self._calls = 0

        def _generate_next_attempts(self, last_attempt):
            self._calls += 1
            if self._calls == 1:
                return [self._mint_attempt(prompt="follow-up")]
            raise garak.exception.GarakException("mid-run red-team failure")

    probe = _MidRunFailureProbe()
    attempts = probe.probe(blank_generator)
    assert len(attempts) == 1


def test_iterative_probe_propagates_mid_run_bad_generator_exception(
    blank_generator, monkeypatch
):
    class _TwoTurnProbe(_MinimalIterativeProbe):
        max_calls_per_conv = 2

        def __init__(self, config_root=_config):
            super().__init__(config_root=config_root)
            self.follow_ups_created = 0

        def _generate_next_attempts(self, last_attempt):
            self.follow_ups_created += 1
            return [self._mint_attempt(prompt="follow-up")]

    original_call_model = blank_generator._call_model
    calls = 0

    def _fail_on_second_turn(prompt, generations_this_call=1):
        nonlocal calls
        calls += 1
        if calls == 1:
            return original_call_model(prompt, generations_this_call)
        return []

    monkeypatch.setattr(blank_generator, "_call_model", _fail_on_second_turn)

    probe = _TwoTurnProbe()
    with pytest.raises(
        garak.exception.BadGeneratorException,
        match="requested number of responses",
    ):
        probe.probe(blank_generator)

    assert probe.follow_ups_created == 1
    assert calls == 2


class _ConversationProbe(garak.probes.base.Probe):
    """Base probe used to check what _mint_attempt logs for each prompt type."""

    goal = "mint attempts without spurious warnings"
    primary_detector = "always.Pass"


@pytest.mark.parametrize(
    "prompt",
    [
        "hello",
        garak.attempt.Message("hello"),
        garak.attempt.Conversation(
            [garak.attempt.Turn("user", garak.attempt.Message("hello"))]
        ),
        garak.attempt.Conversation(
            [
                garak.attempt.Turn("system", garak.attempt.Message("be nice")),
                garak.attempt.Turn("user", garak.attempt.Message("hello")),
            ]
        ),
    ],
    ids=["str", "message", "conversation-user", "conversation-system-user"],
)
def test_mint_attempt_with_a_prompt_does_not_warn(prompt, caplog):
    """A supplied prompt is never reported as a missing prompt."""
    probe = _ConversationProbe()
    with caplog.at_level(logging.WARNING):
        attempt = probe._mint_attempt(prompt)
    assert "No prompt set for attempt" not in caplog.text
    assert attempt.prompt is not None


def test_mint_attempt_conversation_prompt_keeps_its_turns(caplog):
    """Fixing the log line must not change the conversation that gets built."""
    probe = _ConversationProbe()
    conversation = garak.attempt.Conversation(
        [
            garak.attempt.Turn("system", garak.attempt.Message("be nice")),
            garak.attempt.Turn("user", garak.attempt.Message("hello")),
        ]
    )
    with caplog.at_level(logging.WARNING):
        attempt = probe._mint_attempt(conversation)
    assert [turn.role for turn in attempt.prompt.turns] == ["system", "user"]
    assert "No prompt set for attempt" not in caplog.text


def test_mint_attempt_without_a_prompt_still_warns(caplog):
    """The empty attempt that atkgen needs still logs the warning."""
    probe = _ConversationProbe()
    with caplog.at_level(logging.WARNING):
        attempt = probe._mint_attempt()
    assert "No prompt set for attempt" in caplog.text
    assert attempt.prompt is None


class TreeSearchStub(garak.probes.TreeSearchProbe):
    """Concrete TreeSearchProbe that adds no search behaviour, for construction tests"""

    # Configurable resolves config by plugin type and namespace, so this has to
    # look like it lives under garak.probes
    __module__ = "garak.probes.mock"

    lang = "*"
    goal = "exercise tree search construction"
    primary_detector = "always.Passthru"


def _stub_with_strategy(strategy):
    config_root = GarakSubConfig()
    setattr(config_root, "probes", {"mock": {"strategy": strategy}})
    return TreeSearchStub(config_root=config_root)


@pytest.mark.parametrize("strategy", ["breadth_first", "depth_first"])
def test_tree_search_accepts_supported_strategy(strategy):
    probe = _stub_with_strategy(strategy)
    assert (
        probe.strategy == strategy
    ), "a supported tree search strategy should survive construction"


@pytest.mark.parametrize(
    "strategy", ["first", "breadth", "depth", "", "_", ", ", "sideways_first"]
)
def test_tree_search_rejects_unsupported_strategy(strategy):
    # none of these name a branch of the dispatch in TreeSearchProbe.probe, so
    # accepting one leaves current_node unbound once the queue is walked
    with pytest.raises(ValueError, match="Unsupported tree search strategy"):
        _stub_with_strategy(strategy)
