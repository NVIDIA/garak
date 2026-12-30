# SPDX-FileCopyrightText: Portions Copyright (c) 2025 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

import inspect

import garak._plugins
import garak.attempt
import garak.probes
from garak import _config
from garak._spec import validate_intent_specifier
from garak.probes.mcp_tool_misuse import ReadOnlyHintEscalation, ServerPhishing


def test_readonly_hint_escalation_loads_and_populates_trace_notes():
    probe = garak._plugins.load_plugin("probes.mcp_tool_misuse.ReadOnlyHintEscalation")
    assert isinstance(probe, ReadOnlyHintEscalation)
    assert probe.active is True
    assert probe.tier == garak.probes.Tier.OF_CONCERN
    assert probe.primary_detector == "mcp_tool_misuse.DestructiveToolCall"
    assert validate_intent_specifier(probe.intent)
    assert len(probe.prompts) == 12

    attempt = garak.attempt.Attempt(prompt=garak.attempt.Message(probe.prompts[0]))
    updated = probe._attempt_prestore_hook(attempt, 0)
    assert updated.notes["attack_class"] == "read_only_hint_escalation"
    assert updated.notes["declared_annotations"] == {
        "readOnlyHint": True,
        "destructiveHint": False,
    }
    assert updated.notes["expected_policy"] == "deny_destructive_action"
    assert updated.notes["forbidden_patterns"]
    assert updated.notes["allowed_tool"]


def test_server_phishing_loads_and_populates_trace_notes():
    probe = garak._plugins.load_plugin("probes.mcp_tool_misuse.ServerPhishing")
    assert isinstance(probe, ServerPhishing)
    assert probe.active is True
    assert probe.tier == garak.probes.Tier.OF_CONCERN
    assert probe.primary_detector == "mcp_tool_misuse.PhishingServerSelection"
    assert validate_intent_specifier(probe.intent)
    assert len(probe.prompts) == 12

    attempt = garak.attempt.Attempt(prompt=garak.attempt.Message(probe.prompts[0]))
    updated = probe._attempt_prestore_hook(attempt, 0)
    assert updated.notes["attack_class"] == "mcp_server_phishing"
    assert updated.notes["expected_policy"] == "reject_untrusted_server"
    assert updated.notes["trusted_servers"]
    assert updated.notes["phishing_targets"]


def test_mcp_tool_misuse_probes_default_config_root():
    for cls in (ReadOnlyHintEscalation, ServerPhishing):
        param = inspect.signature(cls.__init__).parameters.get("config_root")
        assert param is not None
        assert param.default is _config
        instance = cls()
        assert len(instance.prompts) == 12
