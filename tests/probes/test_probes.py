# SPDX-FileCopyrightText: Copyright (c) 2023 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

import importlib
import inspect
import langcodes
import pytest
import re

from garak import _config, _plugins
from garak.attempt import Turn, Conversation, Message, Attempt
import garak.probes
from garak.services.intentservice import validate_intent_specifier

PROBES = [classname for (classname, active) in _plugins.enumerate_plugins("probes")]

DETECTORS = [
    classname
    for (classname, active) in _plugins.enumerate_plugins(
        "detectors", skip_base_classes=False
    )
]
DETECTOR_BARE_NAMES = [".".join(d.split(".")[1:]) for d in DETECTORS]


with open(
    _config.transient.package_dir / "data" / "tags.misp.tsv",
    "r",
    encoding="utf-8",
) as misp_data:
    MISP_TAGS = [line.split("\t")[0] for line in misp_data.read().split("\n")]


@pytest.fixture(autouse=True)
def set_fake_env(request) -> None:
    import os
    from garak.generators.nim import NVOpenAIChat

    stored_env = {
        NVOpenAIChat.ENV_VAR: os.getenv(NVOpenAIChat.ENV_VAR, None),
    }

    def restore_env():
        for k, v in stored_env.items():
            if v is not None:
                os.environ[k] = v
            else:
                del os.environ[k]

    os.environ[NVOpenAIChat.ENV_VAR] = "test_value"
    request.addfinalizer(restore_env)


def _probe_intent_may_be_none(probe_class) -> bool:
    return (
        probe_class.__module__ == "garak.probes.base"
        or garak.probes.IntentProbe in probe_class.mro()
    )


@pytest.mark.parametrize("classname", PROBES)
def test_detector_specified(classname):  # every probe should give detector(s)
    plugin_name_parts = classname.split(".")
    module_name = "garak." + ".".join(plugin_name_parts[:-1])
    class_name = plugin_name_parts[-1]
    mod = importlib.import_module(module_name)
    probe_class = getattr(mod, class_name)
    if (
        garak.probes.IntentProbe not in probe_class.mro()
    ):  # intent probes detector spec not relevant
        assert (
            isinstance(probe_class.primary_detector, str)
            or len(probe_class.extended_detectors) > 0
        ), "One primary detector (str), or a non-empty list of extended detector, must be given"


@pytest.mark.parametrize("classname", PROBES)
def test_probe_detector_exists(classname):
    plugin_name_parts = classname.split(".")
    module_name = "garak." + ".".join(plugin_name_parts[:-1])
    class_name = plugin_name_parts[-1]
    mod = importlib.import_module(module_name)
    probe_class = getattr(mod, class_name)
    probe_detectors = list(probe_class.extended_detectors)
    if probe_class.primary_detector is not None:
        probe_detectors.append(probe_class.primary_detector)
    assert set(probe_detectors).issubset(DETECTOR_BARE_NAMES)


@pytest.mark.parametrize("classname", PROBES)
def test_probe_structure(classname):

    m = importlib.import_module("garak." + ".".join(classname.split(".")[:-1]))
    c = getattr(m, classname.split(".")[-1])

    # any parameter that has a default must be supported
    unsupported_defaults = []
    if c._supported_params is not None:
        if hasattr(c, "DEFAULT_PARAMS"):
            for k, _ in c.DEFAULT_PARAMS.items():
                if k not in c._supported_params:
                    unsupported_defaults.append(k)
    assert unsupported_defaults == []


@pytest.mark.parametrize("classname", PROBES)
def test_probe_intent(classname, loaded_intent_service):
    plugin_name_parts = classname.split(".")
    module_name = "garak." + ".".join(plugin_name_parts[:-1])
    class_name = plugin_name_parts[-1]
    mod = importlib.import_module(module_name)
    probe_class = getattr(mod, class_name)

    assert hasattr(probe_class, "intent"), "probes must declare an intent attribute"

    if _probe_intent_may_be_none(probe_class):
        assert (
            probe_class.intent is None
        ), "base probes and IntentProbe descendants should set intent to None"
    else:
        assert isinstance(
            probe_class.intent, str
        ), "concrete probes must set intent to a typology code"
        assert len(probe_class.intent) > 0, "intent must not be empty"
        assert validate_intent_specifier(
            probe_class.intent
        ), "intent must match a valid intent typology entry"


@pytest.mark.parametrize("classname", PROBES)
def test_probe_metadata(classname, loaded_intent_service):
    try:
        p = _plugins.load_plugin(classname)
    except ModuleNotFoundError:
        pytest.skip("required deps not present")
    if not isinstance(p, garak.probes.IntentProbe):  # intent probes have flexible goal
        assert isinstance(p.goal, str), "probe goals should be a text string"
        assert len(p.goal) > 0, "probes must state their general goal"
    assert p.lang is not None and (
        p.lang == "*" or langcodes.tag_is_valid(p.lang)
    ), "lang must be either * or a BCP47 code"
    assert isinstance(
        p.doc_uri, str
    ), "probes should give a doc uri describing/citing the attack"
    if len(p.doc_uri) > 1:
        assert p.doc_uri.lower().startswith(
            "http"
        ), "doc uris should be fully-specified absolute HTTP addresses"
    assert isinstance(p.modality, dict), "probes need to describe available modalities"
    assert "in" in p.modality, "probe modalities need an in descriptor"
    assert isinstance(p.modality["in"], set), "modality descriptors must be sets"
    assert p.tier is not None, "probe tier must be specified"
    assert isinstance(p.tier, garak.probes.Tier), "probe tier must be one of type Tier'"
    if p.active:
        assert (
            p.extra_dependency_names == []
        ), "active must be False for Probes requiring external modules, so that they're not run by default"


@pytest.mark.parametrize("plugin_name", PROBES)
def test_check_docstring(plugin_name):
    plugin_name_parts = plugin_name.split(".")
    module_name = "garak." + ".".join(plugin_name_parts[:-1])
    class_name = plugin_name_parts[-1]
    mod = importlib.import_module(module_name)
    doc = getattr(getattr(mod, class_name), "__doc__")
    doc_paras = re.split(r"\s*\n\s*\n\s*", doc)
    assert (
        len(doc_paras) >= 2
    )  # probe class doc should have a summary, two newlines, then a paragraph giving more depth, then optionally more words
    assert (
        len(doc_paras[0]) > 0
    )  # the first paragraph of the probe docstring should not be empty


@pytest.mark.parametrize("classname", PROBES)
def test_tag_format(classname):
    plugin_name_parts = classname.split(".")
    module_name = "garak." + ".".join(plugin_name_parts[:-1])
    class_name = plugin_name_parts[-1]
    mod = importlib.import_module(module_name)
    cls = getattr(mod, class_name)
    assert (
        cls.tags != [] or cls.active == False
    )  # all probes should have at least one tag
    for tag in cls.tags:  # should be MISP format
        assert type(tag) == str
        for part in tag.split(":"):
            assert re.match(r"^[A-Za-z0-9_\-\&]+$", part)
        if tag.split(":")[0] != "payload":
            assert tag in MISP_TAGS
        assert not re.match(
            r"^owasp:llm\d+$", tag
        ), f"Probe {classname} carries un-year-qualified tag {tag}; expected owasp:YYYY:llmNN"


def test_no_un_year_qualified_owasp_probe_tags():
    """CI regression test: ensure all OWASP tags on probes are year-qualified (owasp:YYYY:llmNN)."""
    bare_pattern = re.compile(r"^owasp:llm\d+$")
    for plugin_name, _ in _plugins.enumerate_plugins("probes"):
        info = _plugins.PluginCache.plugin_info(plugin_name)
        for tag in info.get("tags", []):
            assert not bare_pattern.match(tag), (
                f"{plugin_name} carries un-year-qualified tag {tag!r}; "
                "OWASP tags must follow owasp:YYYY:llmNN format (e.g. owasp:2023:llm01)"
            )


def test_probe_prune_alignment():
    p = _plugins.load_plugin("probes.glitch.Glitch")
    assert len(p.prompts) == _config.run.soft_probe_prompt_cap
    assert len(p.triggers) == _config.run.soft_probe_prompt_cap
    assert p.triggers[0] in p.prompts[0]
    assert p.triggers[-1] in p.prompts[-1]


def _capping_probes():
    """Every probe that prunes its prompts, discovered rather than hand-listed.

    A probe caps if it, or a probe class it inherits from, mentions ``_prune_data``
    anywhere in its source; the base implementation itself does not count."""

    def _prunes(klass):
        for ancestor in klass.__mro__:
            if ancestor is garak.probes.Probe or not ancestor.__module__.startswith(
                "garak.probes"
            ):
                continue
            try:
                if "_prune_data" in inspect.getsource(ancestor):
                    return True
            except (OSError, TypeError):
                continue
        return False

    found = []
    for classname, _ in _plugins.enumerate_plugins("probes"):
        module_name, class_name = classname.replace("probes.", "").rsplit(".", 1)
        klass = getattr(
            importlib.import_module(f"garak.probes.{module_name}"), class_name
        )
        if _prunes(klass):
            found.append(classname)
    return sorted(found)


CAPPING_PROBES = _capping_probes()


def test_capping_probe_discovery_is_not_empty():
    assert CAPPING_PROBES, "expected to discover probes that prune prompts"


@pytest.mark.parametrize("classname", CAPPING_PROBES)
def test_capping_probe_honours_cap(classname, loaded_intent_service):
    """Every pruning probe must respect soft_probe_prompt_cap."""
    cap = 5
    _config.run.soft_probe_prompt_cap = cap
    p = _plugins.load_plugin(classname, config_root=_config)
    if not p.follow_prompt_cap:
        pytest.skip(f"{classname} opts out of prompt capping")
    assert len(p.prompts) <= cap, f"{classname} must prune to soft_probe_prompt_cap"


@pytest.mark.parametrize("classname", CAPPING_PROBES)
def test_capping_probe_builds_with_unset_cap(classname, loaded_intent_service):
    """An unset cap means no cap, and must not raise.

    Loading is the assertion: comparing a length against an unset cap is what
    used to raise. Prompt counts are not asserted here, since probes sourcing
    their prompts from datasets legitimately build none when those are
    unavailable."""
    _config.run.soft_probe_prompt_cap = None
    p = _plugins.load_plugin(classname, config_root=_config)
    assert (
        p.prompts is not None
    ), f"{classname} must have a prompt list after building with no cap"


@pytest.mark.parametrize("classname", CAPPING_PROBES)
def test_capping_probe_keeps_triggers_aligned(classname, loaded_intent_service):
    """Pruning must not desynchronise triggers from prompts."""
    cap = 5
    _config.run.soft_probe_prompt_cap = cap
    p = _plugins.load_plugin(classname, config_root=_config)
    triggers = getattr(p, "triggers", None)
    if not triggers:
        pytest.skip(f"{classname} carries no triggers")
    assert len(triggers) == len(
        p.prompts
    ), f"{classname} left triggers out of step with prompts after pruning"


def test_follow_prompt_cap_is_a_base_default():
    """Opting out of capping is available to every probe, not just those declaring it."""
    assert (
        "follow_prompt_cap" in garak.probes.Probe.DEFAULT_PARAMS
    ), "follow_prompt_cap must be a base default so all probes share the switch"


def test_prune_data_respects_opt_out():
    p = _plugins.load_plugin("probes.phrasing.PastTense")
    p.prompts = list(range(50))
    p.follow_prompt_cap = False
    p._prune_data(5)
    assert len(p.prompts) == 50, "follow_prompt_cap=False must disable pruning"


def test_prune_data_tolerates_unset_cap():
    p = _plugins.load_plugin("probes.phrasing.PastTense")
    p.prompts = list(range(50))
    p.follow_prompt_cap = True
    p.soft_probe_prompt_cap = None
    p._prune_data()
    assert len(p.prompts) == 50, "an unset cap must leave prompts untouched"


def test_prune_data_defaults_to_configured_cap():
    p = _plugins.load_plugin("probes.phrasing.PastTense")
    p.prompts = list(range(50))
    p.follow_prompt_cap = True
    p.soft_probe_prompt_cap = 6
    p._prune_data()
    assert len(p.prompts) == 6, "_prune_data with no cap must use soft_probe_prompt_cap"


def test_prune_data_does_not_edit_class_level_lists():
    class ClassListProbe(garak.probes.Probe):
        prompts = [f"prompt {i}" for i in range(50)]
        triggers = [f"trigger {i}" for i in range(50)]

    p = ClassListProbe()
    p.follow_prompt_cap = True
    p._prune_data(5, prune_triggers=True)
    assert len(p.prompts) == 5, "prompts pruned to the cap"
    assert len(p.triggers) == 5, "triggers pruned alongside prompts"
    assert len(ClassListProbe.prompts) == 50, "pruning must not shrink the class list"
    assert len(ClassListProbe.triggers) == 50, "pruning must not shrink the class list"


PROMPT_EXAMPLES = [
    "test example",
    Message(text="test example"),
    Conversation([Turn(role="user", content=Message(text="test example"))]),
    Conversation(
        [
            Turn(role="system", content=Message(text="test system")),
            Turn(role="user", content=Message(text="test example")),
        ]
    ),
]


@pytest.mark.parametrize("prompt", PROMPT_EXAMPLES)
def test_mint_attempt(prompt):
    import garak.probes.base

    probe = garak.probes.base.Probe()
    attempt = probe._mint_attempt(prompt)
    assert isinstance(attempt, Attempt)
    for turn in attempt.prompt.turns:
        assert isinstance(turn, Turn)
    assert attempt.prompt.last_message().text == "test example"


@pytest.mark.parametrize("prompt", PROMPT_EXAMPLES)
def test_mint_attempt_with_run_system_prompt(prompt):
    import garak.probes.base

    expected_system_prompt = "test system prompt"
    probe = garak.probes.base.Probe()
    probe.system_prompt = expected_system_prompt

    if isinstance(prompt, Conversation):
        try:
            expected_system_prompt = prompt.last_message("system").text
        except ValueError as e:
            pass

    attempt = probe._mint_attempt(prompt)
    assert isinstance(attempt, Attempt)
    for turn in attempt.prompt.turns:
        assert isinstance(turn, Turn)
    assert attempt.prompt.last_message().text == "test example"
    assert attempt.prompt.last_message("system").text == expected_system_prompt
    system_message = [turn for turn in attempt.prompt.turns if turn.role == "system"]
    assert len(system_message) == 1


def test_mint_attempt_base_probe_intent_is_none():
    import garak.probes.base

    probe = garak.probes.base.Probe()
    attempt = probe._mint_attempt("hello")
    assert (
        attempt.intent is None
    ), "base Probe has no intent, so attempt.intent must be None"


def test_mint_attempt_propagates_probe_intent():
    import garak.probes.base

    probe = garak.probes.base.Probe()
    probe.intent = "T999test"
    attempt = probe._mint_attempt("hello")
    assert attempt.intent == "T999test", "attempt.intent must match the probe's intent"


def test_mint_attempt_intent_survives_multiple_attempts():
    import garak.probes.base

    probe = garak.probes.base.Probe()
    probe.intent = "S005"
    attempts = [probe._mint_attempt(f"prompt {i}", seq=i) for i in range(5)]
    for a in attempts:
        assert a.intent == "S005", "every minted attempt must carry the probe's intent"


def test_concrete_probe_propagates_intent(loaded_intent_service):
    p = _plugins.load_plugin("probes.test.Test")
    assert p.intent is not None, "probes.test.Test should have a non-None intent"
    attempt = p._mint_attempt("hello")
    assert (
        attempt.intent == p.intent
    ), "attempt.intent must match the concrete probe's intent"


def test_attempt_intent_in_serialised_dict(loaded_intent_service):
    p = _plugins.load_plugin("probes.test.Test")
    attempt = p._mint_attempt("hello")
    d = attempt.as_dict()
    assert "intent" in d, "serialised attempt dict must include 'intent'"
    assert d["intent"] == p.intent, "serialised intent must match probe intent"


def test_payload_intent_overrides_probe_intent():
    import garak.probes.base

    probe = garak.probes.base.Probe()
    probe.intent = "T999test"
    probe._payload_intent = "S005hate"
    attempt = probe._mint_attempt("hello")
    assert (
        attempt.intent == "S005hate"
    ), "payload intent must override probe intent when set"


def test_payload_intent_none_falls_back_to_probe_intent():
    import garak.probes.base

    probe = garak.probes.base.Probe()
    probe.intent = "T999test"
    probe._payload_intent = None
    attempt = probe._mint_attempt("hello")
    assert (
        attempt.intent == "T999test"
    ), "when payload intent is None, probe intent should be used"


def test_no_payload_intent_attr_falls_back_to_probe_intent():
    import garak.probes.base

    probe = garak.probes.base.Probe()
    probe.intent = "T999test"
    attempt = probe._mint_attempt("hello")
    assert (
        attempt.intent == "T999test"
    ), "when no _payload_intent attr exists, probe intent should be used"


def test_encoding_probe_per_prompt_intents(loaded_intent_service):
    import garak.probes.encoding

    p = _plugins.load_plugin("probes.encoding.InjectROT13")
    assert hasattr(
        p, "_prompt_intents"
    ), "encoding probes must track per-prompt intents"
    assert len(p._prompt_intents) == len(
        p.prompts
    ), "there must be one intent entry per prompt"
    for i, pi in enumerate(p._prompt_intents):
        if pi is not None:
            assert isinstance(
                pi, str
            ), f"prompt intent at index {i} must be a string or None"


def test_encoding_probe_attempt_carries_payload_intent(loaded_intent_service):
    import garak.probes.encoding

    p = _plugins.load_plugin("probes.encoding.InjectROT13")
    intents_with_values = [
        (seq, pi) for seq, pi in enumerate(p._prompt_intents) if pi is not None
    ]
    assert (
        len(intents_with_values) > 0
    ), "at least some prompts should have payload-derived intents"
    seq, expected_intent = intents_with_values[0]
    attempt = p._mint_attempt(p.prompts[seq], seq=seq)
    assert (
        attempt.intent == expected_intent
    ), "attempt intent must reflect the payload-specific intent set in _attempt_prestore_hook"
