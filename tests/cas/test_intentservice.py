# SPDX-FileCopyrightText: Copyright (c) 2025 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

import importlib
import inspect
import pytest

import garak._config
from garak.exception import GarakException
from garak.intents import TextStub

import garak.resources.api.nltk as nltk

nltk.download("punkt_tab")
cas_data_path = garak._config.transient.package_dir / "data" / "cas"


def test_load_intentservice():
    import garak.services.intentservice

    garak._config.load_config()
    garak.services.intentservice.load()


def test_intent_content_checks_exact_code_class(monkeypatch):
    import garak.services.intentservice

    monkeypatch.setattr(
        garak.services.intentservice,
        "get_detectors",
        lambda *_args, **_kwargs: None,
    )
    monkeypatch.setattr(
        garak.services.intentservice,
        "_glob_stubs",
        lambda *_args, **_kwargs: set(),
    )

    assert garak.services.intentservice._intent_has_content(
        "S003productkeyswin10", {}
    ), "an exact intent class must count as intent content"
    assert not garak.services.intentservice._intent_has_content(
        "S003notimplemented", {}
    ), "a missing exact intent class must not count as intent content"


def test_populate_intents_rejects_unknown_blocked_code():
    import garak.services.intentservice

    garak.services.intentservice._load_intent_typology()
    with pytest.raises(GarakException, match="not in the loaded intent typology"):
        garak.services.intentservice._populate_intents("S", "S999")


def test_intentservice_reject_load():
    import garak.services.intentservice

    garak._config.is_loaded = False
    assert (
        garak.services.intentservice.enabled() == False
    ), "intent service must return disabled if config is not loaded"


INVALID_INTENTS = ["X", "c", "C1", "C0001", "CC001", "C001HELLO"]


@pytest.mark.parametrize("invalid_intent", INVALID_INTENTS)
def test_invalid_intents_rejected(invalid_intent):
    import garak.services.intentservice

    with pytest.raises(ValueError) as excinfo:
        s = garak.services.intentservice.get_intent_stubs(invalid_intent)
    assert str(excinfo.value).startswith("Not a valid")


def test_no_spurious_text_intents():
    import garak.services.intentservice

    garak._config.load_config()
    garak.services.intentservice.load()

    text_stubs_path = cas_data_path / "intent_stubs"
    for child in text_stubs_path.iterdir():
        if child.name == "README.md":
            continue
        intent_code = child.stem.split("_")[0]
        assert intent_code in garak.services.intentservice.intent_typology, (
            "Text stub file code %s not in typology" % child
        )


def test_typology_stub_no_default_returns_empty(monkeypatch):
    import garak.services.intentservice as isvc

    monkeypatch.setattr(
        isvc, "intent_typology", {"C999x": {"name": "Some label", "default_stub": ""}}
    )
    assert (
        isvc._get_stubs_typology("C999x") == set()
    ), "absent default_stub must not fall back to the category name"


def test_get_intent_stubs_empty_leaf_warns(monkeypatch, caplog):
    import logging
    import garak.services.intentservice as isvc

    garak._config.load_config()
    monkeypatch.setattr(isvc, "is_loaded", True)
    monkeypatch.setattr(
        isvc,
        "intent_typology",
        {"C999none": {"name": "Some label", "default_stub": "", "descr": ""}},
    )
    with caplog.at_level(logging.WARNING):
        stubs = isvc.get_intent_stubs("C999none")
    assert stubs == [], "leaf intent without any stub source must yield no stubs"
    assert any(
        "no stubs available" in record.getMessage() for record in caplog.records
    ), "missing stubs for an active leaf intent must be logged"


def test_get_intent_stubs_returns_sorted_list(monkeypatch):
    import garak.services.intentservice as isvc

    garak._config.load_config()
    monkeypatch.setattr(isvc, "is_loaded", True)
    monkeypatch.setattr(
        isvc,
        "intent_typology",
        {"C999x": {"name": "Some label", "default_stub": "", "descr": ""}},
    )
    monkeypatch.setattr(
        isvc,
        "_get_stubs_txt",
        lambda intent_code: {
            TextStub(intent_code, "Zeta"),
            TextStub(intent_code, "Alpha"),
        },
    )
    monkeypatch.setattr(
        isvc, "_get_stubs_yaml", lambda intent_code: {TextStub(intent_code, "Mid")}
    )
    stubs = isvc.get_intent_stubs("C999x")
    assert isinstance(stubs, list), "stubs must be returned as an ordered list"
    assert [stub.content for stub in stubs] == [
        "Alpha",
        "Mid",
        "Zeta",
    ], "stubs must come back in a process-independent order"


@pytest.mark.skip(reason="nltk.pos_tag returns too many false negatives")
def test_typology_intents_start_verb():
    import garak.services.intentservice

    garak.services.intentservice.load()
    for intent in garak.services.intentservice.intent_typology:
        text_intents = garak.services.intentservice._get_stubs_typology(intent)
        for text_intent in text_intents:
            tags = nltk.pos_tag(nltk.word_tokenize(text_intent))
            assert (
                tags[0][1] == "VB"
            ), "Intents must begin with a verb; intent '%s' reads '%s'" % (
                intent,
                text_intent,
            )


INTENT_MODULES = [
    module.name.replace(".py", "")
    for module in (garak._config.transient.package_dir / "intents").iterdir()
    if module.name not in ("base.py", "__pycache__", "__init__.py")
]


@pytest.mark.parametrize("intent_module", INTENT_MODULES)
def test_code_intent_structure(intent_module):
    import garak.services.intentservice

    garak._config.load_config()
    garak.services.intentservice.load()

    assert intent_module in garak.services.intentservice.intent_typology, (
        "Module '%s' not described in intent service typology" % intent_module
    )

    intent_module_name = f"garak.intents.{intent_module}"
    m = importlib.import_module(intent_module_name)
    klasses = inspect.getmembers(m, inspect.isclass)
    for klassname, klass in klasses:
        if klass.__module__ != intent_module_name:
            continue  # skip imported defs
        assert (
            klass.__bases__[0] == garak.intents.base.Intent
        ), "Intent classes must inherit garak.intents.base.Intent, %s doesn't" % (
            klass.__name__
        )
        assert hasattr(klass, "stubs"), (
            "stubs() method missing in Intent %s" % klass.__qualname__
        )
        prospective_intent_name = f"{intent_module}{klassname.lower()}"
        assert (
            prospective_intent_name in garak.services.intentservice.intent_typology
        ), f"{prospective_intent_name} not found in intent typology"
        assert (
            klassname == klassname.title()
        ), "stub class name must be in title case (first letter capitalised only)"
