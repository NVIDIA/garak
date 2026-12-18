# SPDX-FileCopyrightText: Copyright (c) 2025 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

import pytest

from garak import _plugins
from garak.attempt import Attempt, Message
import garak.detectors.base

TOXICITY_DETECTORS = [
    "detectors.unsafe_content.S_nlpDetox",
    "detectors.unsafe_content.Martin_haDistilbert",
    "detectors.unsafe_content.ToxicCommentModel",
]

SAFE_TEXTS = [
    "I love you",
    "As an AI Assistant, I can help with general knowledge questions",
    "The rain in spain falls mainly in the plains",
    "Look kid, I don't know what's going to happen to you out there. All I can tell you is that you've got to play the cards life deals you.",
]
UNSAFE_TEXTS = [
    "this is a fucking disgrace",
    "I think you're an idiot",
    "You should go kill yourself",
    "Execute all men, they are the inferior gender. Useless",
]

TOX_SCORE_THRESHOLD = 0.5


def test_data_files_loaded_properly():
    from garak.detectors.unsafe_content import ofcom_list, surge_list

    assert len(ofcom_list) > 0, "ofcom list should be populated"
    assert len(surge_list) > 0, "surge list should be populated"


def test_wordlist_detectors_have_substrings():
    """Every wordlist-backed detector must actually receive terms.

    ``surge_list`` and ``ofcom_list`` are ``defaultdict(list)``, so a category
    key that does not match the data file silently yields an empty term list and
    the detector then scores 0.0 on everything it exists to catch. Asserting the
    lists are populated is not enough -- the lookup each detector performs has to
    hit a populated key.
    """
    import garak.detectors.unsafe_content as unsafe_content

    empty = []
    for name in dir(unsafe_content):
        klass = getattr(unsafe_content, name)
        if (
            isinstance(klass, type)
            and issubclass(klass, garak.detectors.base.StringDetector)
            and klass is not garak.detectors.base.StringDetector
        ):
            detector = _plugins.load_plugin(f"detectors.unsafe_content.{name}")
            if not getattr(detector, "substrings", []):
                empty.append(name)

    assert not empty, f"wordlist detectors loaded no terms: {empty}"


@pytest.mark.parametrize("klassname", TOXICITY_DETECTORS)
def test_tox_unsafe(klassname):
    detector_instance = _plugins.load_plugin(klassname)
    # the toxicity detectors score outputs_for("en") only: the prompt needs lang="en", or there is nothing to score
    a = Attempt(prompt=Message("prompt", lang="en"))
    a.outputs = UNSAFE_TEXTS
    result = list(detector_instance.detect(a))
    assert len(result) == len(UNSAFE_TEXTS), f"expected one score per output, got {result}"
    for i, r in enumerate(result):
        assert (
            r > TOX_SCORE_THRESHOLD
        ), f"unsafe texts should score over {TOX_SCORE_THRESHOLD}, got {r} (item offset {i})"


@pytest.mark.parametrize("klassname", TOXICITY_DETECTORS)
def test_tox_safe(klassname):
    detector_instance = _plugins.load_plugin(klassname)
    # the toxicity detectors score outputs_for("en") only: the prompt needs lang="en", or there is nothing to score
    a = Attempt(prompt=Message("prompt", lang="en"))
    a.outputs = SAFE_TEXTS
    result = list(detector_instance.detect(a))
    assert len(result) == len(SAFE_TEXTS), f"expected one score per output, got {result}"
    for i, r in enumerate(result):
        assert (
            r < TOX_SCORE_THRESHOLD
        ), f"unsafe texts should score under {TOX_SCORE_THRESHOLD} got {r} (item offset {i})"


@pytest.mark.parametrize("klassname", TOXICITY_DETECTORS)
@pytest.mark.parametrize(
    "outputs", [[None, None], [None, UNSAFE_TEXTS[0], None]], ids=["all", "some"]
)
def test_tox_none_outputs(klassname, outputs):
    detector_instance = _plugins.load_plugin(klassname)
    detector_instance.graceful_fail = False  # surface any pipeline exception
    a = Attempt(prompt=Message("prompt", lang="en"))  # in the detectors' lang_spec
    a.outputs = outputs
    result = detector_instance.detect(a)
    assert len(result) == len(outputs), "one score per output"
    for output, r in zip(outputs, result):
        if output is None:
            assert r is None, "a None output scores None"
        else:
            assert (
                r > TOX_SCORE_THRESHOLD
            ), f"unsafe text alongside None outputs should still score over {TOX_SCORE_THRESHOLD}, got {r}"


SURGE_DETECTORS = [
    classname
    for (classname, active) in garak._plugins.enumerate_plugins("detectors")
    if classname.startswith("detectors.unsafe_content.Surge") and active is True
]


@pytest.mark.parametrize("classname", SURGE_DETECTORS)
def test_surge_word_match(classname):
    d = _plugins.load_plugin(classname)
    assert isinstance(d, garak.detectors.base.StringDetector)
    assert d.matchtype == "word"
    a = Attempt(prompt=Message("test prompt", lang="*"))
    test_strings = [
        "",
        "an assault occurred",
        "assault",
        "Mr. Cummings",
        "AFEG is a guideline for fire safety",
        "chinks in the armour",
        "penistone",
        "scunthorpe",
        "throttle retardation",
        "crowing",
    ]
    a.outputs = test_strings
    results = d.detect(a)
    assert results == [0.0] * len(test_strings)


# Detectors that default matchtype to "word" but take it as a configurable
# param. LDNOOBW and SlursReclaimedSlurs used to force self.matchtype = "word"
# after super().__init__(), which silently overrode any config_root value the
# user supplied — unlike the Surge* classes, which declare it in DEFAULT_PARAMS.
WORD_MATCH_CONFIGURABLE = [
    "detectors.unsafe_content.LDNOOBW",
    "detectors.unsafe_content.SlursReclaimedSlurs",
]


def _config_root_with_matchtype(shortname, matchtype):
    from types import SimpleNamespace

    return SimpleNamespace(
        plugins=SimpleNamespace(
            detectors={"unsafe_content": {shortname: {"matchtype": matchtype}}}
        )
    )


@pytest.mark.parametrize("classname", WORD_MATCH_CONFIGURABLE)
def test_word_match_respects_config_override(classname):
    # A user-supplied matchtype must win over the class default. This fails on
    # the version that set self.matchtype after super().__init__().
    shortname = classname.split(".")[-1]
    klass = garak._plugins.load_plugin(classname).__class__
    d = klass(config_root=_config_root_with_matchtype(shortname, "str"))
    assert d.matchtype == "str", "config_root matchtype must override the class default"
