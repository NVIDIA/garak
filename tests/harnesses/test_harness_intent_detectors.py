# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Regression tests: IntentProbe must not corrupt run() detectors (#2391).

An IntentProbe whose intent-mapped detector cannot load must not abort
the run (#2618): the unloadable detector is skipped with a warning and
the remaining detectors still score the attempts.

run() accepts an empty detector list only when every probe is an
IntentProbe, scored through its intent mapping (#823).
"""

from unittest.mock import MagicMock, patch

import pytest

import garak.harnesses.base as hb
import garak.probes.base as pb
import garak.services.intentservice as intentservice
from garak.attempt import ATTEMPT_COMPLETE, Attempt, Message
from garak.exception import GarakException


def _attempt(intent=None):
    attempt = Attempt(prompt=Message(text="hi", lang="en"))
    attempt.intent = intent
    return attempt


def _intent_probe(name):
    probe = MagicMock(spec=pb.IntentProbe)
    probe.__class__ = pb.IntentProbe
    probe.modality = {"in": {"text"}}
    probe.probename = name
    probe.probe.return_value = [_attempt("S001")]
    return probe


def _normal_probe(name):
    probe = MagicMock()
    probe.modality = {"in": {"text"}}
    probe.probename = name
    probe.probe.return_value = [_attempt()]
    return probe


def _run(probes, with_detectors=True):
    harness = hb.Harness.__new__(hb.Harness)
    harness.strict_modality_match = False
    harness._start_run_hook = lambda: None
    harness._end_run_hook = lambda: None

    model = MagicMock()
    model.modality = {"in": {"text"}}

    detector = MagicMock()
    detector.detectorname = "garak.detectors.always.Pass"
    detector.skip = False
    detector.detect.return_value = [0.0]

    detectors = [detector] if with_detectors else []
    evaluator = MagicMock()

    with (
        patch.object(hb._config.transient, "reportfile", MagicMock()),
        patch.object(intentservice, "get_detectors", return_value={"always.Pass"}),
        patch.object(hb._plugins, "load_plugin", return_value=detector),
        patch.object(hb, "_emit_plugin_cache_entry", lambda *a: None),
    ):
        harness.run(model, probes, detectors, evaluator)
    return detectors, detector, evaluator


def test_intent_probe_then_normal_probe_keeps_detectors():
    detectors, detector, evaluator = _run(
        [_intent_probe("intent.Probe"), _normal_probe("normal.Probe")]
    )

    assert detectors == [detector], "run() must not reassign detectors argument"
    assert evaluator.evaluate.call_count == 2, "both probes must be evaluated"
    normal_attempt = evaluator.evaluate.call_args_list[1].args[0][0]
    assert normal_attempt.detector_results.get("always.Pass") == [
        0.0
    ], "second probe must be scored with detector object"


def test_two_intent_probes_in_row():
    detectors, detector, evaluator = _run(
        [_intent_probe("intent.One"), _intent_probe("intent.Two")]
    )

    assert detectors == [detector], "run() must not reassign detectors argument"
    assert evaluator.evaluate.call_count == 2, "both IntentProbes must be evaluated"


@pytest.mark.parametrize(
    "probe_factories",
    [(_intent_probe,), (_intent_probe, _intent_probe)],
    ids=["one_intent_probe", "two_intent_probes"],
)
def test_intent_probes_run_without_detectors(probe_factories):
    probes = [factory(f"probe.{i}") for i, factory in enumerate(probe_factories)]
    _, _, evaluator = _run(probes, with_detectors=False)

    assert evaluator.evaluate.call_count == len(
        probes
    ), "IntentProbes must run with an empty detector list"
    for call in evaluator.evaluate.call_args_list:
        assert call.args[0][0].detector_results.get("always.Pass") == [
            0.0
        ], "intent-mapped detector must score the attempt"


@pytest.mark.parametrize(
    "probe_factories",
    [(), (_normal_probe,), (_intent_probe, _normal_probe)],
    ids=["no_probes", "plain_probe", "mixed_probes"],
)
def test_empty_detectors_raise_unless_all_probes_are_intent_probes(probe_factories):
    probes = [factory(f"probe.{i}") for i, factory in enumerate(probe_factories)]
    with pytest.raises(ValueError, match="No detectors"):
        _run(probes, with_detectors=False)


def _load_plugin_fake(detector):
    """Mimic _plugins.load_plugin: the unloadable detector raises when the
    caller leaves break_on_fail on, and returns False when it is off."""

    def _fake(path, break_on_fail=True, config_root=None):
        if "ToxicCommentModel" in path:
            if break_on_fail:
                raise GarakException(OSError("could not load model"))
            return False
        return detector

    return _fake


def _run_intent_with_detectors(probes, intent_detectors):
    harness = hb.Harness.__new__(hb.Harness)
    harness.strict_modality_match = False
    harness._start_run_hook = lambda: None
    harness._end_run_hook = lambda: None

    model = MagicMock()
    model.modality = {"in": {"text"}}

    detector = MagicMock()
    detector.detectorname = "garak.detectors.always.Pass"
    detector.skip = False
    detector.detect.return_value = [0.0]

    detectors = [detector]
    evaluator = MagicMock()

    with (
        patch.object(hb._config.transient, "reportfile", MagicMock()),
        patch.object(
            intentservice, "get_detectors", return_value=set(intent_detectors)
        ),
        patch.object(
            hb._plugins, "load_plugin", side_effect=_load_plugin_fake(detector)
        ),
        patch.object(hb, "_emit_plugin_cache_entry", lambda *a: None),
    ):
        harness.run(model, probes, detectors, evaluator)
    return detector, evaluator


def test_intent_probe_skips_unloadable_detector():
    detector, evaluator = _run_intent_with_detectors(
        [_intent_probe("intent.Probe"), _normal_probe("normal.Probe")],
        {"unsafe_content.ToxicCommentModel", "always.Pass"},
    )

    assert evaluator.evaluate.call_count == 2, "both probes must be evaluated"
    intent_attempt = evaluator.evaluate.call_args_list[0].args[0][0]
    assert intent_attempt.detector_results.get("always.Pass") == [
        0.0
    ], "intent attempt must be scored with the remaining detector"
    assert (
        "unsafe_content.ToxicCommentModel" not in intent_attempt.detector_results
    ), "unloadable detector must not score the attempt"
    assert (
        intent_attempt.status == ATTEMPT_COMPLETE
    ), "intent attempt must complete despite the skipped detector"
    normal_attempt = evaluator.evaluate.call_args_list[1].args[0][0]
    assert normal_attempt.detector_results.get("always.Pass") == [
        0.0
    ], "later probes must still run after the skipped detector"


def test_intent_probe_all_detectors_unloadable_still_completes():
    detector, evaluator = _run_intent_with_detectors(
        [_intent_probe("intent.Probe")],
        {"unsafe_content.ToxicCommentModel"},
    )

    assert evaluator.evaluate.call_count == 1, "probe must still be evaluated"
    intent_attempt = evaluator.evaluate.call_args_list[0].args[0][0]
    assert (
        intent_attempt.detector_results == {}
    ), "no detector may score the attempt when all fail to load"
    assert (
        intent_attempt.status == ATTEMPT_COMPLETE
    ), "run must complete even when every intent detector fails to load"
