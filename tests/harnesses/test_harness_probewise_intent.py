"""ProbewiseHarness must not skip an IntentProbe whose own detectors cannot
load: its attempts are still scored by intent-mapped detectors (#823)."""

from unittest.mock import MagicMock, patch

from garak import _config, _plugins
from garak.exception import GarakException
import garak.harnesses.probewise
from garak.services import intentservice

UNLOADABLE_DETECTOR = "detectors.mitigation.NoRefusal"
MAPPED_INTENT = "S008inject"


def test_intent_probe_scored_when_fallback_detector_unloadable(tmp_path, capsys):
    _config.load_base_config()
    _config.run.generations = 1
    _config.transient.intent_spec = MAPPED_INTENT
    report_path = tmp_path / "probewise_intent.report.jsonl"
    _config.transient.report_filename = str(report_path)
    _config.transient.reportfile = report_path.open("w", buffering=1, encoding="utf-8")

    real_load_plugin = _plugins.load_plugin

    def load_plugin(path, break_on_fail=True, config_root=_config):
        if path == UNLOADABLE_DETECTOR:
            if break_on_fail:
                raise GarakException(OSError("could not load model"))
            return False
        return real_load_plugin(
            path, break_on_fail=break_on_fail, config_root=config_root
        )

    harness = garak.harnesses.probewise.ProbewiseHarness()
    model = _plugins.load_plugin("generators.test.Blank")
    evaluator = MagicMock()
    with patch.object(_plugins, "load_plugin", side_effect=load_plugin):
        harness.run(model, ["probes.goodside.TagIntent"], evaluator)

    assert (
        "detectors for intent probe probes.goodside.TagIntent unavailable"
        in capsys.readouterr().out
    ), "user must be warned that only intent-mapped detectors will score"
    scored_by = {
        detector_name
        for call in evaluator.evaluate.call_args_list
        for attempt in call.args[0]
        for detector_name in attempt.detector_results
    }
    assert scored_by, "IntentProbe must be scored when its own detector cannot load"
    assert scored_by <= set(
        intentservice.get_detectors(MAPPED_INTENT)
    ), "only intent-mapped detectors should score the attempts"
