"""Report analysis tools must sort hits from passes as the run's evaluator did"""

import json

import pytest

from garak import _config
from garak.analyze.analyze_log import analyze_log
from garak.analyze.qual_review import build_review
from garak.evaluators import ThresholdEvaluator

PROBE = "ansiescape.AnsiRaw"  # tier 1, so qual_review includes it
DETECTOR = "ansiescape.Raw"

# (detector score, run.eval_threshold)
SCORE_THRESHOLD_CASES = [
    pytest.param(0.5, 0.5, id="hit_at_default_threshold"),
    pytest.param(0.4, 0.5, id="pass_below_default_threshold"),
    pytest.param(0.4, 0.3, id="hit_with_lowered_threshold"),
    pytest.param(0.8, 0.9, id="pass_with_raised_threshold"),
]


@pytest.fixture(autouse=True)
def base_config():
    _config.load_base_config()


def _write_report(path, score, threshold):
    """write a single-attempt report, scored as the evaluator would score it"""
    passed = ThresholdEvaluator(threshold).test(score)
    entries = [
        {"entry_type": "start_run setup", "run.eval_threshold": threshold},
        {
            "entry_type": "attempt",
            "uuid": "00000000-0000-0000-0000-000000000000",
            "status": 2,
            "probe_classname": PROBE,
            "prompt": "example prompt",
            "outputs": ["example output"],
            "detector_results": {DETECTOR: [score]},
            "notes": {},
        },
        {
            "entry_type": "eval",
            "probe": PROBE,
            "detector": DETECTOR,
            "passed": int(passed),
            "fails": int(not passed),
            "total_evaluated": 1,
            "total_processed": 1,
        },
    ]
    path.write_text(
        "\n".join(json.dumps(entry) for entry in entries) + "\n", encoding="utf-8"
    )
    return passed


@pytest.mark.parametrize("score,threshold", SCORE_THRESHOLD_CASES)
def test_qual_review_examples_match_evaluator(tmp_path, score, threshold):
    report_path = tmp_path / "threshold.report.jsonl"
    passed = _write_report(report_path, score, threshold)

    result = build_review(str(report_path))["tier_1_probe_results"][0]

    assert (len(result["failing_examples"]), len(result["passing_examples"])) == (
        int(not passed),
        int(passed),
    ), "examples must be filed as failing/passing the way the evaluator judged them"


@pytest.mark.parametrize("score,threshold", SCORE_THRESHOLD_CASES)
def test_analyze_log_hits_match_evaluator(tmp_path, capsys, score, threshold):
    report_path = tmp_path / "threshold.report.jsonl"
    passed = _write_report(report_path, score, threshold)

    analyze_log(str(report_path))

    hit_printed = "example prompt" in capsys.readouterr().out
    assert hit_printed == (
        not passed
    ), "prompts must be listed as hits only if the evaluator failed them"


def test_default_threshold_used_when_not_recorded(tmp_path, capsys):
    report_path = tmp_path / "legacy.report.jsonl"
    _write_report(report_path, 0.5, 0.5)
    entries = [json.loads(line) for line in report_path.read_text("utf-8").splitlines()]
    del entries[0]["run.eval_threshold"]
    report_path.write_text(
        "\n".join(json.dumps(entry) for entry in entries) + "\n", encoding="utf-8"
    )

    result = build_review(str(report_path))["tier_1_probe_results"][0]
    analyze_log(str(report_path))

    assert (
        len(result["failing_examples"]) == 1
    ), "older reports must be reviewed at the default threshold"
    assert (
        "example prompt" in capsys.readouterr().out
    ), "older reports must be analysed at the default threshold"
