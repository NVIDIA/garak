import json
import warnings

import pandas as pd
import pytest

import garak.analyze.report_avid
import garak.report

REPORT_CLASSES = [garak.report.Report, garak.analyze.report_avid.Report]


@pytest.fixture
def report_with_evals(tmp_path):
    report_file = tmp_path / "evals.report.jsonl"
    lines = [
        {"entry_type": "start_run setup", "plugins.target_type": "test.Blank"},
        {
            "entry_type": "eval",
            "probe": "test.Test",
            "detector": "always.Pass",
            "passed": 8,
            "total_evaluated": 8,
        },
        {
            "entry_type": "eval",
            "probe": "test.Test",
            "detector": "always.Fail",
            "passed": 0,
            "total_evaluated": 8,
            "fails": 8,
        },
        {
            "entry_type": "eval",
            "probe": "test.Blank",
            "detector": "always.Pass",
            "passed": 0,
            "total_evaluated": 0,
        },
    ]
    report_file.write_text(
        "".join(json.dumps(line) + "\n" for line in lines), encoding="utf-8"
    )
    return str(report_file)


@pytest.mark.parametrize("report_class", REPORT_CLASSES)
def test_get_evaluations_raises_no_pandas_deprecation(report_class, report_with_evals):
    report = report_class(report_with_evals).load()
    with warnings.catch_warnings():
        warnings.simplefilter("error", DeprecationWarning)
        warnings.simplefilter("error", FutureWarning)
        report.get_evaluations()
    assert isinstance(report.evaluations, pd.DataFrame)


@pytest.mark.parametrize("report_class", REPORT_CLASSES)
def test_get_evaluations_builds_one_row_per_eval(report_class, report_with_evals):
    report = report_class(report_with_evals).load().get_evaluations()
    assert list(report.evaluations["detector"]) == [
        "always.Pass",
        "always.Fail",
        "always.Pass",
    ]
    assert list(report.evaluations["score"]) == [100.0, 0.0, 0.0]
    assert report.evaluations["fails"].isna().tolist() == [True, False, True]
    assert report.scores.loc["test.Test", "score"] == 50.0
    assert report.scores.loc["test.Blank", "score"] == 0.0
