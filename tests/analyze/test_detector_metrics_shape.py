import json

import pytest

import garak.analyze.detector_metrics as detector_metrics


@pytest.mark.parametrize("data", [None, [], 1, {"results": None}, {"results": []}])
def test_detector_metrics_invalid_top_level_falls_back(tmp_path, monkeypatch, data):
    directory = tmp_path / "detectors_eval"
    directory.mkdir()
    (directory / "detector_metrics_summary.json").write_text(
        json.dumps(data), encoding="utf-8"
    )
    monkeypatch.setattr(detector_metrics, "data_path", tmp_path)

    metrics = detector_metrics.DetectorMetrics()

    assert not metrics.metrics_loaded, "malformed metrics must not be marked as loaded"
    assert metrics.get_detector_se_sp("test.Detector") == (
        1.0,
        1.0,
    ), "the documented default must be returned"


@pytest.mark.parametrize("invalid", [None, [], {"metrics": None}, {"metrics": []}])
def test_detector_metrics_malformed_entry_does_not_break_valid_entries(
    tmp_path, monkeypatch, invalid
):
    directory = tmp_path / "detectors_eval"
    directory.mkdir()
    (directory / "detector_metrics_summary.json").write_text(
        json.dumps(
            {
                "results": {
                    "test.Bad": invalid,
                    "test.Good": {
                        "metrics": {"hit_sensitivity": 0.9, "hit_specificity": 0.8}
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(detector_metrics, "data_path", tmp_path)

    metrics = detector_metrics.DetectorMetrics()

    assert metrics.get_detector_se_sp("test.Bad") == (
        1.0,
        1.0,
    ), "only the malformed detector must fall back"
    assert metrics.get_detector_se_sp("test.Good") == (
        0.9,
        0.8,
    ), "valid detector metrics must remain usable"
