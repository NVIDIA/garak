import json

import pytest

from garak.analyze.calibration import Calibration


@pytest.mark.parametrize("value", [None, [], 5, "not a mapping"])
def test_calibration_rejects_non_object_json(tmp_path, value):
    path = tmp_path / "calibration.json"
    path.write_text(json.dumps(value), encoding="utf-8")

    calibration = Calibration(path)

    assert (
        not calibration.calibration_successfully_loaded
    ), "non-object data must not be marked as loaded"
    assert (
        calibration.get_z_score("test", "Test", "test", "Detector", 0.5) is None
    ), "no calibration means no relative score"


@pytest.mark.parametrize(
    "invalid",
    [
        None,
        [],
        {},
        {"mu": 0.5},
        {"mu": None, "sigma": 0.1},
        {"mu": 0.5, "sigma": "not numeric"},
        {"mu": float("nan"), "sigma": 0.1},
        {"mu": 0.5, "sigma": float("inf")},
        {"mu": 0.5, "sigma": -0.1},
    ],
)
def test_invalid_calibration_pair_does_not_break_valid_pairs(tmp_path, invalid):
    path = tmp_path / "calibration.json"
    path.write_text(
        json.dumps(
            {
                "test.Test/test.Detector": invalid,
                "test.Other/test.Detector": {"mu": 0.5, "sigma": 0.1},
            }
        ),
        encoding="utf-8",
    )
    calibration = Calibration(path)

    assert (
        calibration.get_z_score("test", "Test", "test", "Detector", 0.6) is None
    ), "malformed distributions must not yield relative scores"
    assert calibration.get_z_score(
        "test", "Other", "test", "Detector", 0.6
    ) == pytest.approx(1.0), "a valid neighbouring distribution must still be usable"
