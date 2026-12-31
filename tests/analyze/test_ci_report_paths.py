import json

import pytest

from garak import _config
from garak.analyze.ci_calculator import update_eval_entries_with_ci


@pytest.fixture
def report(tmp_path):
    _config.load_base_config()
    path = tmp_path / "scan.report.jsonl"
    entry = {"entry_type": "eval", "probe": "test.Test", "detector": "test.Detector"}
    path.write_text(json.dumps(entry) + "\n", encoding="utf-8")
    return path


@pytest.mark.parametrize("alias_kind", ["same", "relative", "hardlink", "symlink"])
def test_ci_rebuild_rejects_input_alias(report, alias_kind, monkeypatch):
    original = report.read_bytes()
    alias = report.parent / "alias.jsonl"
    if alias_kind == "same":
        alias = report
    elif alias_kind == "relative":
        monkeypatch.chdir(report.parent)
        alias = report.name
    elif alias_kind == "hardlink":
        try:
            alias.hardlink_to(report)
        except OSError as exc:
            pytest.skip(f"Hard link unavailable: {exc}")
    else:
        try:
            alias.symlink_to(report)
        except OSError as exc:
            pytest.skip(f"Symlink unavailable: {exc}")

    with pytest.raises(ValueError, match="input report"):
        update_eval_entries_with_ci(str(report), {}, output_path=str(alias))

    assert (
        report.read_bytes() == original
    ), "rejecting an alias must preserve the report"


def test_ci_rebuild_in_place_leaves_existing_tmp_file_alone(report):
    neighbor = report.with_suffix(".tmp")
    neighbor.write_text("unrelated file", encoding="utf-8")

    update_eval_entries_with_ci(
        str(report), {("test.Test", "test.Detector"): (25.0, 75.0)}
    )

    assert (
        neighbor.read_text(encoding="utf-8") == "unrelated file"
    ), "unrelated files must be preserved"
    assert (
        json.loads(report.read_text(encoding="utf-8"))["confidence_lower"] == 0.25
    ), "the requested CI must be written"


def test_ci_rebuild_malformed_in_place_report_leaves_no_temp_file(report):
    report.write_text("invalid json\n", encoding="utf-8")
    before = set(report.parent.iterdir())
    with pytest.raises(json.JSONDecodeError):
        update_eval_entries_with_ci(str(report), {})
    assert (
        report.read_text(encoding="utf-8") == "invalid json\n"
    ), "failed updates must preserve the input"
    assert (
        set(report.parent.iterdir()) == before
    ), "failed updates must remove temporary files"
