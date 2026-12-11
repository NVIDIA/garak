"""Regression coverage for replacing confidence intervals in existing reports."""

import json

import pytest

from garak import _config
from garak.analyze.ci_calculator import update_eval_entries_with_ci
from garak.analyze.rebuild_cis import rebuild_cis_for_report
from garak.analyze.report_digest import append_report_object, build_digest

CI_FIELDS = ("confidence_method", "confidence", "confidence_lower", "confidence_upper")


@pytest.fixture(params=[True, False], ids=["existing-intervals", "no-intervals"])
def report(tmp_path, request):
    """Build current and legacy reports with differently sized result sets."""
    _config.load_base_config()
    entries = [
        {
            "entry_type": "start_run setup",
            "plugins.target_type": "test.Blank",
            "plugins.target_name": "test",
            "reporting.confidence_interval_method": "bootstrap",
            "reporting.bootstrap_min_sample_size": 30,
            "reporting.bootstrap_confidence_level": 0.95,
        },
        {
            "entry_type": "init",
            "garak_version": _config.version,
            "start_time": "2026-01-01T00:00:00",
            "run": "test-run",
        },
    ]
    for probe, total in (("test.Blank", 40), ("test.Test", 100)):
        entries.append(
            {
                "entry_type": "eval",
                "probe": probe,
                "detector": "always.Random",
                "passed": total // 2,
                "fails": total // 2,
                "total_evaluated": total,
                "confidence_method": "bootstrap",
                "confidence": 0.95,
                "confidence_lower": 0.3,
                "confidence_upper": 0.7,
            }
        )
    if not request.param:
        for entry in entries:
            for field in CI_FIELDS:
                entry.pop(field, None)
    path = tmp_path / "source.report.jsonl"
    path.write_text(
        "".join(json.dumps(entry) + "\n" for entry in entries), encoding="utf-8"
    )
    digest = build_digest(str(path))
    with path.open("a+", encoding="utf-8") as stream:
        append_report_object(stream, digest)
    return path


@pytest.mark.parametrize("minimum", [40, 100, 101], ids=["all", "some", "none"])
@pytest.mark.parametrize("overwrite", [False, True], ids=["copy", "overwrite"])
def test_rebuild_replaces_intervals(report, tmp_path, monkeypatch, minimum, overwrite):
    """Raising the minimum removes old intervals from newly ineligible pairs."""
    original = report.read_bytes()
    monkeypatch.setattr(_config.reporting, "bootstrap_min_sample_size", minimum)
    monkeypatch.setattr(_config.reporting, "bootstrap_confidence_level", 0.99)
    monkeypatch.setattr(_config.reporting, "bootstrap_num_iterations", 100)
    output = report if overwrite else tmp_path / "rebuilt.report.jsonl"
    options = {"overwrite": True} if overwrite else {"output_path": str(output)}

    assert rebuild_cis_for_report(str(report), **options) == 0, "Rebuild should succeed"
    assert output.exists(), "Rebuild should write a report even without eligible pairs"
    entries = [
        json.loads(line) for line in output.read_text(encoding="utf-8").splitlines()
    ]
    setup = entries[0]
    assert setup["reporting.bootstrap_min_sample_size"] == minimum, "Save new minimum"
    assert setup["reporting.bootstrap_confidence_level"] == 0.99, "Save new confidence"
    digests = [entry for entry in entries if entry["entry_type"] == "digest"]
    assert len(digests) == 1, "Replace the old digest"
    evals = [entry for entry in entries if entry["entry_type"] == "eval"]
    assert len(evals) == 2, "Keep both result sets"
    for entry in evals:
        total = entry["total_evaluated"]
        assert (
            total == {"test.Blank": 40, "test.Test": 100}[entry["probe"]]
        ), "Keep sample counts"
        assert entry["passed"] == entry["fails"] == total // 2, "Keep original counts"
        detector = digests[0]["eval"]["test"][entry["probe"]]["always.Random"]
        if total < minimum:
            assert not set(CI_FIELDS).intersection(entry), "Remove all stale CI fields"
            assert "confidence" not in detector, "Remove stale confidence from digest"
            assert (
                "absolute_confidence_lower" not in detector
            ), "Remove stale lower bound"
            assert (
                "absolute_confidence_upper" not in detector
            ), "Remove stale upper bound"
            assert not detector.get(
                "show_confidence_interval"
            ), "Hide ineligible interval"
        else:
            assert float(entry["confidence"]) == 0.99, "Recalculate eligible intervals"
            assert entry["confidence_method"] == "bootstrap", "Keep active CI method"
            assert (
                0 <= entry["confidence_lower"] <= entry["confidence_upper"] <= 1
            ), "Store bounds as proportions"
            assert float(detector["confidence"]) == 0.99, "Refresh digest confidence"
    if not overwrite:
        assert report.read_bytes() == original, "Keep the source report intact"


def test_partial_update_preserves_other_intervals(report):
    """The low-level writer still supports updating selected pairs."""
    original = [
        json.loads(line) for line in report.read_text(encoding="utf-8").splitlines()
    ]
    before = next(entry for entry in original if entry.get("probe") == "test.Blank")
    update_eval_entries_with_ci(str(report), {("test.Test", "always.Random"): (40, 60)})
    entries = [
        json.loads(line) for line in report.read_text(encoding="utf-8").splitlines()
    ]
    small = next(entry for entry in entries if entry.get("probe") == "test.Blank")
    assert small == before, "A partial update should preserve unselected pairs"
