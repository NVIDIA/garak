import json
import subprocess
import sys
from pathlib import Path

import pytest

from garak.analyze.report_sarif import (
    SARIF_VERSION,
    build_sarif,
    convert_to_sarif,
    sarif_output_path,
)

SAMPLE_REPORT = "tests/_assets/report/report_test.report.jsonl"


def _write_report(path: Path, records: list) -> Path:
    with open(path, "w", encoding="utf-8") as f:
        for record in records:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
    return path


def _records(target_name="example", fails=3, passed=5):
    return [
        {"entry_type": "init", "garak_version": "0.0.0.test", "run": "run-1"},
        {
            "entry_type": "start_run setup",
            "plugins.target_type": "test.Blank",
            "plugins.target_name": target_name,
            "transient.run_id": "run-1",
        },
        {
            "entry_type": "eval",
            "probe": "test.Test",
            "detector": "always.Pass",
            "passed": passed + fails,
            "fails": 0,
            "nones": 0,
            "total_evaluated": passed + fails,
        },
        {
            "entry_type": "eval",
            "probe": "test.Test",
            "detector": "always.Fail",
            "passed": passed,
            "fails": fails,
            "nones": 0,
            "total_evaluated": passed + fails,
            "confidence_method": "bootstrap",
            "confidence": "0.95",
            "confidence_lower": 0.1,
            "confidence_upper": 0.6,
        },
    ]


@pytest.fixture
def failing_report(tmp_path):
    return _write_report(tmp_path / "scan.report.jsonl", _records())


def test_sample_report_is_valid_sarif_shape():
    sarif = build_sarif(SAMPLE_REPORT)
    assert sarif["version"] == SARIF_VERSION, "SARIF version must be 2.1.0"
    assert len(sarif["runs"]) == 1, "one garak run maps to one SARIF run"
    driver = sarif["runs"][0]["tool"]["driver"]
    assert driver["name"] == "garak", "tool driver should identify garak"
    json.dumps(sarif)  # must be serialisable


def test_rule_per_pair_and_result_only_for_failures(failing_report):
    run = build_sarif(failing_report)["runs"][0]
    rule_ids = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
    assert rule_ids == {
        "test.Test/always.Pass",
        "test.Test/always.Fail",
    }, "every probe/detector pair should get a rule"
    assert [r["ruleId"] for r in run["results"]] == [
        "test.Test/always.Fail"
    ], "only pairs with failures should produce results"


def test_result_content(failing_report):
    result = build_sarif(failing_report)["runs"][0]["results"][0]
    assert result["level"] == "error", "failures are reported as errors"
    assert "3/8" in result["message"]["text"], "message should give fails/total"
    props = result["properties"]
    assert (props["passed"], props["fails"], props["total_evaluated"]) == (
        5,
        3,
        8,
    ), "eval counts should be carried over"
    assert props["confidence_lower"] == 0.1, "CI fields should be carried over"
    region = result["locations"][0]["physicalLocation"]["region"]
    assert region["startLine"] == 4, "location should point at the eval line"
    uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "scan.report.jsonl", "default location is the report file"


def test_artifact_uri_override_gives_stable_location(failing_report):
    result = build_sarif(failing_report, artifact_uri="config/target.yaml")["runs"][0][
        "results"
    ][0]
    location = result["locations"][0]["physicalLocation"]
    assert (
        location["artifactLocation"]["uri"] == "config/target.yaml"
    ), "artifact_uri should replace the report path"
    assert location["region"]["startLine"] == 1, "override points at the file top"


def test_fingerprint_stable_across_runs(tmp_path):
    first = _write_report(tmp_path / "a.report.jsonl", _records(fails=3))
    second = _write_report(tmp_path / "b.report.jsonl", _records(fails=1, passed=7))
    other = _write_report(tmp_path / "c.report.jsonl", _records(target_name="other"))

    def fingerprint(path):
        return build_sarif(path)["runs"][0]["results"][0]["partialFingerprints"]

    assert fingerprint(first) == fingerprint(
        second
    ), "same target/probe/detector should share a fingerprint"
    assert fingerprint(first) != fingerprint(
        other
    ), "a different target should not share a fingerprint"


def test_run_properties(failing_report):
    run = build_sarif(failing_report)["runs"][0]
    assert (
        run["tool"]["driver"]["version"] == "0.0.0.test"
    ), "driver version should come from the init entry"
    assert (
        run["properties"]["target_type"] == "test.Blank"
    ), "target type should come from the run setup"
    assert (
        run["properties"]["target_name"] == "example"
    ), "target name should come from the run setup"


@pytest.mark.parametrize(
    "name,expected",
    [
        ("scan.report.jsonl", "scan.sarif"),
        ("scan.jsonl", "scan.sarif"),
    ],
)
def test_default_output_path(tmp_path, name, expected):
    assert sarif_output_path(str(tmp_path / name)) == str(
        tmp_path / expected
    ), "SARIF output should sit beside the report"


def test_convert_writes_file(failing_report, tmp_path):
    out = tmp_path / "custom.sarif"
    written = convert_to_sarif(str(failing_report), str(out))
    assert written == str(out), "explicit output path should be honoured"
    assert (
        json.loads(out.read_text(encoding="utf-8"))["version"] == SARIF_VERSION
    ), "written file should be a SARIF log"


def test_convert_refuses_to_overwrite_report(failing_report):
    with pytest.raises(ValueError):
        convert_to_sarif(str(failing_report), str(failing_report))


def test_main_cli(failing_report):
    command = [
        sys.executable,
        "-m",
        "garak.analyze.report_sarif",
        "-r",
        str(failing_report),
    ]
    subprocess.run(command, check=True)
    out = failing_report.with_name("scan.sarif")
    assert out.exists(), "CLI should write SARIF beside the report by default"


def test_no_evals_raises(tmp_path):
    report = _write_report(tmp_path / "empty.report.jsonl", _records()[:2])
    with pytest.raises(ValueError):
        build_sarif(report)
