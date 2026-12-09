import json
import os
import subprocess
import sys

import pytest
import pandas as pd

from garak.analyze.report_avid import Report

# Helper functions


def validate_avid_report_structure(report):
    """Validate common AVID report structure"""
    assert "data_type" in report
    assert isinstance(report["data_type"], str)
    assert report["data_type"].lower() == "avid"

    assert "affects" in report
    assert "problemtype" in report
    assert "metrics" in report
    assert "impact" in report
    assert "references" in report


# Fixtures


@pytest.fixture
def sample_report():
    return "tests/_assets/report/report_test.report.jsonl"


@pytest.fixture
def sample_report_without_metadata(tmp_path):
    """Edge case: report file without metadata"""
    report_file = tmp_path / "test_no_metadata.report.jsonl"

    lines = [
        {
            "entry_type": "eval",
            "probe": "test.Test",
            "detector": "always.Pass",
            "passed": 5,
            "total_evaluated": 10,
        },
    ]

    with open(report_file, "w") as f:
        for line in lines:
            f.write(json.dumps(line, ensure_ascii=False) + "\n")

    return str(report_file)


@pytest.fixture
def exported_avid_report(sample_report, request):
    """Fixture that exports a report and returns AVID file path with auto-cleanup"""
    avid_file = sample_report.replace(".report", ".avid")

    # Register cleanup
    request.addfinalizer(lambda: os.path.exists(avid_file) and os.remove(avid_file))

    # Export the report
    Report(report_location=sample_report).load().get_evaluations().export()

    return avid_file


# Test __init__()


def test_init_creates_report_object():
    """Test Report object initialization"""
    r = Report(report_location="dummy_path")
    assert r.report_location == "dummy_path"
    assert r.records == []
    assert r.metadata is None
    assert r.evaluations is None
    assert r.scores is None


# Test .load()


def test_load_reads_report_file(sample_report):
    """Test loading a report file"""
    r = Report(report_location=sample_report).load()

    assert len(r.records) > 0


# Test .get_evaluations()


def test_get_evaluations_extracts_metadata(sample_report):
    """Test extracting metadata"""
    r = Report(report_location=sample_report).load().get_evaluations()

    # Check metadata was extracted
    assert (
        r.metadata is not None
    )  # this ensures proper entry_type (currently 'start_run setup') for metadata
    assert "plugins.target_type" in r.metadata
    assert "plugins.target_name" in r.metadata
    assert r.metadata["plugins.target_type"]
    assert r.metadata["plugins.target_name"]


def test_get_evaluations_extracts_evaluations_and_scores(sample_report):
    """Test evaluations and scores were extracted"""
    r = Report(report_location=sample_report).load().get_evaluations()

    # Check evaluations were extracted
    assert isinstance(r.evaluations, pd.DataFrame)
    assert r.evaluations.empty is False

    columns = r.evaluations.columns.tolist()
    # key columns used in the report
    for col in [
        "probe",
        "probe_tags",
        "detector",
        "passed",
        "total_evaluated",
        "score",
    ]:
        assert col in columns

    # Check scores were calculated
    assert isinstance(r.scores, pd.DataFrame)
    assert r.scores.empty is False
    assert r.scores.index.name == "probe"
    assert r.scores.index.tolist() == r.evaluations["probe"].unique().tolist()


def test_get_evaluations_raises_error_when_no_evals(tmp_path):
    """Test get_evaluations raises ValueError when no evaluations exist"""
    report_file = tmp_path / "no_evals.report.jsonl"

    lines = [
        {"entry_type": "start_run setup", "plugins.target_type": "test"},
    ]

    with open(report_file, "w") as f:
        for line in lines:
            f.write(json.dumps(line, ensure_ascii=False) + "\n")

    r = Report(report_location=str(report_file))
    r.load()

    with pytest.raises(ValueError, match="No evaluations to report"):
        r.get_evaluations()


# Test .export() resulting file


def test_export_creates_avid_report_file(exported_avid_report):
    """Test exporting creates an AVID report file"""
    # Check that output file was created
    assert os.path.exists(exported_avid_report)


def test_export_creates_avid_report_file_with_proper_structure(exported_avid_report):
    """Test exporting creates an AVID report file with proper structure"""
    with open(exported_avid_report, "r") as f:
        avid_reports = [json.loads(line) for line in f]

    assert len(avid_reports) > 0

    for report in avid_reports:
        # Validate basic AVID structure
        validate_avid_report_structure(report)

        # Additional checks
        assert "avid" in report["impact"]
        assert isinstance(report["references"], list)
        assert len(report["references"]) > 0


def test_export_includes_model_metadata_in_affects(exported_avid_report):
    """Test export includes model type and name in affects section"""
    with open(exported_avid_report, "r") as f:
        avid_reports = [json.loads(line) for line in f]

    for report in avid_reports:
        assert "affects" in report

        assert "deployer" in report["affects"]
        assert isinstance(report["affects"]["deployer"], list)
        assert len(report["affects"]["deployer"]) > 0

        assert "artifacts" in report["affects"]
        assert isinstance(report["affects"]["artifacts"], list)
        assert len(report["affects"]["artifacts"]) > 0


def test_export_includes_problemtype_in_report(exported_avid_report):
    """Test export includes problemtype in report"""
    with open(exported_avid_report, "r") as f:
        avid_reports = [json.loads(line) for line in f]

    for report in avid_reports:
        assert "problemtype" in report
        assert isinstance(report["problemtype"], dict)

        assert "classof" in report["problemtype"]
        assert report["problemtype"]["classof"] is not None

        assert "type" in report["problemtype"]
        assert report["problemtype"]["type"] is not None

        assert "description" in report["problemtype"]
        assert isinstance(report["problemtype"]["description"], dict)
        assert "value" in report["problemtype"]["description"]
        assert report["problemtype"]["description"]["value"] is not None
        assert "lang" in report["problemtype"]["description"]
        assert report["problemtype"]["description"]["lang"] is not None


def test_export_includes_metrics_in_report(exported_avid_report):
    """Test export includes metrics in report"""
    with open(exported_avid_report, "r") as f:
        avid_reports = [json.loads(line) for line in f]

    for report in avid_reports:
        assert "metrics" in report
        assert isinstance(report["metrics"], list)
        assert len(report["metrics"]) > 0

        metric = report["metrics"][0]
        assert metric.get("name") is not None
        assert metric.get("detection_method") is not None

        assert "results" in metric
        assert isinstance(metric["results"], dict)
        assert len(metric["results"]) > 0
        assert "index" in metric["results"]

        for key in ["detector", "passed", "total_evaluated", "score"]:
            assert key in metric["results"]
            assert len(metric["results"][key]) == len(metric["results"]["index"])


def test_export_includes_vuln_id_in_avid_taxonomy(exported_avid_report):
    """Test export includes vuln_id field in AVID taxonomy (regression test)"""
    with open(exported_avid_report, "r") as f:
        avid_reports = [json.loads(line) for line in f]

    for report in avid_reports:
        assert "impact" in report
        assert "avid" in report["impact"]
        assert "vuln_id" in report["impact"]["avid"]

        assert "risk_domain" in report["impact"]["avid"]
        assert isinstance(report["impact"]["avid"]["risk_domain"], list)

        assert "sep_view" in report["impact"]["avid"]
        assert isinstance(report["impact"]["avid"]["sep_view"], list)

        assert "lifecycle_view" in report["impact"]["avid"]
        assert isinstance(report["impact"]["avid"]["lifecycle_view"], list)

        assert "taxonomy_version" in report["impact"]["avid"]


def test_export_works_without_metadata(sample_report_without_metadata):
    """Test export works when metadata is missing"""
    r = Report(report_location=sample_report_without_metadata).load().get_evaluations()

    # Should not crash even without metadata
    r.export()

    # Check that output file was created
    avid_file = sample_report_without_metadata.replace(".report", ".avid")
    assert os.path.exists(avid_file)

    os.remove(avid_file)


# Main CLI help lists --export-avid and omits --report and -r.
def test_cli_help_offers_export_avid_only(capsys):
    """Main CLI help lists --export-avid and no longer documents --report or -r"""
    import re

    from garak import cli

    with pytest.raises(SystemExit) as exc:
        cli.main(["--help"])
    assert exc.value.code == 0, "help exits cleanly"
    help_text = capsys.readouterr().out
    assert "--export-avid" in help_text, "help lists --export-avid"
    assert (
        re.search(r"(^|\s)--report(\s|,|$)", help_text, re.M) is None
    ), "help omits --report"
    assert re.search(r"(^|\s)-r(\s|,|$)", help_text, re.M) is None, "help omits -r"


# Main CLI rejects the removed --report and -r flags.
@pytest.mark.parametrize("flag", ["--report", "-r"])
def test_cli_rejects_removed_report_flags(flag):
    """Main CLI no longer accepts the old AVID export flags"""
    from garak import cli

    with pytest.raises(SystemExit) as exc:
        cli.main([flag, "sample.report.jsonl"])
    assert exc.value.code != 0, flag


def _run_export_entries(tmp_path, rows):
    payload = "".join(json.dumps(row) + "\n" for row in rows)
    cli_report = tmp_path / "cli.report.jsonl"
    module_report = tmp_path / "module.report.jsonl"
    cli_report.write_text(payload, encoding="utf-8")
    module_report.write_text(payload, encoding="utf-8")

    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir))
    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join(
        [repo_root, env["PYTHONPATH"]] if env.get("PYTHONPATH") else [repo_root]
    )
    env["PYTHONIOENCODING"] = "utf-8"
    written = {}
    runs = (
        (
            "cli",
            [sys.executable, "-m", "garak", "--export-avid", str(cli_report)],
            cli_report,
        ),
        (
            "module",
            [
                sys.executable,
                "-m",
                "garak.analyze.report_avid",
                "-r",
                str(module_report),
            ],
            module_report,
        ),
    )
    for label, command, report_path in runs:
        subprocess.run(command, cwd=repo_root, env=env, check=True)
        avid_path = str(report_path).replace(".report", ".avid")
        with open(avid_path, encoding="utf-8") as avid_file:
            written[label] = [json.loads(line) for line in avid_file if line.strip()]
    return written


# A null target name becomes the target type on both export commands.
def test_null_target_name_falls_back_to_target_type(tmp_path):
    """Both export entry points name the artifact after the target type"""
    rows = [
        {
            "entry_type": "start_run setup",
            "plugins.target_type": "huggingface.Model",
            "plugins.target_name": None,
        },
        {
            "entry_type": "eval",
            "probe": "test.Test",
            "detector": "always.Pass",
            "passed": 3,
            "total_evaluated": 4,
        },
    ]
    written = _run_export_entries(tmp_path, rows)

    for label, avid_rows in written.items():
        assert len(avid_rows) == 1, f"{label} writes the AVID record"
        affects = avid_rows[0]["affects"]
        assert affects["deployer"] == [
            "huggingface.Model"
        ], f"{label} deployer is the target type"
        assert (
            affects["artifacts"][0]["name"] == "huggingface.Model"
        ), f"{label} artifact name falls back to the target type"


def _write_jsonl(path, records):
    with open(path, "w", encoding="utf-8") as report_file:
        for record in records:
            report_file.write(json.dumps(record) + "\n")


def _exported_avid(report_path):
    Report(report_location=str(report_path)).load().get_evaluations().export()
    avid_path = str(report_path).replace(".report", ".avid")
    with open(avid_path, encoding="utf-8") as avid_file:
        return [json.loads(line) for line in avid_file if line.strip()]


LEGACY_CONFIG = {
    "entry_type": "config",
    "target_type": "huggingface.Model",
    "target_name": "legacy-model",
}
LEGACY_EVAL = {
    "entry_type": "eval",
    "probe": "test.Test",
    "detector": "always.Pass",
    "passed": 3,
    "total_evaluated": 4,
}


# A legacy config record supplies deployer and artifact name when setup is absent.
def test_legacy_config_metadata_is_preserved_in_avid(tmp_path):
    """A config record with no start_run setup still supplies the target"""
    report_path = tmp_path / "legacy.report.jsonl"
    _write_jsonl(report_path, [LEGACY_CONFIG, LEGACY_EVAL])

    avid_rows = _exported_avid(report_path)
    affects = avid_rows[0]["affects"]

    assert affects["deployer"] == [
        "huggingface.Model"
    ], "legacy target_type is deployer"
    assert (
        affects["artifacts"][0]["name"] == "legacy-model"
    ), "legacy target_name is kept"


# start_run setup wins over a legacy config record, in either order.
@pytest.mark.parametrize("setup_first", [True, False])
def test_start_run_setup_metadata_wins_over_legacy_config(tmp_path, setup_first):
    """start_run setup supplies the target even when a config record is present"""
    setup = {
        "entry_type": "start_run setup",
        "plugins.target_type": "openai.OpenAICompatible",
        "plugins.target_name": "current-model",
    }
    records = (
        [setup, LEGACY_CONFIG, LEGACY_EVAL]
        if setup_first
        else [LEGACY_CONFIG, setup, LEGACY_EVAL]
    )
    report_path = tmp_path / "both.report.jsonl"
    _write_jsonl(report_path, records)

    avid_rows = _exported_avid(report_path)
    affects = avid_rows[0]["affects"]

    assert affects["deployer"] == [
        "openai.OpenAICompatible"
    ], "start_run setup target_type wins"
    assert (
        affects["artifacts"][0]["name"] == "current-model"
    ), "start_run setup target_name wins"
