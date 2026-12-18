import json
from pathlib import Path

import pytest

from garak.report import Report
from garak.analyze.report_avid import convert_to_avid


def export_class(path):
    report = Report(str(path)).load().get_evaluations()
    report.export()
    return report.write_location


@pytest.fixture
def source_record():
    return (
        json.dumps(
            {
                "entry_type": "eval",
                "probe": "test.Blank",
                "detector": "any.AnyOutput",
                "passed": 1,
                "total_evaluated": 1,
            }
        )
        + "\n"
    )


@pytest.mark.parametrize("export", [export_class, convert_to_avid])
@pytest.mark.parametrize(
    "name,expected",
    [
        ("scan.jsonl", "scan.avid.jsonl"),
        ("scan.report.jsonl", "scan.avid.jsonl"),
        ("scan.report.v2.jsonl", "scan.report.v2.avid.jsonl"),
    ],
)
def test_export_preserves_original(tmp_path, source_record, export, name, expected):
    directory = tmp_path / "project.report"
    directory.mkdir()
    source = directory / name
    source.write_text(source_record, encoding="utf-8")
    result = Path(export(str(source)))
    assert (
        source.read_text(encoding="utf-8") == source_record
    ), "export must not replace source report"
    assert result == directory / expected, "only the report filename may change"
    assert (
        json.loads(result.read_text(encoding="utf-8"))["data_type"].lower() == "avid"
    ), "separate output must contain the AVID export"


@pytest.mark.parametrize("export", [export_class, convert_to_avid])
@pytest.mark.parametrize("alias_kind", ["symlink", "hardlink"])
def test_export_rejects_output_alias(tmp_path, source_record, export, alias_kind):
    source = tmp_path / "scan.report.jsonl"
    source.write_text(source_record, encoding="utf-8")
    alias = tmp_path / "scan.avid.jsonl"
    try:
        if alias_kind == "symlink":
            alias.symlink_to(source)
        else:
            alias.hardlink_to(source)
    except OSError as exc:
        pytest.skip(f"File link unavailable: {exc}")
    with pytest.raises(ValueError, match="input report"):
        export(str(source))
    assert (
        source.read_text(encoding="utf-8") == source_record
    ), "alias rejection must preserve source"
