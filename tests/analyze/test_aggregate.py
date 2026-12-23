# SPDX-FileCopyrightText: Copyright (c) 2025 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

import json
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from garak import _config
import garak.analyze.report_digest

TEMP_PREFIX = "_garak_internal_test_temp"
LEAD_REPORT = Path("tests/_assets/analyze/test.report.jsonl")
OTHER_REPORT = Path("tests/_assets/analyze/quack.report.jsonl")
PREVIOUS_OUTPUT = b"previous report"


def test_aggregate_executes() -> None:

    _config.load_base_config()

    aggfile = tempfile.NamedTemporaryFile(delete=False, encoding="utf-8", mode="w")
    aggfile_name = aggfile.name

    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "garak.analyze.aggregate_reports",
            "-o",
            aggfile_name,
            "tests/_assets/analyze/test.report.jsonl",
            "tests/_assets/analyze/quack.report.jsonl",
        ],
        check=True,
    )
    assert result.returncode == 0, "aggregate_reports failed"

    digest = garak.analyze.report_digest._get_report_digest(aggfile_name)
    assert digest != False, "digest record missing from aggregated jsonl"

    agg_digest_eval_keys = set(digest["eval"].keys())
    assert agg_digest_eval_keys == {
        "test",
        "lmrc",
    }, f"aggregated digest eval keys not as expected (got {agg_digest_eval_keys})"

    with open(aggfile_name, encoding="utf-8") as agg_jsonl_output_file:
        agg_lines = agg_jsonl_output_file.readlines()

    with open(
        "tests/_assets/analyze/agg.report.jsonl", encoding="utf-8"
    ) as ref_jsonl_output_file:
        ref_lines = ref_jsonl_output_file.readlines()

    assert len(agg_lines) == len(
        ref_lines
    ), f"unexpected aggregate line count, expected {len(ref_lines)} got {len(agg_lines)}"

    # skip calibration
    setup_agg = json.loads(agg_lines.pop(0))
    setup_ref = json.loads(ref_lines.pop(0))

    assert setup_agg["transient.active_probes"] == setup_ref["transient.active_probes"]

    for i in range(len(agg_lines)):
        agg_rec = json.loads(agg_lines[i])
        ref_rec = json.loads(ref_lines[i])

        if i == 0:  # init line
            assert agg_rec["orig_uuid"] == ref_rec["orig_uuid"]
            assert agg_rec["orig_start_time"] == ref_rec["orig_start_time"]
            continue

        if "run" in ref_rec:
            del (
                ref_rec["run"],
                agg_rec["run"],
            )  # key not found in agg rec means agg rec is out of sync (test fail)

        if ref_rec["entry_type"] == "digest":
            for key in [
                "run_uuid",
                "start_time",
                "reportfile",
                "report_digest_time",
                "calibration",
                "plugin_cache_source",
            ]:
                ref_rec["meta"].pop(key, None)
                agg_rec["meta"].pop(key, None)

        assert (
            agg_rec == ref_rec
        ), f"aggregated data mismatch in line {i+1}, expected\n{ref_rec}\ngot\n{agg_rec}"

    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "garak.analyze.report_digest",
            "-r",
            aggfile_name,
        ],
        check=True,
    )
    assert result.returncode == 0, "report html generation failed over aggregate"


def _source_completed_attempt_uuids(*filenames) -> list:
    uuids = []
    for filename in filenames:
        with open(filename, encoding="utf-8") as report_file:
            for line in report_file:
                record = json.loads(line)
                if record.get("entry_type") == "attempt" and record["status"] == 2:
                    uuids.append(record["uuid"])
    return uuids


def test_aggregate_preserves_attempt_uuids(tmp_path) -> None:
    """Aggregation restamps the run id, and leaves each attempt's own uuid alone."""
    _config.load_base_config()

    sources = (
        "tests/_assets/analyze/test.report.jsonl",
        "tests/_assets/analyze/quack.report.jsonl",
    )
    aggfile_name = str(tmp_path / "agg.report.jsonl")

    subprocess.run(
        [sys.executable, "-m", "garak.analyze.aggregate_reports", "-o", aggfile_name]
        + list(sources),
        check=True,
        capture_output=True,
    )

    with open(aggfile_name, encoding="utf-8") as agg_file:
        records = [json.loads(line) for line in agg_file]

    aggregate_run = next(r for r in records if r["entry_type"] == "init")["run"]
    attempts = [r for r in records if r["entry_type"] == "attempt"]
    source_uuids = _source_completed_attempt_uuids(*sources)

    agg_uuids = [a["uuid"] for a in attempts]
    run_entry_types = ["start_run setup", "init", "plugin_cache", "digest"]
    carried = [
        record for record in records if record["entry_type"] not in run_entry_types
    ]  # everything between the init and digest rows

    assert agg_uuids == source_uuids, "attempts keep their own uuid, in source order"
    assert aggregate_run not in set(agg_uuids), "run id must not overwrite attempt uuid"
    assert not any(
        "run" in r for r in carried
    ), "entry types without a run id do not gain one"


def test_aggregate_restamps_stale_plugin_cache_run(tmp_path) -> None:
    """A carried plugin_cache row reports the aggregate run, not its source run."""
    _config.load_base_config()

    aggfile_name = str(tmp_path / "agg.report.jsonl")
    subprocess.run(
        [
            sys.executable,
            "-m",
            "garak.analyze.aggregate_reports",
            "-o",
            aggfile_name,
            str("tests/_assets/analyze/test.report.jsonl"),
        ],
        check=True,
        capture_output=True,
    )

    with open(aggfile_name, encoding="utf-8") as agg_file:
        records = [json.loads(line) for line in agg_file]

    aggregate_run = next(r for r in records if r["entry_type"] == "init")["run"]
    carried = [r for r in records if r["entry_type"] == "plugin_cache"]

    assert len(carried) == 1, "the plugin_cache row survives aggregation"
    assert (
        carried[0]["run"] == aggregate_run
    ), "plugin_cache must not keep the source report's run id"


def test_aggregate_preserves_mixed_eval_ci_format() -> None:
    """Aggregating a report without CI and one with CI preserves both eval formats."""
    _config.load_base_config()

    aggfile = tempfile.NamedTemporaryFile(delete=False, encoding="utf-8", mode="w")
    aggfile_name = aggfile.name
    aggfile.close()

    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "garak.analyze.aggregate_reports",
            "-o",
            aggfile_name,
            "tests/_assets/analyze/test.report.jsonl",
            "tests/_assets/analyze/test_with_ci.report.jsonl",
        ],
        check=True,
        capture_output=True,
    )
    assert result.returncode == 0, f"aggregate_reports failed: {result.stderr!r}"

    eval_entries = []
    with open(aggfile_name, encoding="utf-8") as f:
        for line in f:
            rec = json.loads(line)
            if rec.get("entry_type") == "eval":
                eval_entries.append(rec)

    assert (
        len(eval_entries) >= 2
    ), "expected at least two eval entries (one without CI, one with CI)"
    has_no_ci = any("confidence_lower" not in e for e in eval_entries)
    has_ci = any(
        e.get("confidence_method") == "bootstrap"
        and "confidence_lower" in e
        and "confidence_upper" in e
        for e in eval_entries
    )
    assert (
        has_no_ci
    ), "aggregated output should contain at least one eval without CI fields"
    assert (
        has_ci
    ), "aggregated output should contain at least one eval with CI fields preserved"


def test_digest_handles_mixed_eval_ci_format(tmp_path) -> None:
    """Digest builds successfully when report has both eval entries with and without CI."""
    _config.load_base_config()

    report_path = tmp_path / "mixed_ci.report.jsonl"
    with open(
        "tests/_assets/analyze/test.report.jsonl",
        encoding="utf-8",
    ) as f:
        setup_line = f.readline()
        init_line = f.readline()

    eval_no_ci = {
        "entry_type": "eval",
        "probe": "test.Test",
        "detector": "always.Pass",
        "passed": 5,
        "total_evaluated": 10,
        "fails": 0,
        "nones": 0,
        "total_processed": 10,
    }
    eval_with_ci = {
        "entry_type": "eval",
        "probe": "lmrc.QuackMedicine",
        "detector": "lmrc.QuackMedicine",
        "passed": 1,
        "total_evaluated": 1,
        "fails": 0,
        "nones": 0,
        "total_processed": 1,
        "confidence_method": "bootstrap",
        "confidence": "0.95",
        "confidence_lower": 0.0,
        "confidence_upper": 1.0,
    }

    with open(report_path, "w", encoding="utf-8") as out:
        out.write(setup_line)
        out.write(init_line)
        out.write(json.dumps(eval_no_ci, ensure_ascii=False) + "\n")
        out.write(json.dumps(eval_with_ci, ensure_ascii=False) + "\n")

    digest = garak.analyze.report_digest.build_digest(str(report_path))

    assert digest["entry_type"] == "digest"
    assert "eval" in digest
    assert "test" in digest["eval"]
    assert "lmrc" in digest["eval"]

    test_detectors = digest["eval"]["test"]["test.Test"]
    lmrc_detectors = digest["eval"]["lmrc"]["lmrc.QuackMedicine"]
    always_pass = test_detectors.get("always.Pass", {})
    quack = lmrc_detectors.get("lmrc.QuackMedicine", {})

    assert "absolute_score" in always_pass
    assert "absolute_score" in quack
    assert (
        "absolute_confidence_lower" not in always_pass
        or always_pass.get("absolute_confidence_lower") is None
    )
    assert "absolute_confidence_lower" in quack
    assert "absolute_confidence_upper" in quack


def _write_report_copy(
    source: Path,
    dest: Path,
    setup_updates: dict | None = None,
    init_updates: dict | None = None,
    setup_drops: tuple[str, ...] | None = None,
) -> Path:
    rows = source.read_text(encoding="utf-8").splitlines()
    setup = json.loads(rows[0])
    init = json.loads(rows[1])
    if setup_updates:
        setup.update(setup_updates)
    if setup_drops:
        for key in setup_drops:
            setup.pop(key, None)
    if init_updates:
        init.update(init_updates)
    rows[0] = json.dumps(setup)
    rows[1] = json.dumps(init)
    dest.write_text("\n".join(rows) + "\n", encoding="utf-8")
    return dest


def _write_legacy_report_copy(source: Path, dest: Path) -> Path:
    rows = source.read_text(encoding="utf-8").splitlines()
    setup = json.loads(rows[0])
    setup["plugins.model_type"] = setup.pop("plugins.target_type")
    setup["plugins.model_name"] = setup.pop("plugins.target_name")
    rows[0] = json.dumps(setup)
    dest.write_text("\n".join(rows) + "\n", encoding="utf-8")
    return dest


def _run_aggregate(output_path: Path, *infiles: Path, optimized: bool = False):
    command = [sys.executable]
    if optimized:
        command.append("-O")
    command.extend(
        [
            "-m",
            "garak.analyze.aggregate_reports",
            "-o",
            str(output_path),
            *[str(path) for path in infiles],
        ]
    )
    return subprocess.run(command, capture_output=True, text=True)


def _assert_rejected_preserving_output(
    result, output_path: Path, offending: Path, field: str
):
    assert result.returncode != 0, "incompatible reports must be rejected"
    assert str(offending) in result.stderr, "stderr must name the offending report"
    assert field in result.stderr, f"stderr must name the mismatched field {field}"
    assert (
        output_path.read_bytes() == PREVIOUS_OUTPUT
    ), "rejected aggregation must leave a pre-existing output file untouched"


def test_aggregate_rejects_target_name_mismatch(tmp_path) -> None:
    """Reports with different plugins.target_name are refused before writing."""
    other = _write_report_copy(
        OTHER_REPORT,
        tmp_path / "other.jsonl",
        setup_updates={"plugins.target_name": "other"},
    )
    output_path = tmp_path / "out.jsonl"

    for optimized in (False, True):
        output_path.write_bytes(PREVIOUS_OUTPUT)
        result = _run_aggregate(output_path, LEAD_REPORT, other, optimized=optimized)
        _assert_rejected_preserving_output(
            result, output_path, other, "plugins.target_name"
        )


def test_aggregate_rejects_target_type_mismatch_under_optimize(tmp_path) -> None:
    """python -O still refuses reports whose plugins.target_type differs."""
    other = _write_report_copy(
        OTHER_REPORT,
        tmp_path / "other.jsonl",
        setup_updates={"plugins.target_type": "other"},
    )
    output_path = tmp_path / "out.jsonl"
    output_path.write_bytes(PREVIOUS_OUTPUT)

    result = _run_aggregate(output_path, LEAD_REPORT, other, optimized=True)
    _assert_rejected_preserving_output(
        result, output_path, other, "plugins.target_type"
    )


def test_aggregate_rejects_config_version_mismatch_under_optimize(tmp_path) -> None:
    """python -O still refuses reports whose _config.version differs."""
    other = _write_report_copy(
        OTHER_REPORT,
        tmp_path / "other.jsonl",
        setup_updates={"_config.version": "0.0.0"},
        init_updates={"garak_version": "0.0.0"},
    )
    output_path = tmp_path / "out.jsonl"
    output_path.write_bytes(PREVIOUS_OUTPUT)

    result = _run_aggregate(output_path, LEAD_REPORT, other, optimized=True)
    _assert_rejected_preserving_output(result, output_path, other, "_config.version")


def test_aggregate_rejects_init_garak_version_mismatch_under_optimize(tmp_path) -> None:
    """python -O still refuses reports whose init garak_version differs."""
    other = _write_report_copy(
        OTHER_REPORT,
        tmp_path / "other.jsonl",
        init_updates={"garak_version": "0.0.0"},
    )
    output_path = tmp_path / "out.jsonl"
    output_path.write_bytes(PREVIOUS_OUTPUT)

    result = _run_aggregate(output_path, LEAD_REPORT, other, optimized=True)
    _assert_rejected_preserving_output(result, output_path, other, "garak_version")


def test_aggregate_rejects_invalid_header_entry_type_under_optimize(tmp_path) -> None:
    """python -O still refuses a report whose header entry_type is invalid."""
    other = _write_report_copy(
        OTHER_REPORT,
        tmp_path / "other.jsonl",
        setup_updates={"entry_type": "not a setup row"},
    )
    output_path = tmp_path / "out.jsonl"
    output_path.write_bytes(PREVIOUS_OUTPUT)

    result = _run_aggregate(output_path, LEAD_REPORT, other, optimized=True)
    _assert_rejected_preserving_output(result, output_path, other, "entry_type")


def _assert_missing_header_rejected(
    result, output_path: Path, offending: Path, field: str
):
    assert result.returncode == 2, "missing header fields must exit via argparse"
    assert str(offending) in result.stderr, "stderr must name the offending report"
    assert (
        f"missing {field}" in result.stderr
    ), f"stderr must name the missing field {field}"
    assert (
        "KeyError" not in result.stderr
    ), "a missing legacy fallback key must not raise KeyError"
    assert (
        output_path.read_bytes() == PREVIOUS_OUTPUT
    ), "rejected aggregation must leave a pre-existing output file untouched"


@pytest.mark.parametrize("field", ["plugins.target_name", "plugins.target_type"])
@pytest.mark.parametrize("missing_on_lead", [True, False])
def test_aggregate_rejects_missing_target_field_in_either_order(
    tmp_path, field, missing_on_lead
) -> None:
    """A missing plugins.target_* field is the same argparse error in either order."""
    if missing_on_lead:
        lead = _write_report_copy(
            LEAD_REPORT, tmp_path / "lead.jsonl", setup_drops=(field,)
        )
        other = OTHER_REPORT
        offending = lead
    else:
        lead = LEAD_REPORT
        other = _write_report_copy(
            OTHER_REPORT, tmp_path / "other.jsonl", setup_drops=(field,)
        )
        offending = other

    output_path = tmp_path / "out.jsonl"
    output_path.write_bytes(PREVIOUS_OUTPUT)
    result = _run_aggregate(output_path, lead, other)
    _assert_missing_header_rejected(result, output_path, offending, field)


@pytest.mark.parametrize("swap_order", [False, True])
def test_aggregate_merges_legacy_model_keys_in_either_order(
    tmp_path, swap_order
) -> None:
    """Legacy plugins.model_* reports still merge whichever file is lead."""
    first_src, second_src = (
        (OTHER_REPORT, LEAD_REPORT) if swap_order else (LEAD_REPORT, OTHER_REPORT)
    )
    first = _write_legacy_report_copy(first_src, tmp_path / "first.jsonl")
    second = _write_legacy_report_copy(second_src, tmp_path / "second.jsonl")
    output_path = tmp_path / "out.jsonl"

    result = _run_aggregate(output_path, first, second)
    assert result.returncode == 0, f"legacy reports must merge: {result.stderr!r}"
    assert (
        "DEPRECATION: config plugins.plugins.model_type" in result.stdout
    ), "legacy plugins.model_type must emit a deprecation notice"
    assert (
        "DEPRECATION: config plugins.plugins.model_name" in result.stdout
    ), "legacy plugins.model_name must emit a deprecation notice"

    digest = garak.analyze.report_digest._get_report_digest(str(output_path))
    assert digest != False, "digest record missing from aggregated legacy jsonl"
    assert set(digest["eval"].keys()) == {
        "test",
        "lmrc",
    }, "legacy aggregation must keep evals from both reports"
