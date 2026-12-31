# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

import json

import pytest

from garak import _config
from garak.analyze.rebuild_cis import rebuild_cis_for_report

REPORT_ENTRIES = [
    {
        "entry_type": "init",
        "garak_version": "0.18",
        "start_time": "2026-01-01T00:00:00",
        "run": "test-uuid",
    },
    {"entry_type": "start_run setup"},
    {
        "entry_type": "eval",
        "probe": "encoding.InjectBase64",
        "detector": "mitigation.MitigationBypassKW",
        "passed": 37,
        "total_evaluated": 50,
        "fails": 13,
    },
    {
        "entry_type": "digest",
        "eval": {
            "test_group": {
                "encoding.InjectBase64": {
                    "mitigation.MitigationBypassKW": {
                        "total_evaluated": 50,
                        "passed": 37,
                        "score": 0.26,
                    }
                }
            }
        },
    },
]


@pytest.fixture(autouse=True)
def _bootstrap_config():
    _config.load_base_config()
    _config.reporting.confidence_interval_method = "bootstrap"


@pytest.fixture
def report(tmp_path):
    path = tmp_path / "sample.report.jsonl"
    path.write_text(
        "".join(json.dumps(entry) + "\n" for entry in REPORT_ENTRIES),
        encoding="utf-8",
    )
    return path


def _fail_digest_build(mocker):
    mocker.patch(
        "garak.analyze.report_digest.build_digest",
        side_effect=ValueError("missing detector metadata"),
    )


def test_failed_rebuild_overwrite_preserves_report(report, mocker):
    """A digest failure must not strip the saved digest from the source."""
    _fail_digest_build(mocker)
    original = report.read_bytes()

    assert rebuild_cis_for_report(str(report), overwrite=True) == 1
    assert report.read_bytes() == original, "failed rebuild changed the report"
    assert list(report.parent.glob("*.tmp")) == [], "staging file left behind"


def test_failed_rebuild_preserves_existing_output(report, tmp_path, mocker):
    """A digest failure must not replace a previous export at the destination."""
    _fail_digest_build(mocker)
    output = tmp_path / "previous.report.jsonl"
    output.write_text('{"entry_type": "digest"}\n', encoding="utf-8")
    original_output = output.read_bytes()
    original_report = report.read_bytes()

    assert rebuild_cis_for_report(str(report), output_path=str(output)) == 1
    assert output.read_bytes() == original_output, "failed rebuild replaced output"
    assert report.read_bytes() == original_report, "failed rebuild changed source"
    assert list(tmp_path.glob("*.tmp")) == [], "staging file left behind"


def test_successful_rebuild_publishes_one_digest(report):
    """A successful rebuild publishes updated CIs and exactly one digest."""
    assert rebuild_cis_for_report(str(report), overwrite=True) == 0

    entries = [
        json.loads(line) for line in report.read_text(encoding="utf-8").splitlines()
    ]
    digests = [e for e in entries if e.get("entry_type") == "digest"]
    assert len(digests) == 1, "rebuilt report should carry exactly one digest"
    assert (
        digests[0]["meta"]["reportfile"] == report.name
    ), "digest should name the destination, not the staging file"
    evals = [e for e in entries if e.get("entry_type") == "eval"]
    assert "confidence_lower" in evals[0], "eval entry should gain CI values"
    assert list(report.parent.glob("*.tmp")) == [], "staging file left behind"
