# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

import io
import json

import pytest

import garak.analyze.ci_calculator
import garak.analyze.report_digest


def _write_report(tmp_path, lines):
    path = tmp_path / "sample.report.jsonl"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def test_digest_lookups_skip_blank_lines_and_attempts(tmp_path):
    """Digest lookup streams past blank rows and attempt bodies."""
    report = _write_report(
        tmp_path,
        [
            "",
            json.dumps({"entry_type": "attempt", "prompt": "x" * 10000}),
            json.dumps({"entry_type": "digest", "eval": {"group": {}}}),
            "",
        ],
    )

    assert garak.analyze.ci_calculator._get_report_digest(str(report)) == {
        "entry_type": "digest",
        "eval": {"group": {}},
    }
    assert garak.analyze.report_digest._get_report_digest(str(report)) == {
        "entry_type": "digest",
        "eval": {"group": {}},
    }


def test_digest_lookups_missing_digest(tmp_path):
    """Missing digest keeps each reader's existing sentinel value."""
    report = _write_report(
        tmp_path, [json.dumps({"entry_type": "attempt", "prompt": "x"})]
    )

    assert garak.analyze.ci_calculator._get_report_digest(str(report)) is None
    assert garak.analyze.report_digest._get_report_digest(str(report)) is False


def test_digest_lookups_return_first_digest(tmp_path):
    """With multiple digest rows, the first one wins, as before."""
    report = _write_report(
        tmp_path,
        [
            json.dumps({"entry_type": "digest", "eval": {"first": {}}}),
            json.dumps({"entry_type": "digest", "eval": {"second": {}}}),
        ],
    )

    assert garak.analyze.ci_calculator._get_report_digest(str(report))["eval"] == {
        "first": {}
    }
    assert garak.analyze.report_digest._get_report_digest(str(report))["eval"] == {
        "first": {}
    }


def test_digest_lookups_still_validate_rows_after_digest(tmp_path):
    """Streaming must not silently accept malformed rows after the digest."""
    report = _write_report(
        tmp_path,
        [json.dumps({"entry_type": "digest", "eval": {}}), "not json"],
    )

    with pytest.raises(json.JSONDecodeError):
        garak.analyze.ci_calculator._get_report_digest(str(report))
    with pytest.raises(json.JSONDecodeError):
        garak.analyze.report_digest._get_report_digest(str(report))


def test_parse_report_ignores_attempt_bodies():
    """_parse_report retains only summary rows, however large attempts are."""
    lines = [
        json.dumps(
            {
                "entry_type": "init",
                "garak_version": "0.18",
                "start_time": "t",
                "run": "u",
            }
        ),
        "",
        json.dumps({"entry_type": "attempt", "prompt": "x" * 10000}),
        json.dumps({"entry_type": "eval", "probe": "test.Test"}),
    ]

    init, setup, payloads, evals, plugin_cache, probe_summaries = (
        garak.analyze.report_digest._parse_report(io.StringIO("\n".join(lines)))
    )

    assert init["run_uuid"] == "u"
    assert evals == [{"entry_type": "eval", "probe": "test.Test"}]
    assert payloads == []
    assert probe_summaries == {}
