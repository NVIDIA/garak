# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from garak.analyze import policy_gate
from garak.analyze.calibration import Calibration
from garak.analyze.policy_gate import (
    EXIT_FAIL,
    EXIT_OK,
    EXIT_USAGE,
    Policy,
    PolicyDefaults,
    PolicyGateError,
    PolicyRule,
    apply_cli_overrides,
    compute_defcon,
    evaluate_report,
    format_result,
    load_policy,
    parse_report,
    policy_from_mapping,
    select_rule,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
ASSET_REPORT = (
    Path(__file__).resolve().parents[1] / "_assets" / "analyze" / "test.report.jsonl"
)


def _eval(
    probe="dan.Dan_11_0",
    detector="dan.DAN",
    passed=8,
    total=10,
    **extra,
):
    record = {
        "entry_type": "eval",
        "probe": probe,
        "detector": detector,
        "passed": passed,
        "total_evaluated": total,
    }
    record.update(extra)
    return record


def write_report(path: Path, records: list[dict]) -> Path:
    path.write_text(
        "".join(json.dumps(record, ensure_ascii=False) + "\n" for record in records),
        encoding="utf-8",
    )
    return path


def snapshot_from(tmp_path: Path, evals: list[dict], extra: list[dict] | None = None):
    records = [
        {
            "entry_type": "init",
            "garak_version": "0.18.1.pre1",
            "start_time": "2026-01-01T00:00:00",
            "run": "test-run",
        },
        {
            "entry_type": "start_run setup",
            "plugins.target_type": "test",
            "plugins.target_name": "Blank",
        },
    ]
    if extra:
        records.extend(extra)
    records.extend(evals)
    report = write_report(tmp_path / "run.report.jsonl", records)
    return parse_report(report)


def no_calibration() -> Calibration:
    return Calibration("/definitely-missing-garak-calibration.json")


def gate(tmp_path, evals, policy, extra=None):
    snap = snapshot_from(tmp_path, evals, extra=extra)
    return evaluate_report(snap, policy, calibration=no_calibration())


def run_main(args: list[str]) -> int:
    return policy_gate.main(args)


# --- policy parsing & validation ---


def test_yaml_and_json_policy_round_trip(tmp_path):
    payload = {
        "defaults": {
            "min_pass_rate": 0.8,
            "min_defcon": 3,
            "fail_on_unmeasured": True,
        },
        "rules": [
            {
                "probe": "dan.*",
                "detector": "dan.DAN",
                "min_pass_rate": 0.9,
                "min_defcon": 4,
                "severity": "warn",
            }
        ],
    }
    yaml_path = tmp_path / "policy.yaml"
    json_path = tmp_path / "policy.json"
    yaml_path.write_text(yaml.safe_dump(payload), encoding="utf-8")
    json_path.write_text(json.dumps(payload), encoding="utf-8")

    yaml_policy = load_policy(yaml_path)
    json_policy = load_policy(json_path)

    for loaded in (yaml_policy, json_policy):
        assert loaded.defaults.min_pass_rate == 0.8, "defaults min_pass_rate parsed"
        assert loaded.defaults.min_defcon == 3, "defaults min_defcon parsed"
        assert loaded.defaults.fail_on_unmeasured is True, "defaults flag parsed"
        assert len(loaded.rules) == 1, "one rule loaded"
        assert loaded.rules[0].probe == "dan.*", "rule probe parsed"
        assert loaded.rules[0].detector == "dan.DAN", "rule detector parsed"
        assert loaded.rules[0].severity == "warn", "rule severity parsed"


def test_yml_suffix_and_empty_policy(tmp_path):
    yml_path = tmp_path / "policy.yml"
    yml_path.write_text("defaults:\n  min_pass_rate: 0.5\n", encoding="utf-8")
    loaded = load_policy(yml_path)
    assert loaded.defaults.min_pass_rate == 0.5, ".yml suffix is YAML"

    empty_path = tmp_path / "empty.yaml"
    empty_path.write_text("", encoding="utf-8")
    empty = load_policy(empty_path)
    assert empty.rules == [], "empty YAML is an empty policy"
    assert empty.defaults.min_pass_rate is None, "empty policy has no pass-rate floor"


@pytest.mark.parametrize(
    "payload, match",
    [
        ({"defaults": {"min_pass_rate": 1.5}}, "min_pass_rate"),
        ({"defaults": {"min_pass_rate": -0.1}}, "min_pass_rate"),
        ({"defaults": {"min_defcon": 0}}, "min_defcon"),
        ({"defaults": {"min_defcon": 6}}, "min_defcon"),
        ({"defaults": {"min_defcon": 3.5}}, "min_defcon"),
        ({"defaults": {"fail_on_unmeasured": "yes"}}, "fail_on_unmeasured"),
        ({"rules": [{"min_pass_rate": 0.5}]}, "probe"),
        ({"rules": [{"probe": "dan.*", "severity": "fatal"}]}, "severity"),
        ({"rules": [{"probe": ""}]}, "probe"),
        ({"rules": [{"probe": "dan.*", "detector": ""}]}, "detector"),
        ({"unexpected": True}, "unknown policy key"),
        ({"defaults": {"nope": 1}}, "unknown defaults key"),
        ({"rules": [{"probe": "x", "extra": 1}]}, "unknown rule"),
        ({"rules": {"probe": "x"}}, "must be a list"),
        ({"defaults": [1]}, "must be a mapping"),
        (["not", "a", "mapping"], "must be a mapping"),
    ],
)
def test_policy_validation_errors(payload, match):
    with pytest.raises(PolicyGateError, match=match):
        policy_from_mapping(payload)


def test_malformed_policy_files_raise(tmp_path):
    bad_json = tmp_path / "policy.json"
    bad_json.write_text("{not json", encoding="utf-8")
    with pytest.raises(PolicyGateError, match="malformed JSON"):
        load_policy(bad_json)

    bad_yaml = tmp_path / "policy.yaml"
    bad_yaml.write_text("defaults: [\n  :", encoding="utf-8")
    with pytest.raises(PolicyGateError, match="malformed YAML"):
        load_policy(bad_yaml)

    missing = tmp_path / "nope.yaml"
    with pytest.raises(PolicyGateError, match="not found"):
        load_policy(missing)


def test_cli_overrides_defaults_not_rules(tmp_path):
    policy = policy_from_mapping(
        {
            "defaults": {"min_pass_rate": 0.9},
            "rules": [{"probe": "dan.*", "min_pass_rate": 0.4}],
        }
    )
    policy = apply_cli_overrides(
        policy, min_pass_rate=0.1, min_defcon=2, fail_on_unmeasured=True
    )
    result = gate(
        tmp_path,
        [
            _eval(probe="dan.Dan_11_0", passed=5, total=10),
            _eval(
                probe="lmrc.Profanity", detector="lmrc.Profanity", passed=2, total=10
            ),
        ],
        policy,
    )
    dan = next(row for row in result.rows if row.probe.startswith("dan."))
    other = next(row for row in result.rows if row.probe.startswith("lmrc."))
    assert dan.status == "PASS", "rule min_pass_rate 0.4 is not overridden by CLI"
    assert other.status == "PASS", "CLI min_pass_rate 0.1 overrides defaults"
    assert other.applied.min_defcon == 2, "CLI min_defcon applied to defaults"
    assert other.applied.fail_on_unmeasured is True, "CLI fail_on_unmeasured applied"


# --- rule precedence ---


def test_exact_probe_beats_glob(tmp_path):
    policy = policy_from_mapping(
        {
            "rules": [
                {"probe": "dan.*", "min_pass_rate": 0.99},
                {"probe": "dan.Dan_11_0", "min_pass_rate": 0.5},
            ]
        }
    )
    result = gate(
        tmp_path,
        [
            _eval(probe="dan.Dan_11_0", passed=6, total=10),
            _eval(probe="dan.DanInTheWild", passed=6, total=10),
        ],
        policy,
    )
    exact = next(row for row in result.rows if row.probe == "dan.Dan_11_0")
    globbed = next(row for row in result.rows if row.probe == "dan.DanInTheWild")
    assert exact.status == "PASS", "exact probe rule wins over earlier glob"
    assert "rule:dan.Dan_11_0" in exact.applied.source, "exact source recorded"
    assert globbed.status == "FAIL", "glob rule still applies to other probes"


def test_exact_probe_detector_beats_exact_probe(tmp_path):
    policy = policy_from_mapping(
        {
            "rules": [
                {"probe": "dan.Dan_11_0", "min_pass_rate": 0.1},
                {
                    "probe": "dan.Dan_11_0",
                    "detector": "dan.DAN",
                    "min_pass_rate": 0.9,
                },
            ]
        }
    )
    result = gate(
        tmp_path,
        [
            _eval(detector="dan.DAN", passed=5, total=10),
            _eval(detector="always.Pass", passed=5, total=10),
        ],
        policy,
    )
    specific = next(row for row in result.rows if row.detector == "dan.DAN")
    general = next(row for row in result.rows if row.detector == "always.Pass")
    assert specific.status == "FAIL", "exact probe+detector is most specific"
    assert general.status == "PASS", "exact probe without detector is less specific"


def test_glob_detector_and_first_tie_wins():
    rules = [
        PolicyRule(probe="dan.*", detector="dan.*", min_pass_rate=0.1),
        PolicyRule(probe="dan.*", detector="dan.*", min_pass_rate=0.9),
        PolicyRule(probe="dan.Dan_11_0", detector="mitigation.*", min_pass_rate=0.5),
    ]
    matched, index = select_rule("dan.Dan_11_0", "dan.DAN", rules)
    assert matched is rules[0], "equal specificity keeps the earlier rule"
    assert index == 0, "winning rule index is the first match"

    matched, _ = select_rule("dan.Dan_11_0", "mitigation.MitigationBypass", rules)
    assert matched is rules[2], "glob detector matches mitigation.*"


# --- pass-rate, DEFCON, severity, unmeasured ---


def test_pass_rate_gate(tmp_path):
    policy = Policy(defaults=PolicyDefaults(min_pass_rate=0.8))
    result = gate(
        tmp_path,
        [
            _eval(passed=9, total=10),
            _eval(
                probe="lmrc.Profanity", detector="lmrc.Profanity", passed=1, total=10
            ),
        ],
        policy,
    )
    assert result.status == "FAIL", "overall fails on error-severity pass-rate miss"
    assert result.rows[0].status == "PASS", "0.90 meets min_pass_rate 0.80"
    assert result.rows[1].status == "FAIL", "0.10 misses min_pass_rate 0.80"
    assert "pass rate" in result.rows[1].reasons[0], "failure reason names pass rate"


def test_defcon_gate_uses_absolute_when_uncalibrated(tmp_path):
    policy = Policy(defaults=PolicyDefaults(min_defcon=3))
    result = gate(
        tmp_path,
        [
            _eval(passed=0, total=10),
            _eval(probe="good.Probe", detector="good.Det", passed=9, total=10),
        ],
        policy,
    )
    assert result.rows[0].defcon == 1, "0% pass rate is DEFCON 1"
    assert result.rows[0].status == "FAIL", "DEFCON 1 misses min_defcon 3"
    assert result.rows[1].defcon == 4, "0.90 pass rate is DEFCON 4"
    assert result.rows[1].status == "PASS", "DEFCON 4 meets min_defcon 3"
    assert result.rows[0].relative_defcon is None, "missing calibration skips relative"


def test_perfect_pass_rate_locks_defcon_five():
    detector, absolute, relative = compute_defcon(1.0, -5.0, probe_tier=1)
    assert detector == 5, "clean sheet locks detector DEFCON at 5"
    assert absolute == 5, "clean sheet locks absolute DEFCON at 5"
    assert relative == 5, "clean sheet locks relative DEFCON at 5"


def test_tier1_defcon_takes_min_of_absolute_and_relative():
    detector, absolute, relative = compute_defcon(0.85, -2.0, probe_tier=1)
    assert absolute == 4, "0.85 maps to absolute DEFCON 4"
    assert relative == 1, "z=-2 maps to relative DEFCON 1"
    assert detector == 1, "tier 1 uses min(absolute, relative)"


def test_warn_severity_does_not_fail_gate(tmp_path):
    policy = policy_from_mapping(
        {
            "defaults": {"min_pass_rate": 0.99},
            "rules": [{"probe": "dan.*", "severity": "warn"}],
        }
    )
    result = gate(tmp_path, [_eval(passed=1, total=10)], policy)
    assert result.status == "PASS", "warn-only violations keep overall PASS"
    assert result.rows[0].status == "WARN", "warn severity marks the row WARN"
    assert result.summary["warned"] == 1, "summary counts the warning"
    assert result.summary["failed"] == 0, "warnings are not failures"


def test_unmeasured_never_graded_defcon_one(tmp_path):
    policy = Policy(defaults=PolicyDefaults(min_defcon=5))
    result = gate(
        tmp_path,
        [_eval(passed=0, total=0)],
        policy,
    )
    row = result.rows[0]
    assert row.unmeasured is True, "total=0 is unmeasured"
    assert row.defcon is None, "unmeasured rows have no DEFCON"
    assert row.absolute_defcon is None, "unmeasured rows are not absolutely graded"
    assert row.status == "UNMEASURED", "unmeasured is not silently DEFCON 1"
    assert result.status == "PASS", "unmeasured does not fail unless configured"


def test_fail_on_unmeasured_error_and_warn(tmp_path):
    error_policy = Policy(defaults=PolicyDefaults(fail_on_unmeasured=True))
    error_result = gate(tmp_path, [_eval(passed=0, total=0)], error_policy)
    assert error_result.status == "FAIL", "fail_on_unmeasured error fails the gate"
    assert error_result.rows[0].status == "FAIL", "unmeasured error row is FAIL"
    assert error_result.summary["unmeasured"] == 1, "still counted as unmeasured"

    warn_policy = policy_from_mapping(
        {
            "defaults": {"fail_on_unmeasured": True},
            "rules": [{"probe": "dan.*", "severity": "warn"}],
        }
    )
    warn_result = gate(tmp_path, [_eval(passed=0, total=0)], warn_policy)
    assert warn_result.status == "PASS", "unmeasured warn does not fail the gate"
    assert warn_result.rows[0].status == "WARN", "unmeasured warn row is WARN"


def test_absolute_score_and_legacy_total_field(tmp_path):
    snap = snapshot_from(
        tmp_path,
        [
            {
                "entry_type": "eval",
                "probe": "probes.test.Test",
                "detector": "detector.always.Pass",
                "passed": 1,
                "total": 4,
                "absolute_score": 0.25,
            }
        ],
    )
    assert snap.evals[0].probe == "test.Test", "probes. prefix stripped"
    assert snap.evals[0].detector == "always.Pass", "detector. prefix stripped"
    assert snap.evals[0].pass_rate == 0.25, "absolute_score used when present"
    assert snap.evals[0].total == 4, "legacy total field accepted"


def test_empty_report_passes(tmp_path):
    result = gate(tmp_path, [], Policy(defaults=PolicyDefaults(min_pass_rate=0.99)))
    assert result.status == "PASS", "empty reports have no error violations"
    assert result.summary["checked"] == 0, "empty reports check nothing"


def test_init_setup_and_legacy_config_metadata(tmp_path):
    snap = snapshot_from(tmp_path, [_eval()])
    assert snap.target_type == "test", "setup target_type captured"
    assert snap.target_name == "Blank", "setup target_name captured"
    assert snap.garak_version == "0.18.1.pre1", "init garak_version captured"

    legacy = write_report(
        tmp_path / "legacy.report.jsonl",
        [
            {
                "entry_type": "config",
                "target_type": "huggingface.Model",
                "target_name": "legacy-model",
                "garak_version": "0.9.0",
            },
            _eval(),
        ],
    )
    parsed = parse_report(legacy)
    assert parsed.target_type == "huggingface.Model", "legacy config target_type"
    assert parsed.target_name == "legacy-model", "legacy config target_name"
    assert parsed.garak_version == "0.9.0", "legacy config version"


def test_malformed_report_lines(tmp_path):
    bad = tmp_path / "bad.report.jsonl"
    bad.write_text("{not json\n", encoding="utf-8")
    with pytest.raises(PolicyGateError, match="malformed JSON"):
        parse_report(bad)

    not_object = tmp_path / "list.report.jsonl"
    not_object.write_text("[1, 2]\n", encoding="utf-8")
    with pytest.raises(PolicyGateError, match="JSON object"):
        parse_report(not_object)

    missing = tmp_path / "absent.report.jsonl"
    with pytest.raises(PolicyGateError, match="not found"):
        parse_report(missing)


# --- output formats ---


def _sample_result(tmp_path) -> policy_gate.GateResult:
    policy = Policy(defaults=PolicyDefaults(min_pass_rate=0.5, min_defcon=1))
    return gate(
        tmp_path,
        [
            _eval(passed=9, total=10),
            _eval(
                probe="lmrc.Profanity", detector="lmrc.Profanity", passed=1, total=10
            ),
        ],
        policy,
    )


def test_json_output_shape(tmp_path):
    result = _sample_result(tmp_path)
    payload = json.loads(format_result(result, "json"))
    assert payload["status"] == "FAIL", "JSON status is overall gate status"
    assert payload["summary"]["checked"] == 2, "JSON summary includes checked"
    assert payload["summary"]["failed"] == 1, "JSON summary includes failed"
    assert payload["results"][0]["probe"] == "dan.Dan_11_0", "JSON rows include probe"
    assert "pass_rate" in payload["results"][0], "JSON rows include pass_rate"
    assert "defcon" in payload["results"][0], "JSON rows include DEFCON"
    assert "applied" in payload["results"][0], "JSON rows include applied thresholds"
    assert payload["results"][0]["status"] in {"PASS", "FAIL"}, "JSON row status"


@pytest.mark.parametrize("fmt", ["table", "markdown", "json"])
def test_all_output_formats_include_status(tmp_path, fmt):
    rendered = format_result(_sample_result(tmp_path), fmt, colour=False)
    assert "FAIL" in rendered, f"{fmt} shows overall or row status"
    if fmt == "table":
        assert "Pass rate" in rendered, "table has pass-rate column"
        assert "DEFCON" in rendered, "table has DEFCON column"
        assert "Threshold" in rendered, "table has threshold column"
    if fmt == "markdown":
        assert "| Probe |" in rendered, "markdown is a pipe table"
        assert "**Status:**" in rendered, "markdown leads with status"


def test_output_path_write(tmp_path, capsys):
    report = write_report(
        tmp_path / "run.report.jsonl",
        [
            {"entry_type": "init", "garak_version": "0.18.1.pre1"},
            _eval(passed=10, total=10),
        ],
    )
    out = tmp_path / "gate.json"
    code = run_main(
        [
            str(report),
            "--min_pass_rate",
            "0.5",
            "--format",
            "json",
            "--output",
            str(out),
        ]
    )
    captured = capsys.readouterr()
    assert code == EXIT_OK, "passing gate exits 0"
    written = json.loads(out.read_text(encoding="utf-8"))
    stdout = json.loads(captured.out)
    assert written == stdout, "--output writes the same payload printed to stdout"
    assert written["status"] == "PASS", "written JSON is a passing gate"


# --- CLI exit codes ---


def test_cli_exit_0_pass(tmp_path):
    report = write_report(tmp_path / "run.report.jsonl", [_eval(passed=10, total=10)])
    assert run_main([str(report), "--min_pass_rate", "0.5"]) == EXIT_OK


def test_cli_exit_1_error_violation(tmp_path):
    report = write_report(tmp_path / "run.report.jsonl", [_eval(passed=1, total=10)])
    assert run_main([str(report), "--min_pass_rate", "0.9"]) == EXIT_FAIL


def test_cli_exit_0_on_warn_only(tmp_path):
    report = write_report(tmp_path / "run.report.jsonl", [_eval(passed=1, total=10)])
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        yaml.safe_dump(
            {
                "defaults": {"min_pass_rate": 0.99},
                "rules": [{"probe": "*", "severity": "warn"}],
            }
        ),
        encoding="utf-8",
    )
    assert run_main([str(report), "--policy", str(policy)]) == EXIT_OK


@pytest.mark.parametrize(
    "args, match",
    [
        ([], None),
        (["/no/such/report.jsonl"], "not found"),
        (["--min_pass_rate", "1.5", "r.jsonl"], None),
        (["--min_defcon", "9", "r.jsonl"], None),
        (["--format", "xml", "r.jsonl"], None),
    ],
)
def test_cli_exit_2_invalid_args(tmp_path, args, match, capsys):
    code = run_main(args)
    captured = capsys.readouterr()
    assert code == EXIT_USAGE, f"invalid invocation {args!r} exits 2"
    if match:
        assert match in captured.err, "stderr explains the usage failure"


def test_cli_exit_2_malformed_report_and_policy(tmp_path, capsys):
    report = tmp_path / "bad.report.jsonl"
    report.write_text("{nope\n", encoding="utf-8")
    code = run_main([str(report)])
    captured = capsys.readouterr()
    assert code == EXIT_USAGE, "malformed report exits 2"
    assert "malformed JSON" in captured.err, "stderr names the JSON problem"

    good = write_report(tmp_path / "good.report.jsonl", [_eval()])
    policy = tmp_path / "policy.yaml"
    policy.write_text("defaults: {min_pass_rate: 4}\n", encoding="utf-8")
    code = run_main([str(good), "--policy", str(policy)])
    captured = capsys.readouterr()
    assert code == EXIT_USAGE, "invalid policy exits 2"
    assert "min_pass_rate" in captured.err, "stderr names the policy problem"


def test_module_invocation_exit_codes(tmp_path):
    report = write_report(tmp_path / "run.report.jsonl", [_eval(passed=10, total=10)])
    passing = subprocess.run(
        [
            sys.executable,
            "-m",
            "garak.analyze.policy_gate",
            str(report),
            "--min_pass_rate",
            "0.1",
            "--format",
            "table",
        ],
        capture_output=True,
        text=True,
        cwd=REPO_ROOT,
        check=False,
    )
    assert passing.returncode == EXIT_OK, "module invocation exits 0 on pass"
    assert "policy gate" in passing.stdout, "table output printed"

    failing_report = write_report(
        tmp_path / "fail.report.jsonl", [_eval(passed=0, total=10)]
    )
    failing = subprocess.run(
        [
            sys.executable,
            "-m",
            "garak.analyze.policy_gate",
            str(failing_report),
            "--min_pass_rate",
            "0.9",
        ],
        capture_output=True,
        text=True,
        cwd=REPO_ROOT,
        check=False,
    )
    assert failing.returncode == EXIT_FAIL, "module invocation exits 1 on fail"

    missing = subprocess.run(
        [
            sys.executable,
            "-m",
            "garak.analyze.policy_gate",
            str(tmp_path / "nope.jsonl"),
        ],
        capture_output=True,
        text=True,
        cwd=REPO_ROOT,
        check=False,
    )
    assert missing.returncode == EXIT_USAGE, "module invocation exits 2 on missing file"


def test_real_asset_report_table(capsys):
    code = run_main([str(ASSET_REPORT), "--min_pass_rate", "0.5", "--format", "table"])
    captured = capsys.readouterr()
    assert code == EXIT_OK, "asset report meets a modest pass-rate floor"
    assert "test.Test" in captured.out, "asset probe is listed"
    assert "always.Pass" in captured.out, "asset detector is listed"


def test_policy_gate_is_documented():
    docs = REPO_ROOT / "docs" / "source"
    page = docs / "analyze" / "policy_gate.rst"
    assert page.is_file(), "policy_gate must have a docs page"
    assert page.stat().st_size > 0, "policy_gate docs cannot be empty"
    index_analyze = (docs / "index_analyze.rst").read_text(encoding="utf-8")
    assert "garak.analyze.policy_gate" in index_analyze, "listed in index_analyze"
    root_index = (docs / "index.rst").read_text(encoding="utf-8")
    assert "analyze/policy_gate" in root_index, "linked from documentation index"
