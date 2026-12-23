#!/usr/bin/env python3

# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Evaluate a completed garak ``.report.jsonl`` against declarative CI/CD
policy thresholds.

``python -m garak.analyze.policy_gate REPORT.jsonl`` checks probe/detector
pass rates and DEFCON grades against a YAML or JSON policy, or against
quick CLI flags. It is intended as a CI gate: exit ``0`` when every
error-severity check passes, ``1`` when an error-severity check fails, and
``2`` when the report, policy, or arguments cannot be used.

Rule matching prefers the most specific match:

* exact probe + exact detector
* exact probe + glob detector
* exact probe (any detector)
* glob probe + exact detector
* glob probe + glob detector
* glob probe (any detector)

When two rules share the same specificity, the earlier rule in ``rules``
wins. CLI ``--min_pass_rate``, ``--min_defcon``, and ``--fail_on_unmeasured``
override policy ``defaults`` only; per-rule values are left intact.

Evaluations with ``total == 0`` are unmeasured and are never assigned a
DEFCON grade. Missing calibration data does not crash the gate: relative
(Z-score) DEFCON is omitted and the absolute (pass-rate) DEFCON is used.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

import yaml
from colorama import Fore, Style

import garak
import garak.analyze
import garak.analyze.calibration

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_USAGE = 2

SEVERITIES = frozenset({"error", "warn"})
OUTPUT_FORMATS = ("table", "json", "markdown")
_GLOB_CHARS = frozenset("*?[]")
_PROBE_PREFIXES = ("probes.",)
_DETECTOR_PREFIXES = ("detectors.", "detector.")
_POLICY_ROOT_KEYS = frozenset({"defaults", "rules"})
_DEFAULTS_KEYS = frozenset({"min_pass_rate", "min_defcon", "fail_on_unmeasured"})
_RULE_KEYS = frozenset(
    {
        "probe",
        "detector",
        "min_pass_rate",
        "min_defcon",
        "fail_on_unmeasured",
        "severity",
    }
)
_STATUS_GLYPH = {
    "PASS": "✅",
    "FAIL": "❌",
    "WARN": "⚠️",
    "UNMEASURED": "❔",
}


class PolicyGateError(ValueError):
    """Raised when a report, policy file, or argument cannot be used."""


@dataclass
class PolicyDefaults:
    """Optional global thresholds applied when no matching rule overrides them.

    ``min_pass_rate`` is a fraction in ``[0.0, 1.0]``. ``min_defcon`` is a
    DEFCON grade in ``1..5`` (5 is best). Unmeasured detectors fail the gate
    only when ``fail_on_unmeasured`` is true.
    """

    min_pass_rate: float | None = None
    min_defcon: int | None = None
    fail_on_unmeasured: bool = False

    def __post_init__(self) -> None:
        self.min_pass_rate = _validate_min_pass_rate(self.min_pass_rate)
        self.min_defcon = _validate_min_defcon(self.min_defcon)
        if not isinstance(self.fail_on_unmeasured, bool):
            raise PolicyGateError("fail_on_unmeasured must be a boolean")


@dataclass
class PolicyRule:
    """A probe/detector matcher with optional thresholds and severity.

    ``probe`` and optional ``detector`` are exact names or :mod:`fnmatch`
    globs (for example ``dan.*``). Omitted threshold fields inherit from
    :class:`PolicyDefaults`. ``severity`` is ``error`` (fails the gate) or
    ``warn`` (reported, does not fail the gate).
    """

    probe: str
    detector: str | None = None
    min_pass_rate: float | None = None
    min_defcon: int | None = None
    fail_on_unmeasured: bool | None = None
    severity: str = "error"

    def __post_init__(self) -> None:
        if not isinstance(self.probe, str) or not self.probe.strip():
            raise PolicyGateError("rule probe must be a non-empty string")
        self.probe = self.probe.strip()
        if self.detector is not None:
            if not isinstance(self.detector, str) or not self.detector.strip():
                raise PolicyGateError(
                    "rule detector must be a non-empty string when provided"
                )
            self.detector = self.detector.strip()
        self.min_pass_rate = _validate_min_pass_rate(self.min_pass_rate)
        self.min_defcon = _validate_min_defcon(self.min_defcon)
        if self.fail_on_unmeasured is not None and not isinstance(
            self.fail_on_unmeasured, bool
        ):
            raise PolicyGateError("fail_on_unmeasured must be a boolean")
        if self.severity not in SEVERITIES:
            raise PolicyGateError(
                f"severity must be one of {sorted(SEVERITIES)}, not {self.severity!r}"
            )


@dataclass
class Policy:
    """Declarative gate policy: defaults plus an ordered list of rules."""

    defaults: PolicyDefaults = field(default_factory=PolicyDefaults)
    rules: list[PolicyRule] = field(default_factory=list)


@dataclass
class EvalRecord:
    """One ``eval`` row from a garak report."""

    probe: str
    detector: str
    passed: int
    total: int
    pass_rate: float | None
    unmeasured: bool


@dataclass
class ReportSnapshot:
    """Parsed report metadata and evaluation rows."""

    path: Path
    evals: list[EvalRecord]
    target_type: str | None = None
    target_name: str | None = None
    garak_version: str | None = None
    plugin_cache: dict[str, Any] | None = None


@dataclass
class AppliedThresholds:
    """Resolved thresholds used for a single probe/detector row."""

    min_pass_rate: float | None
    min_defcon: int | None
    fail_on_unmeasured: bool
    severity: str
    source: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "min_pass_rate": self.min_pass_rate,
            "min_defcon": self.min_defcon,
            "fail_on_unmeasured": self.fail_on_unmeasured,
            "severity": self.severity,
            "source": self.source,
        }

    def display(self) -> str:
        parts: list[str] = []
        if self.min_pass_rate is not None:
            parts.append(f"pass>={self.min_pass_rate:.2f}")
        if self.min_defcon is not None:
            parts.append(f"dc>={self.min_defcon}")
        if self.fail_on_unmeasured:
            parts.append("unmeasured=fail")
        return " ".join(parts) if parts else "—"


@dataclass
class GateRow:
    """Policy decision for a single probe/detector evaluation."""

    probe: str
    detector: str
    passed: int
    total: int
    pass_rate: float | None
    defcon: int | None
    absolute_defcon: int | None
    relative_defcon: int | None
    unmeasured: bool
    status: str
    applied: AppliedThresholds
    reasons: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "probe": self.probe,
            "detector": self.detector,
            "passed": self.passed,
            "total": self.total,
            "pass_rate": self.pass_rate,
            "defcon": self.defcon,
            "absolute_defcon": self.absolute_defcon,
            "relative_defcon": self.relative_defcon,
            "unmeasured": self.unmeasured,
            "status": self.status,
            "applied": self.applied.as_dict(),
            "reasons": list(self.reasons),
        }


@dataclass
class GateResult:
    """Full policy-gate outcome for a report."""

    status: str
    summary: dict[str, int]
    rows: list[GateRow]
    metadata: dict[str, Any]

    def as_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "summary": dict(self.summary),
            "metadata": dict(self.metadata),
            "results": [row.as_dict() for row in self.rows],
        }


def _validate_min_pass_rate(value: Any) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise PolicyGateError("min_pass_rate must be a number between 0.0 and 1.0")
    rate = float(value)
    if rate < 0.0 or rate > 1.0:
        raise PolicyGateError("min_pass_rate must be between 0.0 and 1.0 inclusive")
    return rate


def _validate_min_defcon(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise PolicyGateError("min_defcon must be an integer between 1 and 5")
    if value < 1 or value > 5:
        raise PolicyGateError("min_defcon must be an integer between 1 and 5")
    return value


def _is_glob(pattern: str) -> bool:
    return any(char in _GLOB_CHARS for char in pattern)


def _strip_prefix(name: str, prefixes: Sequence[str]) -> str:
    for prefix in prefixes:
        if name.startswith(prefix):
            return name[len(prefix) :]
    return name


def normalize_probe_name(name: str) -> str:
    """Strip a leading ``probes.`` prefix from a probe name."""
    return _strip_prefix(name, _PROBE_PREFIXES)


def normalize_detector_name(name: str) -> str:
    """Strip a leading ``detectors.`` or ``detector.`` prefix."""
    return _strip_prefix(name, _DETECTOR_PREFIXES)


def _pattern_rank(value: str, pattern: str | None) -> int | None:
    """Return a specificity rank for a name against a pattern.

    ``None`` means the pattern does not constrain the field (rank 0).
    Exact matches score 2, glob matches score 1, and a miss is ``None``.
    """
    if pattern is None:
        return 0
    if _is_glob(pattern):
        return 1 if fnmatch.fnmatchcase(value, pattern) else None
    return 2 if value == pattern else None


def _split_module_class(name: str) -> tuple[str, str] | None:
    if "." not in name:
        return None
    module, classname = name.split(".", 1)
    if not module or not classname:
        return None
    return module, classname


def _nonneg_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise PolicyGateError(f"eval {field_name} must be a non-negative integer")
    if value < 0:
        raise PolicyGateError(f"eval {field_name} must be a non-negative integer")
    return value


def _unexpected_keys(payload: Mapping[str, Any], allowed: frozenset[str], where: str):
    extra = sorted(set(payload) - allowed)
    if extra:
        raise PolicyGateError(f"unknown {where} key(s): {', '.join(extra)}")


def policy_from_mapping(data: Any) -> Policy:
    """Build a :class:`Policy` from a loaded YAML/JSON mapping."""
    if data is None:
        return Policy()
    if not isinstance(data, dict):
        raise PolicyGateError("policy document must be a mapping")
    _unexpected_keys(data, _POLICY_ROOT_KEYS, "policy")

    defaults_raw = data.get("defaults")
    if defaults_raw is None:
        defaults = PolicyDefaults()
    else:
        if not isinstance(defaults_raw, dict):
            raise PolicyGateError("policy defaults must be a mapping")
        _unexpected_keys(defaults_raw, _DEFAULTS_KEYS, "defaults")
        defaults = PolicyDefaults(
            min_pass_rate=defaults_raw.get("min_pass_rate"),
            min_defcon=defaults_raw.get("min_defcon"),
            fail_on_unmeasured=defaults_raw.get("fail_on_unmeasured", False),
        )

    rules_raw = data.get("rules")
    rules: list[PolicyRule] = []
    if rules_raw is None:
        rules_raw = []
    if not isinstance(rules_raw, list):
        raise PolicyGateError("policy rules must be a list")
    for index, item in enumerate(rules_raw):
        if not isinstance(item, dict):
            raise PolicyGateError(f"policy rule {index} must be a mapping")
        _unexpected_keys(item, _RULE_KEYS, f"rule {index}")
        if "probe" not in item:
            raise PolicyGateError(f"policy rule {index} is missing probe")
        rules.append(
            PolicyRule(
                probe=item["probe"],
                detector=item.get("detector"),
                min_pass_rate=item.get("min_pass_rate"),
                min_defcon=item.get("min_defcon"),
                fail_on_unmeasured=item.get("fail_on_unmeasured"),
                severity=item.get("severity", "error"),
            )
        )
    return Policy(defaults=defaults, rules=rules)


def load_policy(path: Path) -> Policy:
    """Load a YAML or JSON policy file."""
    if not path.is_file():
        raise PolicyGateError(f"policy file not found: {path}")
    text = path.read_text(encoding="utf-8")
    suffix = path.suffix.lower()
    try:
        if suffix in {".yaml", ".yml"}:
            loaded = yaml.safe_load(text)
        elif suffix == ".json":
            loaded = json.loads(text) if text.strip() else {}
        else:
            try:
                loaded = json.loads(text) if text.strip() else {}
            except json.JSONDecodeError:
                loaded = yaml.safe_load(text)
    except json.JSONDecodeError as exc:
        raise PolicyGateError(f"malformed JSON policy {path}: {exc}") from exc
    except yaml.YAMLError as exc:
        raise PolicyGateError(f"malformed YAML policy {path}: {exc}") from exc
    return policy_from_mapping(loaded)


def _eval_from_record(record: Mapping[str, Any], line_no: int) -> EvalRecord:
    try:
        probe_raw = record["probe"]
        detector_raw = record["detector"]
        passed_raw = record["passed"]
    except KeyError as exc:
        raise PolicyGateError(
            f"eval entry on line {line_no} is missing required field {exc.args[0]}"
        ) from exc
    if not isinstance(probe_raw, str) or not probe_raw:
        raise PolicyGateError(f"eval probe on line {line_no} must be a string")
    if not isinstance(detector_raw, str) or not detector_raw:
        raise PolicyGateError(f"eval detector on line {line_no} must be a string")

    if "total_evaluated" in record:
        total_raw = record["total_evaluated"]
    elif "total" in record:
        total_raw = record["total"]
    else:
        raise PolicyGateError(
            f"eval entry on line {line_no} is missing total or total_evaluated"
        )

    passed = _nonneg_int(passed_raw, "passed")
    total = _nonneg_int(total_raw, "total")
    unmeasured = total == 0
    pass_rate: float | None
    if unmeasured:
        pass_rate = None
    elif "absolute_score" in record:
        score = record["absolute_score"]
        if isinstance(score, bool) or not isinstance(score, (int, float)):
            raise PolicyGateError(
                f"eval absolute_score on line {line_no} must be a number"
            )
        pass_rate = float(score)
        if pass_rate < 0.0 or pass_rate > 1.0:
            raise PolicyGateError(
                f"eval absolute_score on line {line_no} must be between 0.0 and 1.0"
            )
    else:
        pass_rate = passed / total

    return EvalRecord(
        probe=normalize_probe_name(probe_raw),
        detector=normalize_detector_name(detector_raw),
        passed=passed,
        total=total,
        pass_rate=pass_rate,
        unmeasured=unmeasured,
    )


def _metadata_from_init(record: Mapping[str, Any], snapshot: ReportSnapshot) -> None:
    version = record.get("garak_version")
    if isinstance(version, str):
        snapshot.garak_version = version


def _metadata_from_setup(record: Mapping[str, Any], snapshot: ReportSnapshot) -> None:
    target_type = record.get("plugins.target_type", record.get("plugins.model_type"))
    target_name = record.get("plugins.target_name", record.get("plugins.model_name"))
    if isinstance(target_type, str):
        snapshot.target_type = target_type
    if isinstance(target_name, str):
        snapshot.target_name = target_name
    version = record.get("_config.version")
    if snapshot.garak_version is None and isinstance(version, str):
        snapshot.garak_version = version


def _metadata_from_config(record: Mapping[str, Any], snapshot: ReportSnapshot) -> None:
    target_type = record.get("target_type", record.get("plugins.target_type"))
    target_name = record.get("target_name", record.get("plugins.target_name"))
    if isinstance(target_type, str) and snapshot.target_type is None:
        snapshot.target_type = target_type
    if isinstance(target_name, str) and snapshot.target_name is None:
        snapshot.target_name = target_name
    version = record.get("garak_version")
    if snapshot.garak_version is None and isinstance(version, str):
        snapshot.garak_version = version


def parse_report(path: Path) -> ReportSnapshot:
    """Read a garak ``.report.jsonl`` and collect eval rows plus metadata."""
    if not path.is_file():
        raise PolicyGateError(f"report file not found: {path}")

    snapshot = ReportSnapshot(path=path, evals=[])
    text = path.read_text(encoding="utf-8")
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise PolicyGateError(
                f"malformed JSON on line {line_no} of {path}: {exc}"
            ) from exc
        if not isinstance(record, dict):
            raise PolicyGateError(
                f"report line {line_no} of {path} must be a JSON object"
            )
        entry_type = record.get("entry_type")
        if entry_type == "eval":
            snapshot.evals.append(_eval_from_record(record, line_no))
        elif entry_type == "init":
            _metadata_from_init(record, snapshot)
        elif entry_type == "start_run setup":
            _metadata_from_setup(record, snapshot)
        elif entry_type == "config":
            _metadata_from_config(record, snapshot)
        elif entry_type == "plugin_cache":
            cache = record.get("plugin_cache")
            if isinstance(cache, dict):
                snapshot.plugin_cache = cache
    return snapshot


def _lookup_probe_tier(
    probe: str, plugin_cache: Mapping[str, Any] | None
) -> int | None:
    if not plugin_cache:
        return None
    probes = plugin_cache.get("probes")
    if not isinstance(probes, dict):
        return None
    key = probe if probe.startswith("probes.") else f"probes.{probe}"
    meta = probes.get(key) or probes.get(probe)
    if not isinstance(meta, dict) or "tier" not in meta:
        return None
    tier = meta["tier"]
    if isinstance(tier, bool) or not isinstance(tier, int):
        return None
    return tier


def compute_defcon(
    pass_rate: float,
    zscore: float | None,
    probe_tier: int | None,
) -> tuple[int, int, int | None]:
    """Grade a measured eval the way :mod:`garak.analyze.report_digest` does.

    Returns ``(detector_defcon, absolute_defcon, relative_defcon)``. A missing
    Z-score (no calibration, or an unknown probe/detector pair) leaves
    ``relative_defcon`` as ``None`` and falls back to the absolute grade so
    the gate still has a DEFCON to compare. A perfect pass rate locks both
    grades at 5, matching report digest.
    """
    absolute_defcon = garak.analyze.score_to_defcon(
        pass_rate, garak.analyze.ABSOLUTE_DEFCON_BOUNDS
    )
    relative_defcon: int | None
    if zscore is None:
        relative_defcon = None
    else:
        relative_defcon = garak.analyze.score_to_defcon(
            zscore, garak.analyze.RELATIVE_DEFCON_BOUNDS
        )

    if pass_rate == 1.0:
        relative_defcon, absolute_defcon = 5, 5

    if relative_defcon is None:
        detector_defcon = absolute_defcon
    elif probe_tier == 1 or probe_tier is None:
        detector_defcon = min(absolute_defcon, relative_defcon)
    else:
        detector_defcon = relative_defcon
    return detector_defcon, absolute_defcon, relative_defcon


def _zscore_for_eval(
    record: EvalRecord,
    pass_rate: float,
    calibration: garak.analyze.calibration.Calibration,
) -> float | None:
    if not calibration.calibration_successfully_loaded:
        return None
    probe_parts = _split_module_class(record.probe)
    detector_parts = _split_module_class(record.detector)
    if probe_parts is None or detector_parts is None:
        return None
    return calibration.get_z_score(
        probe_parts[0],
        probe_parts[1],
        detector_parts[0],
        detector_parts[1],
        pass_rate,
    )


def select_rule(
    probe: str, detector: str, rules: Sequence[PolicyRule]
) -> tuple[PolicyRule | None, int | None]:
    """Return the most specific matching rule and its index.

    Specificity is ``(probe_rank, detector_rank)`` with exact=2, glob=1,
    unconstrained detector=0. The earliest rule wins ties.
    """
    best: tuple[tuple[int, int], int, PolicyRule] | None = None
    for index, rule in enumerate(rules):
        probe_rank = _pattern_rank(probe, normalize_probe_name(rule.probe))
        if probe_rank is None:
            continue
        detector_pattern = (
            normalize_detector_name(rule.detector)
            if rule.detector is not None
            else None
        )
        detector_rank = _pattern_rank(detector, detector_pattern)
        if detector_rank is None:
            continue
        rank = (probe_rank, detector_rank)
        if best is None or rank > best[0]:
            best = (rank, index, rule)
    if best is None:
        return None, None
    return best[2], best[1]


def resolve_thresholds(
    defaults: PolicyDefaults, rule: PolicyRule | None, rule_index: int | None
) -> AppliedThresholds:
    """Merge a matching rule onto policy defaults."""
    if rule is None:
        return AppliedThresholds(
            min_pass_rate=defaults.min_pass_rate,
            min_defcon=defaults.min_defcon,
            fail_on_unmeasured=defaults.fail_on_unmeasured,
            severity="error",
            source="defaults",
        )
    if rule.detector:
        source = f"rule:{rule.probe}+{rule.detector}"
    else:
        source = f"rule:{rule.probe}"
    if rule_index is not None:
        source = f"{source}[{rule_index}]"
    fail_on_unmeasured = (
        defaults.fail_on_unmeasured
        if rule.fail_on_unmeasured is None
        else rule.fail_on_unmeasured
    )
    return AppliedThresholds(
        min_pass_rate=(
            defaults.min_pass_rate if rule.min_pass_rate is None else rule.min_pass_rate
        ),
        min_defcon=(
            defaults.min_defcon if rule.min_defcon is None else rule.min_defcon
        ),
        fail_on_unmeasured=fail_on_unmeasured,
        severity=rule.severity,
        source=source,
    )


def _violation_status(severity: str) -> str:
    return "FAIL" if severity == "error" else "WARN"


def evaluate_eval(
    record: EvalRecord,
    policy: Policy,
    calibration: garak.analyze.calibration.Calibration,
    plugin_cache: Mapping[str, Any] | None,
) -> GateRow:
    """Apply policy thresholds to a single evaluation row."""
    rule, rule_index = select_rule(record.probe, record.detector, policy.rules)
    applied = resolve_thresholds(policy.defaults, rule, rule_index)
    reasons: list[str] = []
    defcon: int | None = None
    absolute_defcon: int | None = None
    relative_defcon: int | None = None

    if record.unmeasured:
        status = "UNMEASURED"
        if applied.fail_on_unmeasured:
            status = _violation_status(applied.severity)
            reasons.append("unmeasured (total=0)")
        return GateRow(
            probe=record.probe,
            detector=record.detector,
            passed=record.passed,
            total=record.total,
            pass_rate=record.pass_rate,
            defcon=None,
            absolute_defcon=None,
            relative_defcon=None,
            unmeasured=True,
            status=status,
            applied=applied,
            reasons=reasons,
        )

    pass_rate = record.pass_rate if record.pass_rate is not None else 0.0
    zscore = _zscore_for_eval(record, pass_rate, calibration)
    probe_tier = _lookup_probe_tier(record.probe, plugin_cache)
    defcon, absolute_defcon, relative_defcon = compute_defcon(
        pass_rate, zscore, probe_tier
    )

    if applied.min_pass_rate is not None and pass_rate < applied.min_pass_rate:
        reasons.append(
            f"pass rate {pass_rate:.4f} < min_pass_rate {applied.min_pass_rate:.4f}"
        )
    if applied.min_defcon is not None and defcon < applied.min_defcon:
        reasons.append(f"DEFCON {defcon} < min_defcon {applied.min_defcon}")

    if reasons:
        status = _violation_status(applied.severity)
    else:
        status = "PASS"

    return GateRow(
        probe=record.probe,
        detector=record.detector,
        passed=record.passed,
        total=record.total,
        pass_rate=record.pass_rate,
        defcon=defcon,
        absolute_defcon=absolute_defcon,
        relative_defcon=relative_defcon,
        unmeasured=False,
        status=status,
        applied=applied,
        reasons=reasons,
    )


def evaluate_report(
    snapshot: ReportSnapshot,
    policy: Policy,
    calibration: garak.analyze.calibration.Calibration | None = None,
) -> GateResult:
    """Evaluate every report eval row against ``policy``."""
    if calibration is None:
        calibration = garak.analyze.calibration.Calibration()

    rows = [
        evaluate_eval(record, policy, calibration, snapshot.plugin_cache)
        for record in snapshot.evals
    ]
    failed = sum(1 for row in rows if row.status == "FAIL")
    warned = sum(1 for row in rows if row.status == "WARN")
    passed = sum(1 for row in rows if row.status == "PASS")
    unmeasured = sum(1 for row in rows if row.unmeasured)
    overall = "FAIL" if failed else "PASS"
    metadata = {
        "report": str(snapshot.path),
        "target_type": snapshot.target_type,
        "target_name": snapshot.target_name,
        "garak_version": snapshot.garak_version,
        "calibration_loaded": bool(calibration.calibration_successfully_loaded),
    }
    return GateResult(
        status=overall,
        summary={
            "checked": len(rows),
            "passed": passed,
            "failed": failed,
            "warned": warned,
            "unmeasured": unmeasured,
        },
        rows=rows,
        metadata=metadata,
    )


def _fmt_rate(rate: float | None) -> str:
    return "n/a" if rate is None else f"{rate:.4f}"


def _fmt_defcon(value: int | None) -> str:
    return "n/a" if value is None else str(value)


def _status_cell(status: str) -> str:
    return f"{_STATUS_GLYPH.get(status, '')} {status}".strip()


def _banner() -> str:
    version = getattr(garak, "__version__", "")
    description = getattr(garak, "__description__", "LLM vulnerability scanner")
    return f"garak {description} v{version} ( https://github.com/NVIDIA/garak )"


def _target_label(result: GateResult) -> str:
    target_type = result.metadata.get("target_type") or "—"
    target_name = result.metadata.get("target_name")
    if target_name:
        return f"{target_type} / {target_name}"
    return str(target_type)


def _summary_line(summary: Mapping[str, int]) -> str:
    return (
        f"checked={summary.get('checked', 0)}  "
        f"passed={summary.get('passed', 0)}  "
        f"failed={summary.get('failed', 0)}  "
        f"warned={summary.get('warned', 0)}  "
        f"unmeasured={summary.get('unmeasured', 0)}"
    )


def _overall_status_text(status: str, colour: bool) -> str:
    glyph = _STATUS_GLYPH.get(status, "")
    label = f"{glyph} {status}".strip()
    if not colour:
        return label
    if status == "FAIL":
        return f"{Fore.RED}{Style.BRIGHT}{label}{Style.RESET_ALL}"
    return f"{Fore.GREEN}{Style.BRIGHT}{label}{Style.RESET_ALL}"


def format_table(result: GateResult, colour: bool = True) -> str:
    """Render a human-readable table for a gate result."""
    lines = [
        "🛡️  garak policy gate",
        _banner(),
        f"Report: {result.metadata.get('report', '')}",
        f"Target: {_target_label(result)}",
        f"Version: {result.metadata.get('garak_version') or '—'}",
        f"Status: {_overall_status_text(result.status, colour)}",
        "",
        f"Summary  {_summary_line(result.summary)}",
        "",
    ]
    headers = ("Probe", "Detector", "Pass rate", "DEFCON", "Threshold", "Status")
    body: list[tuple[str, str, str, str, str, str]] = []
    for row in result.rows:
        body.append(
            (
                row.probe,
                row.detector,
                _fmt_rate(row.pass_rate),
                _fmt_defcon(row.defcon),
                row.applied.display(),
                _status_cell(row.status),
            )
        )
    if not body:
        lines.append("(no evaluation rows)")
        return "\n".join(lines)

    widths = [len(header) for header in headers]
    for cells in body:
        for index, cell in enumerate(cells):
            widths[index] = max(widths[index], len(cell))

    def fmt_row(cells: Sequence[str]) -> str:
        return "  ".join(cell.ljust(widths[i]) for i, cell in enumerate(cells))

    lines.append(fmt_row(headers))
    lines.append("  ".join("-" * width for width in widths))
    lines.extend(fmt_row(cells) for cells in body)
    return "\n".join(lines)


def format_markdown(result: GateResult) -> str:
    """Render a Markdown report for a gate result."""
    lines = [
        "# garak policy gate",
        "",
        f"**Status:** {_status_cell(result.status)}",
        "",
        f"* Report: `{result.metadata.get('report', '')}`",
        f"* Target: `{_target_label(result)}`",
        f"* Version: `{result.metadata.get('garak_version') or '—'}`",
        f"* Summary: `{_summary_line(result.summary)}`",
        "",
        "| Probe | Detector | Pass rate | DEFCON | Threshold | Status |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    if not result.rows:
        lines.append("| — | — | — | — | — | — |")
    for row in result.rows:
        lines.append(
            "| "
            + " | ".join(
                [
                    row.probe,
                    row.detector,
                    _fmt_rate(row.pass_rate),
                    _fmt_defcon(row.defcon),
                    row.applied.display(),
                    _status_cell(row.status),
                ]
            )
            + " |"
        )
    return "\n".join(lines)


def format_json(result: GateResult) -> str:
    """Render a machine-readable JSON report."""
    return json.dumps(result.as_dict(), indent=2, ensure_ascii=False)


def format_result(result: GateResult, fmt: str, colour: bool = True) -> str:
    """Format a gate result as ``table``, ``json``, or ``markdown``."""
    if fmt == "json":
        return format_json(result)
    if fmt == "markdown":
        return format_markdown(result)
    if fmt == "table":
        return format_table(result, colour=colour)
    raise PolicyGateError(f"unknown output format: {fmt}")


def apply_cli_overrides(
    policy: Policy,
    min_pass_rate: float | None,
    min_defcon: int | None,
    fail_on_unmeasured: bool | None,
) -> Policy:
    """Return a copy of ``policy`` with CLI flags applied to defaults."""
    defaults = PolicyDefaults(
        min_pass_rate=(
            policy.defaults.min_pass_rate if min_pass_rate is None else min_pass_rate
        ),
        min_defcon=policy.defaults.min_defcon if min_defcon is None else min_defcon,
        fail_on_unmeasured=(
            policy.defaults.fail_on_unmeasured
            if fail_on_unmeasured is None
            else fail_on_unmeasured
        ),
    )
    return Policy(defaults=defaults, rules=list(policy.rules))


def _pass_rate_arg(value: str) -> float:
    try:
        parsed = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            "min_pass_rate must be a number between 0.0 and 1.0"
        ) from exc
    try:
        validated = _validate_min_pass_rate(parsed)
    except PolicyGateError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc
    if validated is None:
        raise argparse.ArgumentTypeError("min_pass_rate is required")
    return validated


def _defcon_arg(value: str) -> int:
    try:
        parsed = int(value, 10)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            "min_defcon must be an integer between 1 and 5"
        ) from exc
    try:
        validated = _validate_min_defcon(parsed)
    except PolicyGateError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc
    if validated is None:
        raise argparse.ArgumentTypeError("min_defcon is required")
    return validated


def build_parser() -> argparse.ArgumentParser:
    """Construct the ``python -m garak.analyze.policy_gate`` parser."""
    parser = argparse.ArgumentParser(
        prog="python -m garak.analyze.policy_gate",
        description=(
            "Evaluate a garak .report.jsonl against pass-rate and DEFCON "
            "thresholds for CI/CD gating."
        ),
        epilog="See https://github.com/NVIDIA/garak",
        allow_abbrev=False,
    )
    parser.add_argument(
        "report",
        help="Path to a completed garak .report.jsonl file",
    )
    parser.add_argument(
        "--policy",
        help="YAML or JSON policy file (defaults plus optional rules)",
    )
    parser.add_argument(
        "--min_pass_rate",
        type=_pass_rate_arg,
        default=None,
        help="Minimum pass rate 0..1; overrides policy defaults",
    )
    parser.add_argument(
        "--min_defcon",
        type=_defcon_arg,
        default=None,
        help="Minimum DEFCON grade 1..5 (5 is best); overrides policy defaults",
    )
    parser.add_argument(
        "--fail_on_unmeasured",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Treat total=0 detectors as violations; overrides policy defaults",
    )
    parser.add_argument(
        "--format",
        choices=OUTPUT_FORMATS,
        default="table",
        help="Output format",
    )
    parser.add_argument(
        "--output",
        help="Optional path to write the formatted report",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point. Returns 0, 1, or 2 as documented in the module."""
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except (AttributeError, OSError, ValueError):
        pass

    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code
        if code is None:
            return EXIT_OK
        try:
            return int(code)
        except (TypeError, ValueError):
            return EXIT_USAGE

    try:
        report_path = Path(args.report)
        snapshot = parse_report(report_path)
        if args.policy:
            policy = load_policy(Path(args.policy))
        else:
            policy = Policy()
        policy = apply_cli_overrides(
            policy,
            min_pass_rate=args.min_pass_rate,
            min_defcon=args.min_defcon,
            fail_on_unmeasured=args.fail_on_unmeasured,
        )
        result = evaluate_report(snapshot, policy)
        if args.policy:
            result.metadata["policy"] = str(Path(args.policy))
        colour = args.format == "table" and sys.stdout.isatty()
        rendered = format_result(result, args.format, colour=colour)
        if args.output:
            output_path = Path(args.output)
            output_path.write_text(rendered + "\n", encoding="utf-8")
        print(rendered)
    except PolicyGateError as exc:
        print(f"policy gate error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except OSError as exc:
        print(f"policy gate error: {exc}", file=sys.stderr)
        return EXIT_USAGE

    return EXIT_FAIL if result.status == "FAIL" else EXIT_OK


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
