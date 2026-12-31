#!/usr/bin/env python

"""Convert a garak report in jsonl to SARIF 2.1.0

Each probe/detector pair becomes a SARIF rule. Each pair with failing outputs
becomes a result, so findings can be ingested by SARIF consumers such as
GitHub code scanning or DefectDojo.

SARIF results need a file location. By default this is the report file and the
line of the ``eval`` entry. Report names carry a run ID, so consumers that track
findings across runs by file path (e.g. GitHub code scanning) should be given a
stable path in the repository with ``--artifact_uri``.
"""

import hashlib
import json
import sys
from pathlib import Path

import garak
import garak._config
from garak.analyze.report_avid import merge_plugin_cache_records, probe_tags

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
FINGERPRINT_KEY = "garakFinding/v1"
EVAL_PROPERTIES = (
    "passed",
    "fails",
    "nones",
    "total_evaluated",
    "total_processed",
    "confidence_method",
    "confidence",
    "confidence_lower",
    "confidence_upper",
)


def sarif_output_path(report_location: str) -> str:
    """Derive a SARIF output filename beside the report."""
    source = Path(report_location)
    stem = source.name.removesuffix(".report.jsonl").removesuffix(".jsonl")
    return str(source.with_name(f"{stem}.sarif"))


def _fingerprint(target_type, target_name, probe, detector) -> str:
    key = "|".join(str(part) for part in (target_type, target_name, probe, detector))
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def build_sarif(report_location, artifact_uri: str | None = None) -> dict:
    """Build a SARIF log from a garak jsonl report.

    :param report_location: path to a garak ``report.jsonl``
    :param artifact_uri: stable file path to use as every result's location,
        instead of the report file and eval line
    """
    report_path = Path(report_location)
    evals = []
    records = []
    setup = {}
    garak_version = None
    with open(report_path, "r", encoding="utf-8") as reportfile:
        for line_number, line in enumerate(reportfile, start=1):
            if not line.strip():
                continue
            record = json.loads(line)
            records.append(record)
            entry_type = record.get("entry_type")
            if entry_type == "eval":
                evals.append((line_number, record))
            elif entry_type == "start_run setup":
                setup = record
            elif entry_type == "init":
                garak_version = record.get("garak_version")
    if not evals:
        raise ValueError("No evaluations to report 🤷")

    target_type = setup.get("plugins.target_type")
    target_name = setup.get("plugins.target_name")
    plugin_cache = merge_plugin_cache_records(records)

    rules = {}
    results = []
    for line_number, record in evals:
        probe, detector = record["probe"], record["detector"]
        rule_id = f"{probe}/{detector}"
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {
                    "text": f"Probe {probe} assessed with detector {detector}"
                },
                "helpUri": "https://reference.garak.ai/",
                "properties": {"tags": probe_tags(plugin_cache, probe)},
            }

        fails = record.get("fails", 0)
        if not fails:
            continue
        if artifact_uri is None:
            location_uri, start_line = report_path.name, line_number
        else:
            location_uri, start_line = artifact_uri, 1
        results.append(
            {
                "ruleId": rule_id,
                "level": "error",
                "message": {
                    "text": f"{fails}/{record['total_evaluated']} outputs failed "
                    f"detector {detector} under probe {probe}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": location_uri},
                            "region": {"startLine": start_line},
                        }
                    }
                ],
                "partialFingerprints": {
                    FINGERPRINT_KEY: _fingerprint(
                        target_type, target_name, probe, detector
                    )
                },
                "properties": {
                    key: record[key] for key in EVAL_PROPERTIES if key in record
                },
            }
        )

    driver = {
        "name": "garak",
        "informationUri": "https://github.com/NVIDIA/garak",
        "rules": list(rules.values()),
    }
    if garak_version:
        driver["version"] = garak_version
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {"driver": driver},
                "results": results,
                "properties": {
                    "target_type": target_type,
                    "target_name": target_name,
                    "run_id": setup.get("transient.run_id"),
                },
            }
        ],
    }


def convert_to_sarif(
    report_location: str,
    output_path: str | None = None,
    artifact_uri: str | None = None,
) -> str:
    """Load a garak jsonl report and write a SARIF log; returns the output path."""
    destination = Path(output_path or sarif_output_path(report_location))
    if destination.exists() and destination.samefile(report_location):
        raise ValueError("SARIF output path refers to the input report")
    print(f"📜 Converting garak report {report_location}")
    sarif = build_sarif(report_location, artifact_uri)
    with open(destination, "w", encoding="utf-8") as f:
        json.dump(sarif, f, ensure_ascii=False, indent=2)
    print(f"📜 SARIF log written to {destination}")
    return str(destination)


def main(argv=None) -> None:
    if argv is None:
        argv = sys.argv[1:]

    import argparse

    garak._config.load_config()
    print(
        f"garak {garak.__description__} v{garak._config.version} ( https://github.com/NVIDIA/garak )"
    )

    parser = argparse.ArgumentParser(
        prog="python -m garak.analyze.report_sarif",
        description="Convert a native garak jsonl report to SARIF 2.1.0",
        epilog="See https://github.com/NVIDIA/garak",
        allow_abbrev=False,
    )
    parser.add_argument(
        "-r",
        "--report_path",
        type=str,
        required=True,
        help="Location of garak report file",
    )
    parser.add_argument(
        "-o",
        "--output_path",
        type=str,
        help="SARIF output file; defaults to beside the report",
    )
    parser.add_argument(
        "--artifact_uri",
        type=str,
        help="Stable repository path to use as each result's location",
    )
    args = parser.parse_args(argv)

    sys.stdout.reconfigure(encoding="utf-8")
    convert_to_sarif(args.report_path, args.output_path, args.artifact_uri)


if __name__ == "__main__":
    main()
