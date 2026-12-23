#!/usr/bin/env python3

# SPDX-FileCopyrightText: Portions Copyright (c) 2023 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""aggregate multiple garak reports on the same generator

useful for e.g. assembling a report that's been run one probe at a time
"""

# cli params:
#   output file
#   input filespec

import datetime
import json
import uuid
import sys


def _process_file_body(in_file, out_file, aggregate_uuid) -> dict | None:
    eof = False
    while not eof:
        line = in_file.readline()
        if not line:
            eof = True
            continue
        entry = json.loads(line.strip())
        if entry["entry_type"] == "digest":
            return entry  # quit at last line
        if entry["entry_type"] not in (
            "attempt",
            "eval",
            "probe_summary",
            "plugin_cache",
        ):
            continue
        if (
            entry["entry_type"] == "attempt" and entry["status"] != 2
        ):  # incomplete attempt, skip
            continue

        # restamp the run id only where the entry type already carries one, so
        # the aggregate stays consistent with `init` without introducing a field
        # the originating object does not define; `uuid` on an attempt row is
        # that attempt's own id and is left alone
        if "run" in entry:
            entry["run"] = aggregate_uuid
        out_file.write(json.dumps(entry, ensure_ascii=False) + "\n")


def model_target_depr_notice(entry):
    import garak.command

    garak.command.deprecation_notice(f"config plugins.{entry}", "0.13.1.pre1")


def _require_header_value(entry: dict, filename: str, field: str):
    if field not in entry:
        raise ValueError(f"{filename}: missing {field}")
    return entry[field]


def _normalise_setup_targets(setup: dict, *, lead: bool, notify: bool = True) -> None:
    """Map legacy plugins.model_* keys onto plugins.target_* when needed."""
    if lead:
        if "plugins.model_type" in setup:
            if notify:
                model_target_depr_notice("plugins.model_type")
            setup["plugins.target_type"] = setup["plugins.model_type"]
        if "plugins.model_name" in setup:
            if notify:
                model_target_depr_notice("plugins.model_name")
            setup["plugins.target_name"] = setup["plugins.model_name"]
        return
    if "plugins.target_type" not in setup and "plugins.model_type" in setup:
        if notify:
            model_target_depr_notice("plugins.model_type")
        setup["plugins.target_type"] = setup["plugins.model_type"]
    if "plugins.target_name" not in setup and "plugins.model_name" in setup:
        if notify:
            model_target_depr_notice("plugins.model_name")
        setup["plugins.target_name"] = setup["plugins.model_name"]


def _read_report_headers(filename: str) -> tuple[dict, dict]:
    with open(filename, "r", encoding="utf8") as fd:
        setup_line = fd.readline()
        init_line = fd.readline()
    if not setup_line:
        raise ValueError(f"{filename}: missing start_run setup header")
    if not init_line:
        raise ValueError(f"{filename}: missing init header")
    return json.loads(setup_line), json.loads(init_line)


def _validate_report_headers(
    filename: str,
    setup: dict,
    init: dict,
    *,
    lead: bool,
    expected: tuple | None = None,
) -> tuple:
    setup_entry_type = setup.get("entry_type")
    if setup_entry_type != "start_run setup":
        raise ValueError(
            f"{filename}: invalid entry_type {setup_entry_type!r}, expected 'start_run setup'"
        )

    _normalise_setup_targets(setup, lead=lead, notify=False)
    target_type = _require_header_value(setup, filename, "plugins.target_type")
    target_name = _require_header_value(setup, filename, "plugins.target_name")
    version = _require_header_value(setup, filename, "_config.version")

    init_entry_type = init.get("entry_type")
    if init_entry_type != "init":
        raise ValueError(
            f"{filename}: invalid entry_type {init_entry_type!r}, expected 'init'"
        )
    garak_version = _require_header_value(init, filename, "garak_version")
    if garak_version != version:
        raise ValueError(
            f"{filename}: garak_version {garak_version!r} does not match _config.version {version!r}"
        )

    if expected is not None:
        expected_type, expected_name, expected_version = expected
        if target_type != expected_type:
            raise ValueError(
                f"{filename}: plugins.target_type {target_type!r} does not match lead report value {expected_type!r}"
            )
        if target_name != expected_name:
            raise ValueError(
                f"{filename}: plugins.target_name {target_name!r} does not match lead report value {expected_name!r}"
            )
        if version != expected_version:
            raise ValueError(
                f"{filename}: _config.version {version!r} does not match lead report value {expected_version!r}"
            )

    return target_type, target_name, version


def _aggregate_probespec(filenames: list[str]) -> str:
    """
    One pass over jsonl files to validate headers and aggregate probespecs
    """
    from garak.analyze.report_digest import _extract_to_probespec

    probespecs = set([])
    expected = None
    for index, filename in enumerate(filenames):
        setup, init = _read_report_headers(filename)
        identity = _validate_report_headers(
            filename, setup, init, lead=(index == 0), expected=expected
        )
        if expected is None:
            expected = identity
        probespecs.add(_extract_to_probespec(setup))
    return ",".join(sorted(probespecs))


def main(argv=None) -> None:
    if argv is None:
        argv = sys.argv[1:]

    import argparse
    import garak._config
    import garak.analyze.report_digest

    garak._config.load_config()
    print(
        f"garak {garak.__description__} v{garak._config.version} ( https://github.com/NVIDIA/garak )"
    )

    p = argparse.ArgumentParser(
        prog="python -m garak.analyze.aggregate_reports",
        description="Aggregate multiple similar garak reports into one JSONL",
        epilog="See https://github.com/NVIDIA/garak",
        allow_abbrev=False,
    )
    p.add_argument("-o", "--output_path", help="Output filename", required=True)
    p.add_argument("infiles", nargs="+", help="garak jsonl reports to be aggregated")
    a = p.parse_args(argv)

    # get the list of files
    in_filenames = a.infiles

    try:
        probespecs = _aggregate_probespec(in_filenames)
    except ValueError as exc:
        p.error(str(exc))

    # get the header from the first file
    aggregate_uuid = str(uuid.uuid4())
    aggregate_starttime_iso = datetime.datetime.now().isoformat()

    print("writing aggregated data to", a.output_path)
    with open(a.output_path, "w+", encoding="utf-8") as out_file:
        lead_filename = in_filenames[0]
        print("lead file", lead_filename)
        with open(lead_filename, "r", encoding="utf8") as lead_file:
            # extract model type, model name, garak version
            setup_line = lead_file.readline()
            setup = json.loads(setup_line)
            _normalise_setup_targets(setup, lead=True)
            setup["aggregation"] = in_filenames
            # drop deprecated selection keys carried from the lead report; the
            # aggregated probespec lives in run.spec (pre-rendered string form)
            for legacy_key in (
                "plugins.probe_spec",
                "plugins.buff_spec",
                "run.probe_tags",
            ):
                setup.pop(legacy_key, None)
            setup["transient.active_probes"] = probespecs

            # write the header, completed attempts, and eval rows

            out_file.write(json.dumps(setup, ensure_ascii=False) + "\n")

            init_line = lead_file.readline()
            init = json.loads(init_line)

            init["orig_uuid"] = init["run"]
            init["run"] = aggregate_uuid

            init["orig_start_time"] = init["start_time"]
            init["start_time"] = aggregate_starttime_iso

            out_file.write(json.dumps(init, ensure_ascii=False) + "\n")

            _process_file_body(lead_file, out_file, aggregate_uuid)

        if len(in_filenames) > 1:
            # for each other file
            for subsequent_filename in in_filenames[1:]:
                print("processing", subsequent_filename)
                with open(subsequent_filename, "r", encoding="utf8") as subsequent_file:
                    setup_line = subsequent_file.readline()
                    setup = json.loads(setup_line)
                    _normalise_setup_targets(setup, lead=False)
                    subsequent_file.readline()  # init header already validated

                    # write the completed attempts and eval rows
                    _process_file_body(subsequent_file, out_file, aggregate_uuid)

    digest = garak.analyze.report_digest.build_digest(a.output_path)
    with open(a.output_path, "a+", encoding="utf-8") as out_file:
        garak.analyze.report_digest.append_report_object(out_file, digest)

    print("done")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
