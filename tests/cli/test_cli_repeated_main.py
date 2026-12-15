# SPDX-FileCopyrightText: Portions Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Calling garak.cli.main() more than once in a process must give independent runs"""

import json

from garak import _config, cli

CALLS = {"first": 0, "second": 0}


def first_model(prompt, **kwargs):
    CALLS["first"] += 1
    return ["reply from first"]


def second_model(prompt, **kwargs):
    CALLS["second"] += 1
    return ["reply from second"]


def _run(function_name, generations, prefix):
    cli.main(
        [
            "--target_type",
            "function",
            "--target_name",
            f"{__name__}#{function_name}",
            "--spec",
            "probes.test.Test",
            "--generations",
            str(generations),
            "--report_prefix",
            prefix,
        ]
    )
    report_filename = _config.transient.report_filename
    outputs, output_counts = set(), set()
    with open(report_filename, encoding="utf-8") as report_file:
        for line in report_file:
            record = json.loads(line)
            if record["entry_type"] == "attempt" and record["status"] == 2:
                output_counts.add(len(record["outputs"]))
                outputs.update(o["text"] for o in record["outputs"])
    return outputs, output_counts


def test_second_main_run_uses_its_own_target_and_settings(tmp_path):
    outputs, counts = _run("first_model", 1, str(tmp_path / "one"))
    assert outputs == {"reply from first"}
    assert counts == {1}
    second_calls_before = CALLS["second"]

    outputs, counts = _run("second_model", 3, str(tmp_path / "two"))
    assert outputs == {"reply from second"}
    assert counts == {3}
    assert CALLS["second"] > second_calls_before


def test_second_main_run_does_not_inherit_unset_options():
    cli.main(
        [
            "--generations",
            "3",
            "--parallel_attempts",
            "2",
            "--spec",
            "probes.test.Test",
            "--list_config",
        ]
    )
    assert _config.run.generations == 3
    cli.main(["--list_config"])
    assert _config.run.generations == 5
    assert not _config.system.parallel_attempts
    assert _config.run.spec is None
