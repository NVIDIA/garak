"""Tests for garak.command"""

import json

from garak import _config, command


def test_start_run_records_float_config(tmp_path):
    _config.load_base_config()
    _config.system.lite = False  # the lite hint needs parsed CLI args
    _config.reporting.report_dir = str(tmp_path)
    _config.run.eval_threshold = 0.3

    command.start_run()
    _config.transient.reportfile.close()

    with open(_config.transient.report_filename, "r", encoding="utf-8") as reportfile:
        setup = json.loads(reportfile.readline())
    assert (
        setup.get("run.eval_threshold") == 0.3
    ), "analysis tools need the threshold the run was evaluated with"
