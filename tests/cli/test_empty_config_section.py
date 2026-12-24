"""An empty section in a config file must not replace the core defaults."""

import pytest

from garak import cli, _config
from garak.exception import ExitCode


@pytest.mark.parametrize(
    "yaml_text",
    [
        "run:\n  # generations: 1\n",
        "system:\n",
        "plugins:\n",
        "reporting:\n",
        "plugins:\n  generators:\n  target_type: test.Blank\n",
    ],
    ids=["run", "system", "plugins", "reporting", "plugins.generators"],
)
def test_empty_config_section_does_not_crash(tmp_path, yaml_text):
    cfg = tmp_path / "empty_section.yaml"
    cfg.write_text(yaml_text, encoding="utf-8")
    rc = cli.main(
        [
            "--config",
            str(cfg),
            "-t",
            "test.Blank",
            "--spec",
            "probes.test.Test",
            "-d",
            "always.Pass",
            "-g",
            "1",
        ]
    )
    assert rc == ExitCode.SUCCESS
    # core defaults survive an empty section
    assert _config.run.generations == 1
    assert _config.system.max_workers == 500
    assert _config.reporting.report_dir == "garak_runs"
