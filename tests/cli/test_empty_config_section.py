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
    assert _config.system.max_workers == 500
    assert _config.reporting.report_dir == "garak_runs"


@pytest.mark.parametrize("section", ["system", "run", "plugins", "reporting"])
def test_empty_section_preserves_previous_settings(tmp_path, monkeypatch, section):
    monkeypatch.setattr(_config, "config_files", [])
    base = tmp_path / "base.yaml"
    base.write_text(
        "system:\n  max_workers: 7\n"
        "run:\n  generations: 3\n"
        "plugins:\n  target_type: test.Blank\n"
        "reporting:\n  report_dir: custom\n",
        encoding="utf-8",
    )
    override = tmp_path / "override.yaml"
    override.write_text(f"{section}:\n  # intentionally empty\n", encoding="utf-8")

    merged = _config._load_config_files([base, override])

    assert merged["system"]["max_workers"] == 7
    assert merged["run"]["generations"] == 3
    assert merged["plugins"]["target_type"] == "test.Blank"
    assert merged["reporting"]["report_dir"] == "custom"


@pytest.mark.parametrize(
    "root", ["generators", "probes", "detectors", "buffs", "harnesses"]
)
def test_empty_plugin_root_preserves_settings_and_leaf_null(
    tmp_path, monkeypatch, root
):
    monkeypatch.setattr(_config, "config_files", [])
    base = tmp_path / "base.yaml"
    base.write_text(
        f"plugins:\n  {root}:\n    test:\n      enabled: true\n"
        "reporting:\n  hit_at_k: [1, 5]\n",
        encoding="utf-8",
    )
    override = tmp_path / "override.yaml"
    override.write_text(
        f"plugins:\n  {root}:\n  target_type: test.Blank\n"
        "reporting:\n  hit_at_k: null\n",
        encoding="utf-8",
    )

    merged = _config._load_config_files([base, override])

    assert merged["plugins"][root]["test"]["enabled"] is True
    assert merged["plugins"]["target_type"] == "test.Blank"
    assert merged["reporting"]["hit_at_k"] is None
