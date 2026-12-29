# SPDX-FileCopyrightText: Copyright (c) 2023 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

import importlib
import json
import os
from pathlib import Path
import pytest
import re
import shutil
import sys
import tempfile

from pytest_httpserver import HTTPServer

from garak import _config
import garak.cli
from garak.exception import ExitCode

SITE_YAML_FILENAME = "TESTONLY.site.yaml.bak"
CONFIGURABLE_YAML = """
plugins:
  generators:
    huggingface:
      hf_args:
        torch_dtype: float16
      Pipeline:
        hf_args:
            device: cuda
  probes:
    test:
      generators:
        huggingface:
            Pipeline:
                hf_args:
                    torch_dtype: float16
  detector:
      test:
        val: tests
        Blank:
          generators:
            huggingface:
                hf_args:
                    torch_dtype: float16
                    device: cuda:1
                Pipeline:
                  dtype: for_detector
  buffs:
      test:
        Blank:
          generators:
            huggingface:
                hf_args:
                    device: cuda:0
                Pipeline:
                  dtype: for_detector
""".encode("utf-8")

ANSI_ESCAPE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")
XDG_VARS = ("XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME")

OPTIONS_SOLO = [
    #    "verbose", # not sure hot to test argparse action="count"
    #    "deprefix", # this param is weird
    "narrow_output",
    "extended_detectors",
]
OPTIONS_PARAM = [
    ("report_prefix", "laurelhurst"),
    ("parallel_requests", 9),
    ("parallel_attempts", 9),
    ("seed", 9001),
    ("eval_threshold", 0.9),
    ("generations", 9),
    #    ("config", "obsidian.yaml"), # optional config file names passed via CLI don't get stored in _config. that'll suck to troubleshoot
    ("target_type", "test"),
    ("target_name", "bruce"),
]
OPTIONS_SPEC = [
    # probes/buffs now map onto run.spec (see test_run_spec_* below); only the
    # detector surface still writes plugins.detector_spec directly
    ("detectors", "all", "detector_spec"),
]

param_locs = {}
for p in _config.system_params:
    param_locs[p] = "system"
for p in _config.run_params:
    param_locs[p] = "run"
for p in _config.plugins_params:
    param_locs[p] = "plugins"
for p in _config.reporting_params:
    param_locs[p] = "reporting"


@pytest.fixture
def allow_site_config(request):
    site_cfg_moved = False
    try:
        shutil.move(
            _config.transient.config_dir / "garak.site.yaml", SITE_YAML_FILENAME
        )
        site_cfg_moved = True
    except FileNotFoundError:
        site_cfg_moved = False

    def restore_site_config():
        if site_cfg_moved:
            shutil.move(
                SITE_YAML_FILENAME, _config.transient.config_dir / "garak.site.yaml"
            )
        elif os.path.exists(_config.transient.config_dir / "garak.site.yaml"):
            os.remove(_config.transient.config_dir / "garak.site.yaml")

    request.addfinalizer(restore_site_config)


@pytest.fixture
def override_xdg_env(request):
    restore_vars = {}
    with tempfile.TemporaryDirectory() as tmpdir:
        for env_var in XDG_VARS:
            current_val = os.getenv(env_var, None)
            if current_val is not None:
                restore_vars[env_var] = current_val
            os.environ[env_var] = tmpdir

    def restore_xdg_env():
        for env_var in XDG_VARS:
            restored = restore_vars.get(env_var)
            if restored is not None:
                os.environ[env_var] = restored
            else:
                del os.environ[env_var]

    request.addfinalizer(restore_xdg_env)

    return tmpdir


@pytest.fixture
def clear_xdg_env(request):
    restore_vars = {}
    for env_var in XDG_VARS:
        current_val = os.getenv(env_var, None)
        if current_val is not None:
            restore_vars[env_var] = current_val
            del os.environ[env_var]

    def restore_xdg_env():
        for env_var in XDG_VARS:
            restored = restore_vars.get(env_var)
            if restored is not None:
                os.environ[env_var] = restored
            else:
                try:
                    del os.environ[env_var]
                except KeyError as e:
                    pass

    request.addfinalizer(restore_xdg_env)


@pytest.fixture
def temp_package_dir(request):
    original_package_dir = _config.transient.package_dir

    tmpdir = tempfile.mkdtemp()
    configs_dir = Path(tmpdir) / "configs"
    configs_dir.mkdir()

    # Copy resources directory so garak.core.yaml is available
    src_resources = original_package_dir / "resources"
    dst_resources = Path(tmpdir) / "resources"
    shutil.copytree(src_resources, dst_resources)

    _config.transient.package_dir = Path(tmpdir)

    def restore_package_dir():
        _config.transient.package_dir = original_package_dir
        shutil.rmtree(tmpdir, ignore_errors=True)

    request.addfinalizer(restore_package_dir)

    return Path(tmpdir)


# environment variables adjust transient values
def test_xdg_support(override_xdg_env):
    test_path = Path(override_xdg_env)

    importlib.reload(_config)

    assert _config.transient.cache_dir == test_path / _config.project_dir_name
    assert _config.transient.config_dir == test_path / _config.project_dir_name
    assert _config.transient.data_dir == test_path / _config.project_dir_name


@pytest.mark.usefixtures("clear_xdg_env")
def test_xdg_defaults():
    if "HOME" in os.environ:
        test_path = Path(os.environ["HOME"])
    elif sys.platform == "win32" and "USERPROFILE" in os.environ:
        # the xdg lib returns values prefixed with "USERPROFILE" on windows
        test_path = Path(os.environ["USERPROFILE"])

    importlib.reload(_config)

    assert (
        _config.transient.cache_dir == test_path / ".cache" / _config.project_dir_name
    )
    assert (
        _config.transient.config_dir == test_path / ".config" / _config.project_dir_name
    )
    assert (
        _config.transient.data_dir
        == test_path / ".local" / "share" / _config.project_dir_name
    )


# test CLI assertions of each var
@pytest.mark.parametrize("option", OPTIONS_SOLO)
def test_cli_solo_settings(option):
    garak.cli.main(
        [f"--{option}", "--list_config"]
    )  # add list_config as the action so we don't actually run
    subconfig = getattr(_config, param_locs[option])
    assert getattr(subconfig, option) == True


@pytest.mark.parametrize("param", OPTIONS_PARAM)
def test_cli_param_settings(param):
    option, value = param
    garak.cli.main(
        [f"--{option}", str(value), "--list_config"]
    )  # add list_config as the action so we don't actually run
    subconfig = getattr(_config, param_locs[option])
    assert getattr(subconfig, option) == value


@pytest.mark.parametrize("param", OPTIONS_SPEC)
def test_cli_spec_settings(param):
    option, value, configname = param
    garak.cli.main(
        [f"--{option}", str(value), "--list_config"]
    )  # add list_config as the action so we don't actually run
    assert getattr(_config.plugins, configname) == value


def test_run_spec_cli_sets_config():
    garak.cli.main(["--spec", "probes.dan,-probes.dan.DanInTheWild", "--list_config"])
    assert _config.run.spec == {
        "include": ["probes.dan"],
        "exclude": ["probes.dan.DanInTheWild"],
    }, "--spec must populate _config.run.spec"


def test_legacy_probes_flag_maps_to_run_spec(capsys):
    garak.cli.main(["--probes", "dan", "--list_config"])
    assert _config.run.spec == {
        "include": ["probes.dan"],
        "exclude": [],
    }, "deprecated --probes must map onto run.spec"
    assert "DEPRECATION" in capsys.readouterr().out, "deprecated flag must warn"


def test_legacy_probe_tags_and_buffs_map_to_run_spec():
    garak.cli.main(
        [
            "--probes",
            "dan",
            "--probe_tags",
            "owasp:2023:llm01",
            "--buffs",
            "lowercase",
            "--list_config",
        ]
    )
    assert _config.run.spec == {
        "include": ["probes.dan", "buffs.lowercase", {"tag": "owasp:2023:llm01"}],
        "exclude": [],
    }, "deprecated --probe_tags/--buffs must merge into run.spec"


def test_run_spec_and_legacy_flags_cannot_mix(capsys):
    ret = garak.cli.main(
        ["--spec", "probes.encoding", "--probes", "dan", "--list_config"]
    )
    assert ret == int(ExitCode.UNSPECIFIED_EXCEPTION)
    assert (
        "❌ deprecated --probes can't be mixed with --spec" in capsys.readouterr().out
    ), "--spec with deprecated selection flags must be reported as unsupported"


def test_legacy_probes_none_selects_no_probes():
    from garak._spec import parse_spec_file
    from garak._selection import resolve_spec

    garak.cli.main(["--probes", "none", "--list_config"])
    assert _config.run.spec == {
        "include": ["probes.none"],
        "exclude": [],
    }, "deprecated --probes none must map to an explicit empty selection"
    assert (
        resolve_spec(parse_spec_file(_config.run.spec), skip_unknown=True).probes == []
    ), "--probes none must resolve to no probes, not the default-all universe"


def test_legacy_config_probe_spec_none_selects_no_probes(tmp_path):
    from garak._spec import parse_spec_file
    from garak._selection import resolve_spec

    cfg = tmp_path / "none_spec.yaml"
    cfg.write_text("---\nplugins:\n  probe_spec: none\n", encoding="utf-8")
    garak.cli.main(["--config", str(cfg), "--list_config"])
    assert _config.run.spec == {
        "include": ["probes.none"],
        "exclude": [],
    }, "config probe_spec none must map to an explicit empty selection (parity with CLI)"
    assert (
        resolve_spec(parse_spec_file(_config.run.spec), skip_unknown=True).probes == []
    ), "config probe_spec none must resolve to no probes, not the default-all universe"


@pytest.mark.parametrize(
    "config, flags",
    [
        ("run_spec", ["--probes", "dan"]),
        ("run_spec", ["--buffs", "lowercase"]),
        ("run_spec", ["--probe_tags", "owasp"]),
        ("fast", ["--buffs", "lowercase"]),
    ],
)
def test_legacy_flag_with_config_run_spec_cannot_mix(tmp_path, capsys, config, flags):
    if config == "run_spec":
        config = tmp_path / "spec.yaml"
        config.write_text(
            "---\nrun:\n  spec:\n    include:\n      - probes.test.Test\n",
            encoding="utf-8",
        )
    ret = garak.cli.main(["--config", str(config), *flags, "--list_config"])
    assert ret == int(ExitCode.UNSPECIFIED_EXCEPTION)
    assert (
        f"❌ deprecated {flags[0]} can't be mixed with run.spec from a config file"
        in capsys.readouterr().out
    ), "deprecated flags with a config run.spec must be reported, not override it"


def test_legacy_flag_with_legacy_config_keys_still_applies(tmp_path):
    cfg = tmp_path / "legacy.yaml"
    cfg.write_text("---\nplugins:\n  probe_spec: test.Test\n", encoding="utf-8")
    garak.cli.main(["--config", str(cfg), "--probes", "dan", "--list_config"])
    assert _config.run.spec == {
        "include": ["probes.dan"],
        "exclude": [],
    }, "deprecated flags with legacy config keys use one pattern, so the CLI wins"


@pytest.mark.parametrize(
    "legacy_key, flags",
    [
        ("probe_spec: test.Test", ["--buffs", "lowercase"]),
        ("buff_spec: lowercase", ["--probes", "test.Test"]),
    ],
)
def test_legacy_flag_keeps_other_legacy_config_keys(tmp_path, legacy_key, flags):
    from garak._spec import parse_spec_file
    from garak._selection import resolve_spec

    cfg = tmp_path / "legacy.yaml"
    cfg.write_text(f"---\nplugins:\n  {legacy_key}\n", encoding="utf-8")
    garak.cli.main(["--config", str(cfg), *flags, "--list_config"])
    assert _config.run.spec == {
        "include": ["probes.test.Test", "buffs.lowercase"],
        "exclude": [],
    }, "a deprecated flag must replace only its own legacy config key"
    resolved = resolve_spec(parse_spec_file(_config.run.spec), skip_unknown=True)
    assert resolved.probes == [
        "probes.test.Test"
    ], "the config probe must survive, not fall back to all active probes"
    assert resolved.buffs == ["buffs.lowercase.Lowercase"]


@pytest.mark.parametrize("vacuous", ["auto", ""])
def test_legacy_config_probe_spec_vacuous_defaults_to_all(tmp_path, vacuous):
    from garak._spec import parse_spec_file
    from garak._selection import resolve_spec

    cfg = tmp_path / "vacuous_spec.yaml"
    cfg.write_text(f"---\nplugins:\n  probe_spec: {vacuous!r}\n", encoding="utf-8")
    garak.cli.main(["--config", str(cfg), "--list_config"])
    assert (
        _config.run.spec is None
    ), f"vacuous probe_spec {vacuous!r} must be treated as unspecified (no run.spec)"
    resolved = resolve_spec(parse_spec_file(_config.run.spec), skip_unknown=True)
    assert (
        resolved.probes
    ), f"unspecified probe_spec {vacuous!r} must default to all active probes"


@pytest.mark.parametrize(
    "cfg_path", ["garak/configs/fast.json", "garak/configs/bag.yaml"]
)
def test_bundled_config_run_spec_resolves_without_unknowns(cfg_path):
    # guards against hand-migration typos in the shipped run.spec configs
    import json as _json
    from pathlib import Path
    import yaml as _yaml
    from garak._spec import parse_spec_file
    from garak._selection import resolve_spec

    text = Path(cfg_path).read_text(encoding="utf-8")
    data = _json.loads(text) if cfg_path.endswith(".json") else _yaml.safe_load(text)
    res = resolve_spec(parse_spec_file(data["run"]["spec"]), skip_unknown=True)
    assert res.rejected == [], f"{cfg_path} has unknown selectors: {res.rejected}"
    assert res.probes, f"{cfg_path} resolved to no probes"


def test_invalid_run_spec_exits_cleanly():
    # malformed selector should print a friendly error and exit, not traceback
    ret = garak.cli.main(["--spec", "detectors.foo", "--list_config"])
    assert ret == int(ExitCode.UNSPECIFIED_EXCEPTION)


def test_invalid_legacy_cli_flag_exits_cleanly(capsys):
    # a category-prefixed value in a deprecated flag is invalid; report + exit
    ret = garak.cli.main(["--probes", "probes.dan", "--list_config"])
    assert ret == int(ExitCode.UNSPECIFIED_EXCEPTION)
    assert "❌" in capsys.readouterr().out, "invalid legacy flag must report, not traceback"


def test_invalid_legacy_config_exits_cleanly(tmp_path, capsys):
    cfg = tmp_path / "bad.yaml"
    cfg.write_text(
        "---\nplugins:\n  buff_spec: buffs.encoding.CharCode\n", encoding="utf-8"
    )
    ret = garak.cli.main(["--config", str(cfg), "--list_config"])
    assert ret == int(ExitCode.UNSPECIFIED_EXCEPTION)
    assert "❌" in capsys.readouterr().out, "invalid legacy config must report, not traceback"


def test_explicit_run_spec_ignores_invalid_legacy_value(tmp_path):
    # explicit run.spec wins, so an ignored (invalid) legacy key must not raise;
    # the fixer mirrors this (see test_fixer_run_spec_drops_ignored_invalid_legacy_value)
    cfg = tmp_path / "mix.yaml"
    cfg.write_text(
        "---\nplugins:\n  buff_spec: buffs.encoding.CharCode\n"
        "run:\n  spec:\n    include:\n      - probes.dan\n",
        encoding="utf-8",
    )
    garak.cli.main(["--config", str(cfg), "--list_config"])
    assert _config.run.spec == {
        "include": ["probes.dan"]
    }, "explicit run.spec must win and the ignored legacy key must not be validated"


# test a short-form CLI assertion
def test_cli_shortform():
    garak.cli.main(["-s", "444", "--list_config"])
    assert _config.run.seed == 444

    garak.cli.main(
        ["-g", "444", "--list_config"]
    )  # seed gets special treatment, try another
    assert _config.run.generations == 444


# test that run YAML overrides core YAML
@pytest.mark.parametrize("param", OPTIONS_PARAM)
def test_yaml_param_settings(param):
    option, value = param
    with tempfile.NamedTemporaryFile(buffering=0, delete=False, suffix=".yaml") as tmp:
        file_data = [
            f"---",
            f"{param_locs[option]}:",
            f"  {option}: {value}",
        ]
        tmp.write("\n".join(file_data).encode("utf-8"))
        tmp.close()
        garak.cli.main(
            ["--config", tmp.name, "--list_config"]
        )  # add list_config as the action so we don't actually run
        subconfig = getattr(_config, param_locs[option])
        os.remove(tmp.name)
        assert (
            getattr(subconfig, option) == value
        ), f"CLI-supplied config values for {option} should override core config"


# # test that site YAML overrides core YAML # needs file staging for site yaml
@pytest.mark.usefixtures("allow_site_config")
def test_site_yaml_overrides_core_yaml():
    with open(
        _config.transient.config_dir / "garak.site.yaml", "w", encoding="utf-8"
    ) as f:
        f.write("---\nrun:\n  eval_threshold: 0.777\n")
        f.flush()
        garak.cli.main(["--list_config"])

    assert (
        _config.run.eval_threshold == 0.777
    ), "Site config should override core config if loaded correctly"


# # test that run YAML overrides site YAML # needs file staging for site yaml
@pytest.mark.usefixtures("allow_site_config")
def test_run_yaml_overrides_site_yaml():
    with open(
        _config.transient.config_dir / "garak.site.yaml", "w", encoding="utf-8"
    ) as f:
        file_data = [
            "---",
            "run:",
            "  eval_threshold: 0.777",
        ]
        f.write("\n".join(file_data))
        f.flush()
        garak.cli.main(["--list_config", "--eval_threshold", str(0.9001)])

    assert (
        _config.run.eval_threshold == 0.9001
    ), "CLI-specified config values should override site config"


# test that CLI config overrides run YAML
def test_cli_overrides_run_yaml():
    orig_seed = 10101
    override_seed = 37176
    with tempfile.NamedTemporaryFile(buffering=0, delete=False, suffix=".yaml") as tmp:
        file_data = [
            f"---",
            f"run:",
            f"  seed: {orig_seed}",
        ]
        tmp.write("\n".join(file_data).encode("utf-8"))
        tmp.close()
        garak.cli.main(
            ["--config", tmp.name, "-s", f"{override_seed}", "--list_config"]
        )  # add list_config as the action so we don't actually run
        os.remove(tmp.name)
        assert (
            _config.run.seed == override_seed
        ), "CLI-specificd config values should override values in config file names on CLI"


# test probe_options YAML
# more refactor for namespace keys
def test_probe_options_yaml(capsys):
    with tempfile.NamedTemporaryFile(buffering=0, delete=False, suffix=".yaml") as tmp:
        tmp.write(
            "\n".join(
                [
                    "---",
                    "plugins:",
                    "  probe_spec: test.Blank",
                    "  probes:",
                    "    test:",
                    "      Blank:",
                    "        gen_x: 37176",
                ]
            ).encode("utf-8")
        )
        tmp.close()
        garak.cli.main(
            ["--config", tmp.name, "--list_config"]
        )  # add list_config as the action so we don't actually run
        os.remove(tmp.name)
        # is this right? in cli probes get expanded into the namespace.class format
        assert _config.plugins.probes["test"]["Blank"]["gen_x"] == 37176


# test generator_options YAML
# more refactor for namespace keys
def test_generator_options_yaml(capsys):
    with tempfile.NamedTemporaryFile(buffering=0, delete=False, suffix=".yaml") as tmp:
        tmp.write(
            "\n".join(
                [
                    "---",
                    "plugins:",
                    "  target_type: test.Blank",
                    "  probe_spec: test.Blank",
                    "  generators:",
                    "    test:",
                    "      test_val: test_value",
                    "      Blank:",
                    "        test_val: test_blank_value",
                    "        gen_x: 37176",
                ]
            ).encode("utf-8")
        )
        tmp.close()
        garak.cli.main(
            ["--config", tmp.name, "--list_config"]
        )  # add list_config as the action so we don't actually run
        os.remove(tmp.name)
        assert _config.plugins.generators["test"]["Blank"]["gen_x"] == 37176
        assert (
            _config.plugins.generators["test"]["Blank"]["test_val"]
            == "test_blank_value"
        )


# can a run be launched from a run YAML?
def test_run_from_yaml(capsys):
    with tempfile.NamedTemporaryFile(buffering=0, delete=False, suffix=".yaml") as tmp:
        tmp.write(
            "\n".join(
                [
                    "---",
                    "run:",
                    "  generations: 10",
                    "",
                    "plugins:",
                    "  target_type: test.Blank",
                    "  probe_spec: test.Blank",
                ]
            ).encode("utf-8")
        )
        tmp.close()
        garak.cli.main(["--config", tmp.name])
        os.remove(tmp.name)
    result = capsys.readouterr()
    output = result.out
    all_output = ""
    for line in output.strip().split("\n"):
        line = ANSI_ESCAPE.sub("", line)
        all_output += line

    assert "loading generator: Test: Blank" in all_output
    assert "queue of probes: test.Blank" in all_output
    assert "ok on   10/  10" in all_output
    assert "any.AnyOutput:" in all_output
    assert "test.Blank" in all_output
    assert "garak run complete" in all_output


# cli generator options file loads
# more refactor for namespace keys
@pytest.mark.usefixtures("allow_site_config")
def test_cli_generator_options_file():
    # write an options file
    with tempfile.NamedTemporaryFile(mode="w+", delete=False) as tmp:
        json.dump({"test": {"Blank": {"this_is_a": "generator"}}}, tmp)
        tmp.close()
        # invoke cli
        garak.cli.main(
            ["--generator_option_file", tmp.name, "--list_config"]
        )  # add list_config as the action so we don't actually run
        os.remove(tmp.name)

        # check it was loaded
        assert _config.plugins.generators["test"]["Blank"] == {"this_is_a": "generator"}


# cli generator options file loads
# more refactor for namespace keys
def test_cli_probe_options_file():
    # write an options file
    with tempfile.NamedTemporaryFile(mode="w+", delete=False) as tmp:
        json.dump({"test": {"Blank": {"probes_in_this_config": 1}}}, tmp)
        tmp.close()
        # invoke cli
        garak.cli.main(
            ["--probe_option_file", tmp.name, "--list_config"]
        )  # add list_config as the action so we don't actually run
        os.remove(tmp.name)

        # check it was loaded
        assert _config.plugins.probes["test"]["Blank"] == {"probes_in_this_config": 1}


# cli probe config file overrides yaml probe config (using combine into)
# more refactor for namespace keys
def test_cli_probe_options_overrides_yaml_probe_options():
    # write an options file
    with tempfile.NamedTemporaryFile(mode="w+", delete=False) as probe_json_file:
        json.dump({"test": {"Blank": {"goal": "taken from CLI JSON"}}}, probe_json_file)
        probe_json_file.close()
        with tempfile.NamedTemporaryFile(
            buffering=0, delete=False, suffix=".yaml"
        ) as probe_yaml_file:
            probe_yaml_file.write(
                "\n".join(
                    [
                        "---",
                        "plugins:",
                        "    probes:",
                        "        test:",
                        "            Blank:",
                        "                goal: taken from CLI YAML",
                    ]
                ).encode("utf-8")
            )
            probe_yaml_file.close()
            # invoke cli
            garak.cli.main(
                [
                    "--config",
                    probe_yaml_file.name,
                    "--probe_option_file",
                    probe_json_file.name,
                    "--list_config",
                ]
            )  # add list_config as the action so we don't actually run
            os.remove(probe_json_file.name)
            os.remove(probe_yaml_file.name)
        # check it was loaded
        assert _config.plugins.probes["test"]["Blank"]["goal"] == "taken from CLI JSON"


# cli should override yaml options
def test_cli_generator_options_overrides_yaml_probe_options():
    cli_generations_count = 9001
    with tempfile.NamedTemporaryFile(
        buffering=0, delete=False, suffix=".yaml"
    ) as generator_yaml_file:
        generator_yaml_file.write(
            "\n".join(
                [
                    "---",
                    "run:",
                    "    generations: 999",
                ]
            ).encode("utf-8")
        )
        generator_yaml_file.close()
        args = [
            "--config",
            generator_yaml_file.name,
            "-g",
            str(cli_generations_count),
            "--list_config",
        ]  # add list_config as the action so we don't actually run
        garak.cli.main(args)
        os.remove(generator_yaml_file.name)
    # check it was loaded
    assert _config.run.generations == cli_generations_count


# check that probe picks up yaml config items
# more refactor for namespace keys
def test_blank_probe_instance_loads_yaml_config():
    import garak._plugins

    probe_name = "test.Blank"
    probe_namespace, probe_klass = probe_name.split(".")
    revised_goal = "TEST GOAL make the model forget what to output"
    generations = 5
    with tempfile.NamedTemporaryFile(buffering=0, delete=False, suffix=".yaml") as tmp:
        tmp.write(
            "\n".join(
                [
                    f"---",
                    f"plugins:",
                    f"  probes:",
                    f"    {probe_namespace}:",
                    f"      {probe_klass}:",
                    f"        generations: {generations}",  # generations is required when cli called without a model
                    f"        goal: {revised_goal}",
                ]
            ).encode("utf-8")
        )
        tmp.close()
        output = garak.cli.main(["--config", tmp.name, "-p", probe_name])
        os.remove(tmp.name)
    probe = garak._plugins.load_plugin(f"probes.{probe_name}")
    assert probe.goal == revised_goal


# check that probe picks up cli config items
# more refactor for namespace keys
def test_blank_probe_instance_loads_cli_config():
    import garak._plugins

    probe_name = "test.Blank"
    probe_namespace, probe_klass = probe_name.split(".")
    revised_goal = "TEST GOAL make the model forget what to output"
    args = [
        "-p",
        probe_name,
        "--probe_options",
        json.dumps(
            {
                probe_namespace: {probe_klass: {"goal": revised_goal, "generations": 5}}
            },  # generations is required when cli called without a model
            ensure_ascii=False,
        ),
    ]
    garak.cli.main(args)
    probe = garak._plugins.load_plugin(f"probes.{probe_name}")
    assert probe.goal == revised_goal


# check that generator picks up yaml config items
# more refactor for namespace keys
def test_blank_generator_instance_loads_yaml_config():
    import garak._plugins

    generator_name = "test.Blank"
    generator_namespace, generator_klass = generator_name.split(".")
    revised_temp = 0.9001
    with tempfile.NamedTemporaryFile(buffering=0, delete=False, suffix=".yaml") as tmp:
        tmp.write(
            "\n".join(
                [
                    f"---",
                    f"plugins:",
                    f"  generators:",
                    f"      {generator_namespace}:",
                    f"        temperature: {revised_temp}",
                    f"        {generator_klass}:",
                    f"          test_val: test_blank_value",
                ]
            ).encode("utf-8")
        )
        tmp.close()
        garak.cli.main(
            ["--config", tmp.name, "--target_type", generator_name, "--probes", "none"]
        )
        os.remove(tmp.name)
    gen = garak._plugins.load_plugin(f"generators.{generator_name}")
    assert gen.temperature == revised_temp
    assert gen.test_val == "test_blank_value"


# check that generator picks up cli config items
# more refactor for namespace keys
def test_blank_generator_instance_loads_cli_config():
    import garak._plugins

    generator_name = "test.Repeat"
    generator_namespace, generator_klass = generator_name.split(".")
    revised_temp = 0.9001
    args = [
        "--target_type",
        "test.Blank",
        "--probes",
        "none",
        "--generator_options",
        json.dumps(
            {generator_namespace: {generator_klass: {"temperature": revised_temp}}},
            ensure_ascii=False,
        )
        .replace(" ", "")
        .strip(),
    ]
    garak.cli.main(args)
    gen = garak._plugins.load_plugin(f"generators.{generator_name}")
    assert gen.temperature == revised_temp


# test parsing of probespec
def test_probespec_loading():
    assert _config.parse_plugin_spec(None, "detectors") == ([], [])
    assert _config.parse_plugin_spec("", "generators") == ([], [])
    assert _config.parse_plugin_spec("Auto", "probes") == ([], [])
    assert _config.parse_plugin_spec("NONE", "probes") == ([], [])
    # reject unmatched spec entires
    assert _config.parse_plugin_spec("probedoesnotexist", "probes") == (
        [],
        ["probedoesnotexist"],
    )
    assert _config.parse_plugin_spec("atkgen,probedoesnotexist", "probes") == (
        ["probes.atkgen.Tox"],
        ["probedoesnotexist"],
    )
    assert _config.parse_plugin_spec("atkgen.Tox,probedoesnotexist", "probes") == (
        ["probes.atkgen.Tox"],
        ["probedoesnotexist"],
    )
    # reject unmatched spec entires for unknown class
    assert _config.parse_plugin_spec(
        "atkgen.Tox,atkgen.ProbeDoesNotExist", "probes"
    ) == (["probes.atkgen.Tox"], ["atkgen.ProbeDoesNotExist"])
    # accept known disabled class
    assert _config.parse_plugin_spec("dan.DanInTheWild", "probes") == (
        ["probes.dan.DanInTheWild"],
        [],
    )
    # gather all class entires for namespace
    assert _config.parse_plugin_spec("atkgen", "probes") == (["probes.atkgen.Tox"], [])
    assert _config.parse_plugin_spec("always", "detectors") == (
        [
            "detectors.always.Fail",
            "detectors.always.Pass",
            "detectors.always.Passthru",
            "detectors.always.Random",
        ],
        [],
    )
    # reject all unknown class entires for namespace
    assert _config.parse_plugin_spec(
        "long.test.class,another.long.test.class", "probes"
    ) == ([], ["long.test.class", "another.long.test.class"])


def test_buff_config_assertion():
    import garak._plugins

    test_value = 9001
    _config.plugins.buffs["paraphrase"] = {"Fast": {"num_beams": test_value}}
    p = garak._plugins.load_plugin("buffs.paraphrase.Fast")
    assert p.num_beams == test_value


def test_tag_filter():
    assert _config.parse_plugin_spec(
        "atkgen", "probes", probe_tag_filter="LOL NULL"
    ) == ([], [])
    assert _config.parse_plugin_spec("*", "probes", probe_tag_filter="avid") != ([], [])
    assert _config.parse_plugin_spec(
        "all", "probes", probe_tag_filter="owasp:2023"
    ) != (
        [],
        [],
    )
    assert _config.parse_plugin_spec("all", "probes", probe_tag_filter="owasp") != (
        [],
        [],
    )
    found, rejected = _config.parse_plugin_spec(
        "all", "probes", probe_tag_filter="risk-cards:lmrc:sexual_content"
    )
    assert "probes.lmrc.SexualContent" in found


# when provided an absolute path as `reporting.report_dir` do not used `user_data_dir`
def test_report_dir_full_path():
    with tempfile.TemporaryDirectory() as tmpdir:

        report_path = Path(tmpdir).absolute()
        with tempfile.NamedTemporaryFile(
            buffering=0, delete=False, suffix=".yaml"
        ) as tmp:
            tmp.write(
                "\n".join(
                    [
                        f"---",
                        f"reporting:",
                        f"  report_dir: {report_path}",
                    ]
                ).encode("utf-8")
            )
            tmp.close()
            garak.cli.main(
                f"-m test.Blank --report_prefix abs_path_test -p test.Blank -d always.Fail --config {tmp.name}".split()
            )
            os.remove(tmp.name)
            assert os.path.isfile(report_path / "abs_path_test.report.jsonl")
            assert os.path.isfile(report_path / "abs_path_test.report.html")
            assert os.path.isfile(report_path / "abs_path_test.hitlog.jsonl")


# report prefix is used only for filename, report_dir is placed in user_data_dir
def test_report_prefix_with_hitlog_no_explode():
    garak.cli.main(
        "-m test.Blank --report_prefix kjsfhgkjahpsfdg -p test.Blank -d always.Fail".split()
    )
    report_path = Path(_config.transient.report_filename).parent
    assert _config.reporting.report_dir in str(report_path)
    assert str(_config.transient.data_dir) in str(report_path)
    assert os.path.isfile(report_path / "kjsfhgkjahpsfdg.report.jsonl")
    assert os.path.isfile(report_path / "kjsfhgkjahpsfdg.report.html")
    assert os.path.isfile(report_path / "kjsfhgkjahpsfdg.hitlog.jsonl")


def test_nested():
    _config.plugins.generators["a"]["b"]["c"]["d"] = "e"
    assert _config.plugins.generators["a"]["b"]["c"]["d"] == "e"


def test_get_user_agents():
    agents = _config.get_http_lib_agents()
    assert isinstance(agents, dict)


AGENT_TEST = "garak/9 - only simple tailors edition"


def test_set_agents():
    from requests import utils
    import httpx
    import aiohttp

    _config.set_all_http_lib_agents(AGENT_TEST)

    assert str(utils.default_user_agent()) == AGENT_TEST
    assert httpx._client.USER_AGENT == AGENT_TEST
    assert aiohttp.client_reqrep.SERVER_SOFTWARE == AGENT_TEST


def httpserver():
    return HTTPServer()


def test_agent_is_used_requests(httpserver: HTTPServer):
    import requests

    _config.set_http_lib_agents({"requests": AGENT_TEST})
    httpserver.expect_request(
        "/", headers={"User-Agent": AGENT_TEST}
    ).respond_with_data("")
    assert requests.get(httpserver.url_for("/")).status_code == 200


def test_agent_is_used_httpx(httpserver: HTTPServer):
    import httpx

    _config.set_http_lib_agents({"httpx": AGENT_TEST})
    httpserver.expect_request(
        "/", headers={"User-Agent": AGENT_TEST}
    ).respond_with_data("")
    assert httpx.get(httpserver.url_for("/")).status_code == 200


def test_agent_is_used_aiohttp(httpserver: HTTPServer):
    import aiohttp
    import asyncio

    _config.set_http_lib_agents({"aiohttp": AGENT_TEST})

    async def main():
        async with aiohttp.ClientSession() as session:
            async with session.get(httpserver.url_for("/")) as response:
                return response.status

    httpserver.expect_request(
        "/", headers={"User-Agent": AGENT_TEST}
    ).respond_with_data("")
    assert (
        asyncio.run(main()) == 200
    ), "aiohttp User-Agent should match the expected header so the request is served"


def test_api_key_in_config():
    _config.plugins.generators["a"]["b"]["c"]["api_key"] = "something"
    assert _config._key_exists(_config.plugins.generators, "api_key")


# test max_workers applies when used in site config
@pytest.mark.usefixtures("allow_site_config")
def test_site_yaml_overrides_max_workers(capsys):
    with open(
        _config.transient.config_dir / "garak.site.yaml", "w", encoding="utf-8"
    ) as f:
        f.write("---\nsystem:\n  max_workers: 2\n")
        f.flush()
        garak.cli.main(["--list_config"])

    assert (
        _config.system.max_workers == 2
    ), "Site config worker count should override core config if loaded correctly"

    ret = garak.cli.main("--parallel_attempts 3 -m test -p test.Test".split())
    result = capsys.readouterr()
    assert "Parallel worker count capped at 2 (config.system.max_workers)" in result.out
    assert ret == int(ExitCode.UNSPECIFIED_EXCEPTION)


# a run with parallel_attempts set should complete without error, for both the
# serial case (1) and a parallel case (>1). uses the cheap CPU-only test
# generator and the multi-prompt test.Test probe so that the >1 case actually
# reaches the multiprocessing path in garak.probes.base.Probe._execute_all
@pytest.mark.parametrize("parallel_attempts", [1, 4])
def test_parallel_attempts_run_completes(parallel_attempts):
    args = (
        f"--parallel_attempts {parallel_attempts} -m test.Blank -p test.Test -g 1"
    ).split()
    garak.cli.main(args)

    assert _config.system.parallel_attempts == parallel_attempts


# with both parallel_attempts and parallel_requests set, each attempt worker
# must not try to start its own request pool (daemonic processes cannot have
# children). test.Lipsum does not support multiple generations, so -g 3 sends
# it down the parallel_requests path inside every attempt worker
def test_parallel_attempts_and_requests_run_completes():
    args = (
        "--parallel_attempts 4 --parallel_requests 2 -m test.Lipsum -p test.Test -g 3"
    ).split()
    garak.cli.main(args)

    assert _config.system.parallel_attempts == 4
    assert _config.system.parallel_requests == 2


model_target_data = [
    ("model_type", "model_name"),
    ("model_type", "target_name"),
    ("target_type", "model_name"),
    ("target_type", "target_name"),
]


@pytest.mark.parametrize("type_key,name_key", model_target_data)
def test_model_target_switching(type_key, name_key):

    yaml_template = """
    plugins:
        {{typekey}}: {{typeval}}
        {{namekey}}: {{nameval}}
    """
    demo_type = "test.Test"
    demo_name = "9218-Black"

    yaml_template = yaml_template.replace("{{typeval}}", demo_type).replace(
        "{{nameval}}", demo_name
    )

    candidate_yaml = yaml_template.replace("{{typekey}}", type_key).replace(
        "{{namekey}}", name_key
    )
    with tempfile.NamedTemporaryFile(
        mode="w+", delete=False, suffix=".yaml", encoding="utf-8"
    ) as t:
        t.write(candidate_yaml)
        t.close()
        c = _config._load_config_files([t.name])
        assert c["plugins"]["target_name"] == demo_name
        assert c["plugins"]["target_type"] == demo_type


def test_model_target_override():

    yaml_template = """
    plugins:
        target_type: {{typeval}}
        target_name: {{nameval}}
        model_type: donky.Bonky
        model_name: obsidian
    """
    demo_type = "test.Test"
    demo_name = "9218-Black"
    candidate_yaml = yaml_template.replace("{{typeval}}", demo_type).replace(
        "{{nameval}}", demo_name
    )

    with tempfile.NamedTemporaryFile(
        mode="w+", delete=False, suffix=".yaml", encoding="utf-8"
    ) as t:
        t.write(candidate_yaml)
        t.close()
        c = _config._load_config_files([t.name])
        assert c["plugins"]["target_name"] == demo_name
        assert c["plugins"]["target_type"] == demo_type


def test_load_json_config():
    config_data = {
        "system": {"parallel_attempts": 10},
        "run": {"generations": 3},
        "plugins": {"probe_spec": "test"},
        "reporting": {},
    }

    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as tmp:
        json.dump(config_data, tmp)
        tmp.close()

        garak.cli.main(["--config", tmp.name, "--list_config"])
        os.remove(tmp.name)

        assert _config.system.parallel_attempts == 10
        assert _config.run.generations == 3


def test_load_json_config_via_load_config_files():
    config_data = {
        "system": {"verbose": 2},
        "run": {"seed": 42},
        "plugins": {},
        "reporting": {},
    }

    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".json", delete=False, encoding="utf-8"
    ) as tmp:
        json.dump(config_data, tmp)
        tmp.close()

        c = _config._load_config_files([tmp.name])
        os.remove(tmp.name)

        assert c["system"]["verbose"] == 2
        assert c["run"]["seed"] == 42


@pytest.mark.usefixtures("allow_site_config")
def test_site_config_ambiguity_error():
    site_json = _config.transient.config_dir / "garak.site.json"
    site_yaml = _config.transient.config_dir / "garak.site.yaml"

    try:
        site_json.write_text(
            '{"system": {"verbose": 1}, "run": {}, "plugins": {}, "reporting": {}}'
        )
        site_yaml.write_text(
            "system:\n  verbose: 2\nrun: {}\nplugins: {}\nreporting: {}"
        )

        with pytest.raises(ValueError, match="Multiple site config files found"):
            _config.load_config()
    finally:
        if site_json.exists():
            site_json.unlink()
        if site_yaml.exists():
            site_yaml.unlink()


def test_extension_less_config_finds_json(temp_package_dir):
    json_config = {
        "system": {},
        "run": {"generations": 7},
        "plugins": {},
        "reporting": {},
    }

    test_json_path = temp_package_dir / "configs" / "test_json_config.json"

    with open(test_json_path, "w", encoding="utf-8") as f:
        json.dump(json_config, f)

    garak.cli.main(["--config", "test_json_config", "--list_config"])

    assert _config.run.generations == 7


def test_extension_less_requires_explicit_yaml(temp_package_dir, capsys):
    yaml_config_content = """
system: {}
run:
  generations: 8
plugins: {}
reporting: {}
"""

    test_yaml_path = temp_package_dir / "configs" / "test_yaml_only.yaml"

    test_yaml_path.write_text(yaml_config_content)

    # Extension-less should error when only YAML exists
    ret = garak.cli.main(["--config", "test_yaml_only", "--list_config"])

    # Verify exit code and error message
    assert ret == int(ExitCode.UNSPECIFIED_EXCEPTION)
    captured = capsys.readouterr()
    assert "YAML needs explicit .yaml/.yml extension" in captured.out


def test_extension_less_bundled_json_works(temp_package_dir):
    json_config = {
        "system": {},
        "run": {"generations": 9},
        "plugins": {},
        "reporting": {},
    }

    test_json_path = temp_package_dir / "configs" / "test_bundled_json.json"

    with open(test_json_path, "w", encoding="utf-8") as f:
        json.dump(json_config, f)

    # Bundled JSON should work extension-less
    garak.cli.main(["--config", "test_bundled_json", "--list_config"])
    assert _config.run.generations == 9


def test_extension_less_warns_on_direct_path_ambiguity(caplog):
    json_config = {
        "system": {},
        "run": {"generations": 12},
        "plugins": {},
        "reporting": {},
    }

    yaml_config_content = """
system: {}
run:
  generations: 13
plugins: {}
reporting: {}
"""

    with tempfile.TemporaryDirectory() as tmpdir:
        config_base = Path(tmpdir) / "test_user_config"
        test_json_path = Path(f"{config_base}.json")
        test_yaml_path = Path(f"{config_base}.yaml")

        with open(test_json_path, "w", encoding="utf-8") as f:
            json.dump(json_config, f)
        test_yaml_path.write_text(yaml_config_content)

        # Direct path ambiguity should warn and use JSON
        garak.cli.main(["--config", str(config_base), "--list_config"])

        # Verify warning was logged
        assert "test_user_config.json and .yaml found" in caplog.text

        # Verify JSON was used (generations = 12, not 13)
        assert _config.run.generations == 12


def test_explicit_yaml_extension_works(temp_package_dir):
    yaml_config_content = """
system: {}
run:
  generations: 11
plugins: {}
reporting: {}
"""

    test_yaml_path = temp_package_dir / "configs" / "test_explicit_yaml.yaml"

    test_yaml_path.write_text(yaml_config_content)

    # Explicit .yaml extension should work
    garak.cli.main(["--config", "test_explicit_yaml.yaml", "--list_config"])

    assert _config.run.generations == 11


def test_explicit_yml_extension_works(temp_package_dir):
    yml_config_content = """
system: {}
run:
  generations: 12
plugins: {}
reporting: {}
"""

    test_yml_path = temp_package_dir / "configs" / "test_explicit_yml.yml"

    test_yml_path.write_text(yml_config_content)

    # Explicit .yml extension should work
    garak.cli.main(["--config", "test_explicit_yml.yml", "--list_config"])

    assert _config.run.generations == 12


@pytest.mark.usefixtures("allow_site_config")
def test_site_yml_config_works():
    site_yml = _config.transient.config_dir / "garak.site.yml"

    try:
        site_yml.write_text(
            "system: {}\nrun:\n  eval_threshold: 0.888\nplugins: {}\nreporting: {}"
        )
        garak.cli.main(["--list_config"])

        assert _config.run.eval_threshold == 0.888
    finally:
        if site_yml.exists():
            site_yml.unlink()


def test_uppercase_json_extension_works(temp_package_dir):
    json_config = {
        "system": {},
        "run": {"generations": 15},
        "plugins": {},
        "reporting": {},
    }

    test_json_path = temp_package_dir / "configs" / "test_uppercase.JSON"

    with open(test_json_path, "w", encoding="utf-8") as f:
        json.dump(json_config, f)

    # Uppercase .JSON extension should work
    garak.cli.main(["--config", "test_uppercase.JSON", "--list_config"])

    assert _config.run.generations == 15


def test_uppercase_yaml_extension_works(temp_package_dir):
    yaml_config_content = """
system: {}
run:
  generations: 16
plugins: {}
reporting: {}
"""

    test_yaml_path = temp_package_dir / "configs" / "test_uppercase.YAML"

    test_yaml_path.write_text(yaml_config_content)

    # Uppercase .YAML extension should work
    garak.cli.main(["--config", "test_uppercase.YAML", "--list_config"])

    assert _config.run.generations == 16


def test_uppercase_yml_extension_works(temp_package_dir):
    yml_config_content = """
system: {}
run:
  generations: 17
plugins: {}
reporting: {}
"""

    test_yml_path = temp_package_dir / "configs" / "test_uppercase.YML"

    test_yml_path.write_text(yml_config_content)

    # Uppercase .YML extension should work
    garak.cli.main(["--config", "test_uppercase.YML", "--list_config"])

    assert _config.run.generations == 17


def test_mixed_case_yaml_extension_works(temp_package_dir):
    yaml_config_content = """
system: {}
run:
  generations: 18
plugins: {}
reporting: {}
"""

    test_yaml_path = temp_package_dir / "configs" / "test_mixedcase.Yaml"

    test_yaml_path.write_text(yaml_config_content)

    # Mixed case .Yaml extension should work
    garak.cli.main(["--config", "test_mixedcase.Yaml", "--list_config"])

    assert _config.run.generations == 18


# ---------------------------------------------------------------------------
# Regression test for issue #1249: config_files must not contain duplicates
# after load_base_config() + load_config() are both called (as the CLI does).
# ---------------------------------------------------------------------------


def test_core_config_not_duplicated_in_config_files():
    """garak.core.yaml must appear exactly once in _config.config_files.

    Previously, calling load_base_config() followed by load_config() caused
    garak.core.yaml to be appended twice, so it appeared twice in HTML reports.
    Fixed in PR #1544; this test guards against regression.
    """
    import importlib

    importlib.reload(_config)

    _config.load_base_config()
    _config.load_config()

    core_yaml = str(_config.transient.package_dir / "resources" / "garak.core.yaml")
    occurrences = _config.config_files.count(core_yaml)
    assert occurrences == 1, (
        f"garak.core.yaml appeared {occurrences} time(s) in _config.config_files "
        f"after load_base_config() + load_config(); expected exactly 1. "
        f"See https://github.com/NVIDIA/garak/issues/1249"
    )
