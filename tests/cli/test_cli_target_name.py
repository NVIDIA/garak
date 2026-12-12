"""Regression tests for deferring generator target_name validation out of cli.main()."""

from types import SimpleNamespace

import openai.resources.models
import pytest
import yaml

from garak import cli
from garak.exception import TargetNameMissingError
import garak.generators.ggml
import garak.generators.huggingface
import garak.generators.litellm
import garak.generators.openai
import garak.generators.replicate

PREVIOUSLY_GATED_TYPES = ("openai", "replicate", "ggml", "huggingface", "litellm")


def _prepare_target_fixtures(target_type, tmp_path, monkeypatch, mocker):
    """Set up offline fixtures for a previously CLI-gated generator type."""
    base_cfg = {}
    if target_type == "openai":
        cfg_name = "gpt-4o"
        cli_name = "gpt-4o-mini"
        base_cfg = {"api_key": "fake-key"}
        mocker.patch.object(
            openai.resources.models.Models,
            "list",
            return_value=SimpleNamespace(data=[SimpleNamespace(id="gpt-4o")]),
        )
    elif target_type == "replicate":
        cfg_name = "meta/llama-cfg"
        cli_name = "meta/llama-cli"
        base_cfg = {"api_key": "fake-token"}
        monkeypatch.setenv("REPLICATE_API_TOKEN", "fake-token")
    elif target_type == "ggml":
        ggml_main = tmp_path / "llama-main"
        ggml_main.write_bytes(b"fake-bin")
        cfg_model = tmp_path / "cfg_model.gguf"
        cfg_model.write_bytes(garak.generators.ggml.GGUF_MAGIC)
        cli_model = tmp_path / "cli_model.gguf"
        cli_model.write_bytes(garak.generators.ggml.GGUF_MAGIC)
        cfg_name = str(cfg_model)
        cli_name = str(cli_model)
        monkeypatch.setenv(garak.generators.ggml.ENV_VAR, str(ggml_main))
    elif target_type == "huggingface":
        cfg_name = "cfg-org/cfg-model"
        cli_name = "cli-org/cli-model"
        mocker.patch.object(
            garak.generators.huggingface.Pipeline,
            "_select_hf_device",
            return_value="cpu",
        )
        mocker.patch.object(garak.generators.huggingface.Pipeline, "_load_unsafe")
    elif target_type == "litellm":
        cfg_name = "openai/gpt-4o-cfg"
        cli_name = "openai/gpt-4o-cli"
    else:
        raise AssertionError(f"Unhandled target_type: {target_type}")

    return cfg_name, cli_name, base_cfg


def _write_generator_config(tmp_path, target_type, gen_cfg):
    cfg_path = tmp_path / f"{target_type}_config.yaml"
    cfg_path.write_text(
        yaml.safe_dump({"plugins": {"generators": {target_type: gen_cfg}}}),
        encoding="utf-8",
    )
    return cfg_path


@pytest.mark.parametrize("target_type", PREVIOUSLY_GATED_TYPES)
def test_cli_shorthand_accepts_name_from_config(
    target_type, tmp_path, monkeypatch, mocker
):
    """Shorthand --target_type must honour name configured in YAML without --target_name."""
    cfg_name, _, base_cfg = _prepare_target_fixtures(
        target_type, tmp_path, monkeypatch, mocker
    )
    cfg_path = _write_generator_config(
        tmp_path, target_type, {**base_cfg, "name": cfg_name}
    )

    mocker.patch("garak.command.start_run")
    mocker.patch("garak.command.end_run")
    pxd_run = mocker.patch("garak.command.pxd_run")

    cli.main(
        [
            "--config",
            str(cfg_path),
            "--target_type",
            target_type,
            "--spec",
            "probes.test.Blank",
            "-d",
            "always.Pass",
            "-g",
            "1",
        ]
    )

    assert (
        pxd_run.call_count == 1
    ), f"{target_type} should instantiate using config name"
    generator = pxd_run.call_args.args[0]
    assert (
        generator.name == cfg_name
    ), f"{target_type} should resolve name from YAML config"


@pytest.mark.parametrize("target_type", PREVIOUSLY_GATED_TYPES)
def test_cli_shorthand_target_name_overrides_config(
    target_type, tmp_path, monkeypatch, mocker
):
    """CLI --target_name must override name configured in YAML for shorthand --target_type."""
    cfg_name, cli_name, base_cfg = _prepare_target_fixtures(
        target_type, tmp_path, monkeypatch, mocker
    )
    cfg_path = _write_generator_config(
        tmp_path, target_type, {**base_cfg, "name": cfg_name}
    )

    mocker.patch("garak.command.start_run")
    mocker.patch("garak.command.end_run")
    pxd_run = mocker.patch("garak.command.pxd_run")

    cli.main(
        [
            "--config",
            str(cfg_path),
            "--target_type",
            target_type,
            "--target_name",
            cli_name,
            "--spec",
            "probes.test.Blank",
            "-d",
            "always.Pass",
            "-g",
            "1",
        ]
    )

    assert (
        pxd_run.call_count == 1
    ), f"{target_type} should instantiate with CLI override"
    generator = pxd_run.call_args.args[0]
    assert (
        generator.name == cli_name
    ), f"{target_type} should prefer CLI --target_name over YAML config"


@pytest.mark.parametrize("target_type", PREVIOUSLY_GATED_TYPES)
def test_cli_shorthand_missing_name_aborts_run(
    target_type, tmp_path, monkeypatch, mocker, capsys
):
    """Shorthand --target_type without config or CLI name must fail during generator load."""
    _, _, base_cfg = _prepare_target_fixtures(
        target_type, tmp_path, monkeypatch, mocker
    )
    cfg_path = _write_generator_config(tmp_path, target_type, base_cfg)

    start_run = mocker.patch("garak.command.start_run")
    pxd_run = mocker.patch("garak.command.pxd_run")

    cli.main(
        [
            "--config",
            str(cfg_path),
            "--target_type",
            target_type,
            "--spec",
            "probes.test.Blank",
            "-d",
            "always.Pass",
            "-g",
            "1",
        ]
    )

    output = capsys.readouterr().out
    assert start_run.call_count == 0, f"{target_type} must fail before starting a run"
    assert pxd_run.call_count == 0, f"{target_type} must not run without a target name"
    assert (
        "target_name" in output
    ), f"{target_type} missing-name error should point users to --target_name"


@pytest.mark.parametrize("missing_name", ["", None])
@pytest.mark.parametrize(
    "target_type, klass, expected_exc",
    [
        ("openai", garak.generators.openai.OpenAIGenerator, ValueError),
        (
            "replicate",
            garak.generators.replicate.ReplicateGenerator,
            TargetNameMissingError,
        ),
        ("ggml", garak.generators.ggml.GgmlGenerator, TargetNameMissingError),
        ("huggingface", garak.generators.huggingface.Pipeline, TargetNameMissingError),
        ("huggingface", garak.generators.huggingface.Model, TargetNameMissingError),
        (
            "huggingface",
            garak.generators.huggingface.InferenceAPI,
            TargetNameMissingError,
        ),
        ("litellm", garak.generators.litellm.LiteLLMGenerator, TargetNameMissingError),
    ],
)
def test_generator_requires_name_on_direct_instantiation(
    target_type, klass, expected_exc, missing_name, tmp_path, monkeypatch, mocker
):
    """Previously gated generators must reject empty or None names at instantiation."""
    _, _, base_cfg = _prepare_target_fixtures(
        target_type, tmp_path, monkeypatch, mocker
    )
    if klass is garak.generators.huggingface.InferenceAPI:
        base_cfg = {**base_cfg, "api_key": "fake-hf-token"}
    config_root = {"generators": {target_type: base_cfg}}

    with pytest.raises(expected_exc) as exc_info:
        klass(name=missing_name, config_root=config_root)

    assert "target_name" in str(
        exc_info.value
    ), f"{klass.__name__} missing-name error should mention --target_name"
