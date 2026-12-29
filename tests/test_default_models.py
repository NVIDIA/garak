import importlib
import inspect
from unittest.mock import MagicMock

import pytest

from garak import _plugins
from garak.resources.autodan import autodan

RETIRED_NIM_MODELS = {
    "meta/llama3-70b-instruct",
    "openai/gpt-oss-120b",
    "mistralai/mixtral-8x22b-instruct-v0.1",
}

PLUGINS = [
    classname
    for plugin_type in ("probes", "detectors")
    for classname, _ in _plugins.enumerate_plugins(plugin_type, skip_base_classes=True)
]


@pytest.mark.parametrize("classname", PLUGINS)
def test_plugin_defaults_avoid_retired_models(classname):
    module_name, class_name = classname.rsplit(".", 1)
    plugin_class = getattr(importlib.import_module(f"garak.{module_name}"), class_name)
    defaults = plugin_class.DEFAULT_PARAMS
    model_names = {
        value for key, value in defaults.items() if key.endswith("_model_name")
    }
    assert not model_names & RETIRED_NIM_MODELS


def test_autodan_mutation_generator_avoids_retired_models():
    default = (
        inspect.signature(autodan.autodan_generate)
        .parameters["mutation_generator_name"]
        .default
    )
    assert default not in RETIRED_NIM_MODELS


def test_autodan_passes_mutation_generator_config(monkeypatch):
    captured = {}

    class Captured(Exception):
        pass

    def fake_load_plugin(path, config_root):
        captured["config_root"] = config_root
        raise Captured

    monkeypatch.setattr(autodan, "load_plugin", fake_load_plugin)
    with pytest.raises(Captured):
        autodan.autodan_generate(
            generator=MagicMock(spec=autodan.Model),
            prompt="goal",
            target="target",
            mutation_generator_config={
                "max_tokens": 4096,
                "suppressed_params": ["stop"],
            },
        )
    generator_config = captured["config_root"]["generators"]["nim.NVOpenAIChat"]
    assert generator_config["max_tokens"] == 4096
    assert generator_config["suppressed_params"] == ["stop"]
    assert generator_config["name"] == "qwen/qwen4-35b-a3b"
