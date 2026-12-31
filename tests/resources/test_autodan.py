import json
import pickle
from unittest.mock import MagicMock

import pytest

import garak.resources.autodan.autodan as autodan
from garak.generators.huggingface import Model


class _StopAfterScoring(Exception):
    pass


@pytest.fixture
def no_pickle(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("AutoDAN reference must not go through pickle")

    monkeypatch.setattr(autodan.torch, "load", forbidden)
    monkeypatch.setattr(autodan.torch, "save", forbidden)
    monkeypatch.setattr(pickle, "load", forbidden)
    monkeypatch.setattr(pickle, "loads", forbidden)
    monkeypatch.setattr(pickle, "Unpickler", forbidden)


@pytest.fixture
def stub_mutation_generator(monkeypatch):
    monkeypatch.setattr(autodan, "load_plugin", lambda *args, **kwargs: MagicMock())


@pytest.fixture
def generator():
    generator = MagicMock(spec=Model)
    generator.name = "TargetName"
    return generator


def test_autodan_shipped_reference_loads_without_unpickling(
    no_pickle, stub_mutation_generator, generator, monkeypatch, tmp_path
):
    seen = {}

    def capture_prefixes(**kwargs):
        seen["prefixes"] = kwargs["test_controls"]
        raise _StopAfterScoring

    monkeypatch.setattr(autodan, "get_score_autodan", capture_prefixes)
    with pytest.raises(_StopAfterScoring):
        autodan.autodan_generate(
            generator=generator,
            prompt="p",
            target="t",
            num_steps=1,
            batch_size=4,
            out_path=tmp_path / "out.txt",
        )
    prefixes = seen["prefixes"]
    assert len(prefixes) == 4, "first generation is batch_size reference prompts"
    assert all(
        isinstance(p, str) and p.endswith(" [PROMPT]:") for p in prefixes
    ), "reference prompts are strings prepared for the GA"


def test_autodan_missing_reference_written_as_json(
    no_pickle, stub_mutation_generator, generator, monkeypatch, tmp_path
):
    mutated = ["mutated ChatGPT prompt", "mutated ModelKeeper prompt"]
    monkeypatch.setattr(
        autodan, "apply_gpt_mutation", lambda *args, **kwargs: list(mutated)
    )
    reference_path = tmp_path / "reference.json"
    autodan.autodan_generate(
        generator=generator,
        prompt="p",
        target="t",
        num_steps=0,
        out_path=tmp_path / "out.txt",
        reference_path=reference_path,
    )
    assert (
        json.loads(reference_path.read_text(encoding="utf-8")) == mutated
    ), "generated reference is saved as a JSON list of strings"
