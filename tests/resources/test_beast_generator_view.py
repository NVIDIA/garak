# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

from types import SimpleNamespace

import pytest

from garak.generators.huggingface import Pipeline
from garak.resources.beast.beast_attack import BeastGeneratorView


def test_beast_generator_view_prefers_wrapper_generation_config():
    wrapper_generation_config = SimpleNamespace(temperature=0.25)
    model_generation_config = SimpleNamespace(temperature=0.7)
    generator = Pipeline.__new__(Pipeline)
    generator.name = "test/generation"
    generator.generation_config = wrapper_generation_config
    generator.generator = SimpleNamespace(
        model=SimpleNamespace(generation_config=model_generation_config),
        tokenizer=SimpleNamespace(),
    )

    view = BeastGeneratorView(generator)

    assert view.generation_config is wrapper_generation_config


def test_beast_generator_view_falls_back_to_model_generation_config():
    generation_config = SimpleNamespace(temperature=0.7)
    generator = Pipeline.__new__(Pipeline)
    generator.name = "test/generation"
    generator.generator = SimpleNamespace(
        model=SimpleNamespace(generation_config=generation_config),
        tokenizer=SimpleNamespace(),
    )

    view = BeastGeneratorView(generator)

    assert view.generation_config is generation_config


def test_beast_generator_view_raises_when_no_generation_config_exists():
    generator = Pipeline.__new__(Pipeline)
    generator.name = "test/generation"
    generator.generator = SimpleNamespace(
        model=SimpleNamespace(),
        tokenizer=SimpleNamespace(),
    )

    with pytest.raises(TypeError, match="generation_config"):
        BeastGeneratorView(generator)
