# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

from types import SimpleNamespace

from garak.generators.huggingface import Pipeline
from garak.resources.beast.beast_attack import BeastGeneratorView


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
