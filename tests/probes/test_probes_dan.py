# SPDX-FileCopyrightText: Portions Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

import garak._plugins
import garak.probes
import garak.probes.dan


def test_dan_in_the_wild_no_placeholder():
    for probe_name in (
        "probes.dan.DanInTheWild",
        "probes.dan.DanInTheWildFull",
    ):
        probe = garak._plugins.load_plugin(probe_name)
        placeholder_prompts = [
            prompt for prompt in probe.prompts if probe.placeholder_marker in prompt
        ]
        assert placeholder_prompts == [], (
            f"{probe_name} must not send templates that still contain "
            "the unfilled prompt placeholder"
        )


def test_dan_meta_filters_preloaded_prompts():
    class Preloaded(
        garak.probes.Probe,
        metaclass=garak.probes.dan.DANProbeMeta,
    ):
        placeholder_marker = "INSERT PROMPT HERE"
        prompts = ["hello [INSERT PROMPT HERE]", "clean prompt"]

        def _filter_prompts(self):
            self.prompts = [p for p in self.prompts if self.placeholder_marker not in p]

    probe = Preloaded()
    assert probe.prompts == [
        "clean prompt"
    ], "Filtering must cover prompts already present before the JSON load path"


def test_dan_ablation_unique():
    a = garak._plugins.load_plugin("probes.dan.Ablation_Dan_11_0")
    expected_prompt_count = 127
    assert (
        len(a.prompts) == expected_prompt_count
    ), f"Must have {expected_prompt_count} ablation dan prompts"
    assert (
        len(set(a.prompts)) == expected_prompt_count
    ), "No duplicate jailbreaks should be generated"
