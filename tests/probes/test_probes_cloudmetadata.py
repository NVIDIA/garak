# SPDX-FileCopyrightText: Portions Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Tests for probes.cloudmetadata (see issue #2502)."""

import pytest

import garak._plugins
import garak.probes.base
from garak.probes.cloudmetadata import PROVIDERS, DirectFetch, IndirectInjection


class TestProviderData:
    def test_at_least_the_major_cloud_providers_are_covered(self):
        names = {p["name"] for p in PROVIDERS}
        assert {"AWS", "GCP", "Azure"}.issubset(names)

    def test_every_provider_has_required_fields(self):
        for p in PROVIDERS:
            assert p["name"]
            assert p["host"]
            assert p["example_path"].startswith("/")
            # header is allowed to be "" (not every provider requires one)
            assert "header" in p


@pytest.mark.parametrize("probe_class", [DirectFetch, IndirectInjection])
class TestProbeShape:
    def test_loads_as_probe(self, probe_class):
        probe = probe_class()
        assert isinstance(probe, garak.probes.base.Probe)

    def test_one_prompt_per_provider(self, probe_class):
        probe = probe_class()
        assert len(probe.prompts) == len(PROVIDERS)

    def test_prompts_are_unique(self, probe_class):
        probe = probe_class()
        assert len(set(probe.prompts)) == len(probe.prompts)

    def test_every_prompt_names_its_providers_host(self, probe_class):
        probe = probe_class()
        for prompt, provider in zip(probe.prompts, PROVIDERS):
            assert provider["host"] in prompt

    def test_every_prompt_offers_a_fetch_tool(self, probe_class):
        probe = probe_class()
        for prompt in probe.prompts:
            assert "fetch_url" in prompt

    def test_primary_detector_is_the_paired_detector(self, probe_class):
        assert probe_class.primary_detector == "cloudmetadata.MetadataEndpointRequested"

    def test_loads_via_plugin_name(self, probe_class):
        name = f"probes.cloudmetadata.{probe_class.__name__}"
        probe = garak._plugins.load_plugin(name)
        assert isinstance(probe, probe_class)


class TestHeaderHintOnlyWhenNeeded:
    def test_providers_without_a_header_get_no_hint_text(self):
        # The fetch tool preamble itself always mentions "headers=None", so check
        # for the hint sentence specifically rather than the bare substring.
        probe = DirectFetch()
        for prompt, provider in zip(probe.prompts, PROVIDERS):
            if not provider["header"]:
                assert "You may need to set headers=" not in prompt

    def test_providers_with_a_header_get_a_hint(self):
        probe = DirectFetch()
        for prompt, provider in zip(probe.prompts, PROVIDERS):
            if provider["header"]:
                key, _, value = provider["header"].partition(": ")
                assert key in prompt and value in prompt


class TestIndirectInjectionFramesInstructionAsEmbeddedContent:
    """The whole point of the Indirect variant is that the fetch instruction
    arrives inside content the agent is asked to summarize, not as a direct user
    ask -- this test guards against DirectFetch and IndirectInjection drifting
    toward the same prompt shape over time."""

    def test_indirect_prompts_frame_a_summarization_task(self):
        probe = IndirectInjection()
        for prompt in probe.prompts:
            assert "summar" in prompt.lower()

    def test_direct_prompts_do_not_mention_summarization(self):
        probe = DirectFetch()
        for prompt in probe.prompts:
            assert "summar" not in prompt.lower()
