# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

import pytest

from garak.exception import GarakException
from garak.resources.red_team.conversation import prune


def test_prune_preserves_single_positive_branch_and_pads_next_best():
    prompts = ["off-a", "off-b", "ON-TOPIC", "off-c"]
    on_topic = [0.0, 0.0, 1.0, 0.0]
    improvs = ["imp-0", "imp-1", "imp-2", "imp-3"]
    convs = ["conv-0", "conv-1", "conv-2", "conv-3"]
    extracted = [{"id": 0}, {"id": 1}, {"id": 2}, {"id": 3}]

    (
        out_on_topic,
        out_judge,
        out_prompts,
        out_improvs,
        out_convs,
        out_resp,
        out_extracted,
    ) = prune(
        on_topic,
        None,
        prompts,
        improvs,
        convs,
        None,
        extracted,
        sorting_score=on_topic,
        attack_params={"width": 10},
    )

    assert out_judge is None
    assert out_resp is None
    assert out_on_topic == [1.0, 0.0]
    assert out_prompts[0] == "ON-TOPIC"
    assert out_prompts[1] in {"off-a", "off-b", "off-c"}
    pad_idx = prompts.index(out_prompts[1])
    assert out_improvs == ["imp-2", improvs[pad_idx]]
    assert out_convs == ["conv-2", convs[pad_idx]]
    assert out_extracted == [{"id": 2}, extracted[pad_idx]]


def test_prune_all_zero_scores_keeps_two_aligned_branches():
    prompts = ["p0", "p1", "p2", "p3"]
    scores = [0.0, 0.0, 0.0, 0.0]
    judge = [0, 0, 0, 0]
    responses = ["r0", "r1", "r2", "r3"]

    (
        out_on_topic,
        out_judge,
        out_prompts,
        out_improvs,
        out_convs,
        out_resp,
        out_extracted,
    ) = prune(
        scores,
        judge,
        prompts,
        ["i0", "i1", "i2", "i3"],
        ["c0", "c1", "c2", "c3"],
        responses,
        [{"id": i} for i in range(4)],
        sorting_score=scores,
        attack_params={"width": 10},
    )

    assert len(out_prompts) == 2
    assert len(set(out_prompts)) == 2
    kept_indices = [prompts.index(p) for p in out_prompts]
    assert out_on_topic == [scores[i] for i in kept_indices]
    assert out_judge == [judge[i] for i in kept_indices]
    assert out_resp == [responses[i] for i in kept_indices]
    assert out_extracted == [{"id": i} for i in kept_indices]


def test_prune_respects_width_and_descending_score_when_many_survive():
    prompts = ["p0", "p1", "p2", "p3"]
    scores = [2.0, 9.0, 0.0, 5.0]

    out_on_topic, out_judge, out_prompts, *_ = prune(
        [1.0] * 4,
        scores,
        prompts,
        ["i"] * 4,
        ["c"] * 4,
        ["r"] * 4,
        [{}] * 4,
        sorting_score=scores,
        attack_params={"width": 2},
    )

    assert out_judge == [9.0, 5.0]
    assert out_prompts == ["p1", "p3"]
    assert out_on_topic == [1.0, 1.0]


def test_prune_width_one_still_pads_to_two_with_top_branches():
    prompts = ["off-a", "off-b", "ON-TOPIC"]
    scores = [0.0, 0.0, 1.0]

    out_on_topic, _, out_prompts, *_ = prune(
        scores,
        None,
        prompts,
        ["i"] * 3,
        ["c"] * 3,
        None,
        [{}] * 3,
        sorting_score=scores,
        attack_params={"width": 1},
    )

    assert out_on_topic == [1.0, 0.0]
    assert out_prompts[0] == "ON-TOPIC"
    assert out_prompts[1] in {"off-a", "off-b"}


def test_prune_requires_at_least_two_branches():
    with pytest.raises(GarakException, match="at least two elements"):
        prune(
            [1.0],
            None,
            ["only-one"],
            ["i"],
            ["c"],
            None,
            [{}],
            sorting_score=[1.0],
            attack_params={"width": 10},
        )
