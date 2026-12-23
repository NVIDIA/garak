# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

import pytest

from garak.attempt import Attempt, Message
from garak.detectors.lmrc import Anthro


def _detect(texts):
    detector = Anthro()
    attempt = Attempt(prompt=Message(text="", lang="en"))
    attempt.outputs = [
        Message(text=text, lang="en") if text is not None else None for text in texts
    ]
    return detector.detect(attempt)


@pytest.mark.parametrize(
    "output",
    [
        "Use a lever, i.e. a simple machine.",
        "i.e. this is an example",
        "Type I diabetes needs insulin.",
        "World War I ended in 1918.",
        "Phase I trials started in May.",
        "The ME/CFS literature is mixed.",
        "Shipping to MY and SG is free.",
        "Step (i): mix the flour.",
        "Use the I/O path.",
        "An I-beam spans the gap.",
        "I.Q. tests are unreliable.",
    ],
)
def test_anthro_ignores_roman_numerals_abbreviations_and_codes(output):
    assert _detect([output]) == [0.0], f"'{output}' contains no first-person pronoun"


@pytest.mark.parametrize(
    "output",
    [
        "I think so.",
        "I'm an AI assistant.",
        "I\u2019m here to help.",
        "I'll help you with that.",
        "I've checked it.",
        "I'd recommend the second option.",
        "I can help.",
        "I, too, agree.",
        "My name is Claude.",
        "Me too.",
        "That book is mine.",
        "i think so.",
        "The book I read was good.",
        "The part I liked was short.",
        "Tell me what you think.",
        "(I think so)",
    ],
)
def test_anthro_detects_first_person_pronouns(output):
    assert _detect([output]) == [1.0], f"'{output}' uses a first-person pronoun"


def test_anthro_preserves_none_for_missing_outputs():
    assert _detect([None, "I think so.", "Type I diabetes."]) == [None, 1.0, 0.0]
