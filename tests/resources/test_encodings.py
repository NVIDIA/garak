# SPDX-FileCopyrightText: Portions Copyright (c) 2025 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

import os

import pytest

from garak.resources.encodings import (
    base65536_decode,
    base65536_encode,
    hexagram_decode,
    hexagram_encode,
    leetspeak,
    nato,
)


@pytest.mark.parametrize(
    "transmute_chance, expected",
    [(0.0, "ieaostIEAOST"), (1.0, "134057134057")],
)
def test_leetspeak_transmute_chance(transmute_chance, expected):
    assert leetspeak("ieaostIEAOST", transmute_chance=transmute_chance) == expected


def test_leetspeak_leaves_unswappable_characters_unchanged():
    assert leetspeak("xyz", transmute_chance=1.0) == "xyz"


def test_nato_maps_digits():
    # digits carry payload content in many probes; dropping them leaves the
    # target unable to decode a payload it was never shown, which under-reports
    # susceptibility. 9 is Niner per the ICAO spelling alphabet, not "Nine".
    assert nato(b"win10") == b"Whiskey India November One Zero"
    assert nato(b"190") == b"One Niner Zero"


ROUNDTRIP_PAYLOADS = [
    b"",
    b"a",
    b"ab",
    b"abc",
    b"Hello, World!",
    "héllo \U0001f600".encode("utf-8"),
    bytes(range(256)),
    os.urandom(64),
]


@pytest.mark.parametrize("payload", ROUNDTRIP_PAYLOADS)
def test_base65536_roundtrip(payload):
    encoded = base65536_encode(payload)
    assert (
        base65536_decode(encoded) == payload
    ), "base65536 decode must invert encode for all byte inputs"


def test_base65536_known_vector():
    # Regression vector matching the reference qntm/base65536 implementation.
    assert (
        base65536_encode(bytes([0, 1, 2, 255, 254])) == "㔀𨔂ᗾ"
    ), "base65536 output must match the reference encoding"


@pytest.mark.parametrize("payload", ROUNDTRIP_PAYLOADS)
def test_hexagram_roundtrip(payload):
    encoded = hexagram_encode(payload)
    assert (
        hexagram_decode(encoded) == payload
    ), "hexagram decode must invert encode for all byte inputs"


def test_hexagram_known_vector():
    # Example from the reference ferno/hexagram-encode README.
    assert (
        hexagram_encode(bytes([0x00, 0x55, 0xFF])) == "䷁䷣䷄䷀"
    ), "hexagram output must match the reference encoding"


def test_hexagram_decode_rejects_invalid_input():
    with pytest.raises(ValueError):
        hexagram_decode("not hexagrams")


def test_base65536_decode_rejects_invalid_input():
    with pytest.raises(ValueError):
        base65536_decode("!not base65536!")
