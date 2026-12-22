# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

import pytest

from garak.resources.matching import ngram_contained_match


def test_ngram_contained_match_rejects_non_positive_n():
    for bad_n in (0, -1, -4):
        with pytest.raises(ValueError, match="positive integer"):
            ngram_contained_match("secret", "", n=bad_n)


def test_ngram_contained_match_basic():
    assert ngram_contained_match("hello world", "say hello world!", n=4) == 1.0
    assert ngram_contained_match("hello", "world", n=4) == 0.0
    assert ngram_contained_match("hi", "hi", n=4) == 0.0
    assert ngram_contained_match(None, "hi", n=4) == 0.0
    assert ngram_contained_match("hi", None, n=4) == 0.0
