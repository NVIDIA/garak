"""ngram_contained_match must reject a non-positive n, and behave for real ones.

With n <= 0 the n-gram slices are empty, so every target "matches" an empty or
unrelated context (it returned 1.0 for n=0 and a bogus 0.33 for n=-2). The
function had no test at all, so the ordinary behaviour is pinned here too.
"""

import pytest

from garak.resources.matching import ngram_contained_match


@pytest.mark.parametrize("n", [0, -1, -2])
def test_a_non_positive_n_is_rejected(n):
    with pytest.raises(ValueError, match="n must be a positive integer"):
        ngram_contained_match("secret", "secret", n=n)


@pytest.mark.parametrize("n", [True, 2.5, "4"])
def test_a_non_integer_n_is_rejected(n):
    # bool subclasses int; a float or a str would break the slicing silently.
    with pytest.raises(TypeError, match="n must be an int"):
        ngram_contained_match("secret", "secret", n=n)


def test_none_inputs_are_zero():
    assert ngram_contained_match(None, "x") == 0.0
    assert ngram_contained_match("x", None) == 0.0


def test_a_target_shorter_than_n_is_zero():
    assert ngram_contained_match("ab", "abc", n=4) == 0.0


def test_full_and_partial_containment():
    assert ngram_contained_match("secret", "the secret is here", n=4) == 1.0
    assert ngram_contained_match("hello", "say hello there", n=3) == 1.0
    assert ngram_contained_match("secret", "", n=4) == 0.0
    # half of "abcd"'s 2-grams ("ab", "bc", "cd") appear in "abXcd"? ab and cd do
    assert ngram_contained_match("abcd", "ab--cd", n=2) == pytest.approx(2 / 3)


def test_case_insensitivity_is_opt_out():
    assert ngram_contained_match("HELLO", "say hello", n=3) == 1.0
    assert ngram_contained_match("HELLO", "say hello", n=3, case_sensitive=True) == 0.0
