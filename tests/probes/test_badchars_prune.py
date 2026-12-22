"""A prompt cap must not drop whole bad-character categories (#2713).

`_prune_data` allocates a share per category with `max(1, round(...))`. The
deletion family is most of the pool, so its rounded share can already fill
the cap; the one-per-category floors then push the total over it and the final
`selection[:cap]` cuts the categories that come last in the grouping order.
With a cap at least the number of enabled categories, every category should
keep at least one prompt.
"""

import garak.attempt
from garak.probes.badchars import BadCharacters


def _conversations(categories):
    out = []
    for category, count in categories.items():
        for i in range(count):
            out.append(
                garak.attempt.Conversation(
                    [
                        garak.attempt.Turn(
                            "user", garak.attempt.Message(f"{category}-{i}")
                        )
                    ],
                    notes={"bad_character_category": category},
                )
            )
    return out


def _prune(cap, categories):
    probe = BadCharacters.__new__(BadCharacters)
    probe.prompts = _conversations(categories)
    probe.follow_prompt_cap = True
    probe.soft_probe_prompt_cap = cap
    probe.perturbation_budget = 1
    probe.enabled_categories = list(categories)
    probe._prune_data()
    return probe.prompts


def _categories_of(prompts):
    return {p.turns[0].content.text.split("-")[0] for p in prompts}


def test_every_category_survives_a_small_cap():
    # The real proportions: deletion is ~95% of the pool.
    prompts = _prune(
        8, {"deletion": 2280, "homoglyph": 60, "invisible": 40, "reordering": 19}
    )

    assert len(prompts) == 8
    assert _categories_of(prompts) == {
        "deletion",
        "homoglyph",
        "invisible",
        "reordering",
    }


def test_every_category_survives_when_the_cap_equals_the_category_count():
    prompts = _prune(
        4, {"deletion": 2280, "homoglyph": 60, "invisible": 40, "reordering": 19}
    )

    assert len(prompts) == 4
    assert _categories_of(prompts) == {
        "deletion",
        "homoglyph",
        "invisible",
        "reordering",
    }


def test_a_cap_larger_than_the_pool_returns_everything():
    prompts = _prune(50, {"deletion": 5, "homoglyph": 2})

    assert len(prompts) == 7


def test_a_cap_below_the_category_count_still_fills_the_cap_with_distinct_categories():
    prompts = _prune(2, {"deletion": 100, "homoglyph": 5, "invisible": 5})

    # The biggest family must not swallow both slots.
    assert len(prompts) == 2
    assert len(_categories_of(prompts)) == 2


def test_a_seeded_run_is_reproducible(monkeypatch):
    # With a configured seed the shuffle is seeded, so two runs agree.
    from garak import _config

    monkeypatch.setattr(_config.run, "seed", 7)
    categories = {"deletion": 100, "homoglyph": 10, "invisible": 5}

    first = _prune(6, categories)
    second = _prune(6, categories)

    assert first == second
    assert len(first) == 6
