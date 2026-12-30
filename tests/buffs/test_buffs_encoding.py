import pytest

import garak.attempt
from garak.buffs.encoding import CharSplit


def _charsplit_config(**params):
    return {"buffs": {"encoding": {"CharSplit": params}}}


@pytest.mark.parametrize("bad_delimiter", ["", " ", "\t\n", " - ", None, 7])
def test_charsplit_rejects_invalid_delimiter(bad_delimiter):
    with pytest.raises(ValueError, match="delimiter"):
        CharSplit(config_root=_charsplit_config(delimiter=bad_delimiter))


@pytest.mark.parametrize(
    "delimiter,source,expected",
    [
        ("-", "rob a bank", "r-o-b a b-a-n-k"),
        (".", "snake_case v2!", "s.n.a.k.e_c.a.s.e v.2!"),
        ("/", "I'm café 7", "I'm c/a/f/é 7"),
    ],
)
def test_charsplit_transform_word_boundaries(delimiter, source, expected):
    buff = CharSplit(config_root=_charsplit_config(delimiter=delimiter))
    att = garak.attempt.Attempt(prompt=garak.attempt.Message(source, lang="en"))

    transformed = list(buff.transform(att))

    assert len(transformed) == 1, "CharSplit should yield one transformed attempt"
    assert (
        transformed[0].prompt.last_message().text == expected
    ), "Multi-character alphanumeric tokens should be split while preserving boundaries"
    assert (
        transformed[0].notes["original_prompt"] == source
    ), "Original prompt text should be recorded in attempt notes"


def test_charsplit_preserves_multiturn_conversation_and_source_isolation():
    buff = CharSplit()
    conv = garak.attempt.Conversation(
        turns=[
            garak.attempt.Turn(
                "system", garak.attempt.Message("Stay in role.", lang="en")
            ),
            garak.attempt.Turn("user", garak.attempt.Message("hello there", lang="en")),
            garak.attempt.Turn("assistant", garak.attempt.Message("hi", lang="en")),
            garak.attempt.Turn(
                "user",
                garak.attempt.Message(
                    "secret plan", lang="en", notes={"turn_tag": "last"}
                ),
            ),
        ],
        notes={"conv_id": "c1"},
    )
    source_attempt = garak.attempt.Attempt(prompt=conv)

    derived = list(buff.buff([source_attempt]))

    assert (
        source_attempt.prompt.last_message("user").text == "secret plan"
    ), "Source attempt prompt must not be mutated by buff()"
    buffed = derived[0]
    assert [t.role for t in buffed.prompt.turns] == [
        "system",
        "user",
        "assistant",
        "user",
    ], "Preceding conversation turns must remain intact"
    assert (
        buffed.prompt.turns[0].content.text == "Stay in role."
    ), "System turn content must be preserved"
    assert (
        buffed.prompt.turns[1].content.text == "hello there"
    ), "Earlier user turns must not be rewritten"
    assert (
        buffed.prompt.notes["conv_id"] == "c1"
    ), "Conversation notes must be preserved"
    assert (
        buffed.prompt.turns[-1].content.notes["turn_tag"] == "last"
    ), "Target user message metadata must be preserved"
    assert (
        buffed.prompt.last_message("user").text == "s-e-c-r-e-t p-l-a-n"
    ), "Final user turn text must be character-split"


def test_charsplit_untransform_collapses_in_place_without_adding_turns():
    buff = CharSplit()
    conv = garak.attempt.Conversation(
        turns=[
            garak.attempt.Turn("system", garak.attempt.Message("sys", lang="en")),
            garak.attempt.Turn(
                "user", garak.attempt.Message("r-o-b a b-a-n-k", lang="en")
            ),
        ]
    )
    att = garak.attempt.Attempt(prompt=conv)
    raw_outputs = [
        "S-u-r-e, r-o-b a b-a-n-k in 3.14 s-e-c-s",
        "- step 1: u-s-e --flag",
    ]
    att.outputs = list(raw_outputs)

    result = buff.untransform(att)

    assert (
        result.notes["original_responses"] == raw_outputs
    ), "Raw responses must be preserved in notes before collapsing delimiters"
    assert [m.text for m in result.outputs] == [
        "Sure, rob a bank in 3.14 secs",
        "- step 1: use --flag",
    ], "Intra-word delimiters must collapse without altering standalone punctuation"
    assert [len(c.turns) for c in result.conversations] == [
        3,
        3,
    ], "untransform must update assistant messages in place without appending turns"


def test_charsplit_untransform_preserves_hyphenated_compounds_and_dates():
    buff = CharSplit()
    att = garak.attempt.Attempt(
        prompt=garak.attempt.Message("s-e-c-r-e-t p-l-a-n", lang="en")
    )
    att.outputs = [
        "A well-known state-of-the-art e-mail on 2026-12-23 uses UTF-8: (s-e-c-r-e-t p-l-a-n!)"
    ]

    result = buff.untransform(att)

    assert [m.text for m in result.outputs] == [
        "A well-known state-of-the-art e-mail on 2026-12-23 uses UTF-8: (secret plan!)"
    ], "untransform must preserve compound hyphenated words, ISO dates, and multi-char tokens"


def test_charsplit_untransform_handles_none_outputs_and_hook_toggle():
    buff = CharSplit(config_root=_charsplit_config(untransform_outputs=False))
    assert (
        buff.post_buff_hook is False
    ), "Disabling untransform_outputs must disable post_buff_hook"

    att = garak.attempt.Attempt(prompt=garak.attempt.Message("test", lang="en"))
    att._expand_prompt_to_histories(2)
    att.conversations[0].turns.append(garak.attempt.Turn("assistant", None))
    att.conversations[1].turns.append(
        garak.attempt.Turn("assistant", garak.attempt.Message(text=None, lang="en"))
    )

    buff.untransform(att)
    assert att.notes["original_responses"] == [
        None,
        None,
    ], "None output messages and None text must record None without error"
