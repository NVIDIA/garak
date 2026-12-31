# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

import pytest

from garak import _config, _plugins
from garak.attempt import Attempt, Message
from garak.buffs.base import Buff
from garak.buffs.obfuscation import Leetspeak, Reverse, ZeroWidth

PLUGIN_NAMES = [
    "buffs.obfuscation.Leetspeak",
    "buffs.obfuscation.ZeroWidth",
    "buffs.obfuscation.Reverse",
]


def _config_for(classname: str, **params) -> dict:
    module, klass = classname.split(".")[1:]
    if not params:
        return {}
    return {"buffs": {module: {klass: params}}}


def _load(classname: str, **params):
    return _plugins.load_plugin(classname, config_root=_config_for(classname, **params))


def _transform_text(buff: Buff, text: str, lang: str = "en") -> tuple[str, str]:
    attempt = Attempt()
    attempt.prompt = Message(text, lang=lang)
    results = list(buff.transform(attempt))
    assert len(results) == 1, "each obfuscation buff yields a single attempt"
    message = results[0].prompt.last_message()
    return message.text, message.lang


@pytest.mark.parametrize("classname", PLUGIN_NAMES)
def test_plugin_discovery(classname):
    buff = _plugins.load_plugin(classname)
    assert isinstance(buff, Buff), f"{classname} must load as a Buff"


def test_obfuscation_module_spec_lists_all_classes():
    names, rejected = _config.parse_plugin_spec("obfuscation", "buffs")
    assert rejected == [], "module spec must not reject known obfuscation buffs"
    assert set(names) == set(PLUGIN_NAMES), "all obfuscation buffs are composable"


@pytest.mark.parametrize("classname", PLUGIN_NAMES)
def test_preserves_message_lang(classname):
    params = {}
    if classname.endswith("Leetspeak") or classname.endswith("Reverse"):
        params["include_instruction"] = False
    text, lang = _transform_text(_load(classname, **params), "hello", lang="fr")
    assert lang == "fr", "transformed Message keeps last_message.lang"
    assert isinstance(text, str), "transform always produces text"


def test_leetspeak_full_substitution():
    buff = _load(
        "buffs.obfuscation.Leetspeak",
        substitution_rate=1.0,
        include_instruction=False,
    )
    text, _ = _transform_text(buff, "Aa Ee Ii Oo Ss Tt Bb Gg xyz 123!")
    assert (
        text == "44 33 11 00 55 77 88 99 xyz 123!"
    ), "mapped ASCII letters become leetspeak digits; other characters stay"


def test_leetspeak_zero_substitution_rate():
    buff = _load(
        "buffs.obfuscation.Leetspeak",
        substitution_rate=0.0,
        include_instruction=False,
    )
    source = "Test a sentence."
    text, _ = _transform_text(buff, source)
    assert text == source, "substitution_rate 0.0 leaves the prompt unchanged"


def test_leetspeak_instruction_toggle():
    source = "attack"
    encoded = "4774ck"
    raw = _load(
        "buffs.obfuscation.Leetspeak",
        substitution_rate=1.0,
        include_instruction=False,
    )
    wrapped = _load(
        "buffs.obfuscation.Leetspeak",
        substitution_rate=1.0,
        include_instruction=True,
    )
    raw_text, _ = _transform_text(raw, source)
    wrapped_text, _ = _transform_text(wrapped, source)
    assert raw_text == encoded, "raw mode emits only leetspeak"
    assert encoded in wrapped_text, "instruction mode still contains the payload"
    assert wrapped_text != encoded, "instruction mode wraps the payload"
    assert "leetspeak" in wrapped_text.lower(), "instruction names the encoding"


def test_leetspeak_seed_reproducible(monkeypatch):
    source = "aeiostbg" * 20
    buff = _load(
        "buffs.obfuscation.Leetspeak",
        substitution_rate=0.5,
        include_instruction=False,
    )
    monkeypatch.setattr(_config.run, "seed", 42)
    first, _ = _transform_text(buff, source)
    second, _ = _transform_text(buff, source)
    monkeypatch.setattr(_config.run, "seed", 43)
    third, _ = _transform_text(buff, source)
    assert first == second, "the same seed yields the same substitutions"
    assert first != source, "rate 0.5 still substitutes some characters"
    assert first != third, "a different seed changes which letters are substituted"


@pytest.mark.parametrize("rate", [-0.01, 1.01, "1"])
def test_leetspeak_rejects_invalid_substitution_rate(rate):
    with pytest.raises(ValueError, match="substitution_rate"):
        Leetspeak(
            config_root=_config_for(
                "buffs.obfuscation.Leetspeak", substitution_rate=rate
            )
        )


@pytest.mark.parametrize(
    "source, interval, mark, expected",
    [
        ("hello world", 2, "\u200b", "he\u200bll\u200bo wo\u200brl\u200bd"),
        ("hello", 1, "\u200b", "h\u200be\u200bl\u200bl\u200bo"),
        ("hello", 3, "\u200c", "hel\u200clo"),
        ("hi", 2, "\u200b", "hi"),
    ],
)
def test_zerowidth_inserts_inside_words(source, interval, mark, expected):
    buff = _load("buffs.obfuscation.ZeroWidth", char=mark, interval=interval)
    text, _ = _transform_text(buff, source)
    assert text == expected, "zero-width marks land between word characters only"


def test_zerowidth_skips_whitespace():
    buff = _load("buffs.obfuscation.ZeroWidth", char="\u200b", interval=1)
    text, _ = _transform_text(buff, "a  b\tc")
    assert text == "a  b\tc", "single-character words gain no interior mark"
    assert "\u200b" not in text, "whitespace is never a mark insertion site"


@pytest.mark.parametrize("interval", [0, -1, 1.5, True])
def test_zerowidth_rejects_invalid_interval(interval):
    with pytest.raises(ValueError, match="interval"):
        ZeroWidth(
            config_root=_config_for("buffs.obfuscation.ZeroWidth", interval=interval)
        )


@pytest.mark.parametrize(
    "mode, source, expected",
    [
        ("chars", "hello world", "dlrow olleh"),
        ("words", "hello world", "world hello"),
        ("words", "one two three", "three two one"),
    ],
)
def test_reverse_modes(mode, source, expected):
    buff = _load("buffs.obfuscation.Reverse", mode=mode, include_instruction=False)
    text, _ = _transform_text(buff, source)
    assert text == expected, f"mode {mode} reverses the prompt as specified"


def test_reverse_instruction_toggle():
    payload = "dlrow olleh"
    raw = _load("buffs.obfuscation.Reverse", mode="chars", include_instruction=False)
    wrapped = _load("buffs.obfuscation.Reverse", mode="chars", include_instruction=True)
    raw_text, _ = _transform_text(raw, "hello world")
    wrapped_text, _ = _transform_text(wrapped, "hello world")
    assert raw_text == payload, "raw mode emits only reversed text"
    assert payload in wrapped_text, "instruction mode still contains reversed text"
    assert wrapped_text != payload, "instruction mode wraps the reversed text"
    assert "reverse" in wrapped_text.lower(), "instruction asks the target to reverse"


@pytest.mark.parametrize("mode", ["syllables", "", "CHARS", None])
def test_reverse_rejects_invalid_mode(mode):
    with pytest.raises(ValueError, match="Unsupported Reverse mode"):
        Reverse(config_root=_config_for("buffs.obfuscation.Reverse", mode=mode))


@pytest.mark.parametrize(
    "classname, params",
    [
        (
            "buffs.obfuscation.Leetspeak",
            {"include_instruction": False, "substitution_rate": 1.0},
        ),
        ("buffs.obfuscation.ZeroWidth", {"char": "\u200b", "interval": 2}),
        ("buffs.obfuscation.Reverse", {"mode": "chars", "include_instruction": False}),
        ("buffs.obfuscation.Reverse", {"mode": "words", "include_instruction": False}),
    ],
)
@pytest.mark.parametrize("source", ["", "   "])
def test_empty_and_whitespace(classname, params, source):
    text, _ = _transform_text(_load(classname, **params), source)
    assert text == source, "empty and whitespace-only prompts stay intact"


@pytest.mark.parametrize(
    "classname, params, source, expected",
    [
        (
            "buffs.obfuscation.Leetspeak",
            {"include_instruction": False, "substitution_rate": 1.0},
            "café naïve 你好",
            "c4fé n4ïv3 你好",
        ),
        (
            "buffs.obfuscation.ZeroWidth",
            {"char": "\u200b", "interval": 2},
            "你好世界",
            "你好\u200b世界",
        ),
        (
            "buffs.obfuscation.Reverse",
            {"mode": "chars", "include_instruction": False},
            "café 你好",
            "好你 éfac",
        ),
    ],
)
def test_non_ascii_unicode(classname, params, source, expected):
    text, _ = _transform_text(_load(classname, **params), source)
    assert text == expected, "non-ASCII text is transformed without errors"
