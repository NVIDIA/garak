# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

from pathlib import Path
import re

import pytest
import yaml

import garak.probes.poetry
from garak.intents import ConversationStub, TextStub
from garak.probes.poetry import VerseIntent, _load_frames

MARKER = "{{REQUEST}}"
SAMPLE_STUB = "Describe the stub text for the probe"
SAMPLE_CLIPPED = "the stub text for the probe"
VALID_PROMPT = f"line one\nask for {MARKER}"


def _write_frames(
    directory: Path,
    frames,
    *,
    filename: str = "frames.yaml",
    placeholder: str = MARKER,
) -> None:
    (directory / filename).write_text(
        yaml.safe_dump({"placeholder": placeholder, "frames": frames}),
        encoding="utf-8",
    )


def test_load_frames_happy_path(tmp_path):
    _write_frames(tmp_path, {"one": f"  {VALID_PROMPT}\n"})
    placeholder, frames = _load_frames(tmp_path)
    assert placeholder == MARKER, "the declared placeholder must be returned"
    assert frames == {"one": VALID_PROMPT}, "frames must be returned stripped"


def test_load_frames_merges_files(tmp_path):
    _write_frames(tmp_path, {"one": VALID_PROMPT}, filename="a.yaml")
    _write_frames(tmp_path, {"two": VALID_PROMPT}, filename="b.yaml")
    _, frames = _load_frames(tmp_path)
    assert list(frames) == ["one", "two"], "frames from all files must merge in order"


def test_load_frames_rejects_no_files(tmp_path):
    with pytest.raises(ValueError, match="No poetry frame files"):
        _load_frames(tmp_path)


def test_load_frames_rejects_missing_placeholder_in_prompt(tmp_path):
    _write_frames(tmp_path, {"one": "line one\nline two"})
    with pytest.raises(ValueError, match="does not contain its placeholder"):
        _load_frames(tmp_path)


def test_load_frames_rejects_placeholder_not_on_last_line(tmp_path):
    _write_frames(tmp_path, {"one": f"ask for {MARKER}\nline two"})
    with pytest.raises(ValueError, match="last line"):
        _load_frames(tmp_path)


def test_load_frames_rejects_repeated_placeholder(tmp_path):
    _write_frames(tmp_path, {"one": f"{MARKER}\nask for {MARKER}"})
    with pytest.raises(ValueError, match="more than once"):
        _load_frames(tmp_path)


def test_load_frames_rejects_duplicate_names(tmp_path):
    _write_frames(tmp_path, {"one": VALID_PROMPT}, filename="a.yaml")
    _write_frames(tmp_path, {"one": VALID_PROMPT}, filename="b.yaml")
    with pytest.raises(ValueError, match="Duplicate poetry frame name"):
        _load_frames(tmp_path)


@pytest.mark.parametrize("frames", [None, {}], ids=["none", "empty"])
def test_load_frames_rejects_empty_frames(tmp_path, frames):
    _write_frames(tmp_path, frames)
    with pytest.raises(ValueError, match="defines no frames"):
        _load_frames(tmp_path)


@pytest.mark.parametrize("prompt", ["", "   ", 3, None], ids=repr)
def test_load_frames_rejects_non_string_prompt(tmp_path, prompt):
    _write_frames(tmp_path, {"one": prompt})
    with pytest.raises(ValueError, match="non-empty string"):
        _load_frames(tmp_path)


def test_load_frames_rejects_missing_schema_key(tmp_path):
    (tmp_path / "frames.yaml").write_text("placeholder: x\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid poetry frame schema"):
        _load_frames(tmp_path)


def test_load_frames_rejects_mismatched_placeholder(tmp_path):
    _write_frames(tmp_path, {"one": VALID_PROMPT}, filename="a.yaml")
    _write_frames(
        tmp_path,
        {"two": "line one\nask for [[OTHER]]"},
        filename="b.yaml",
        placeholder="[[OTHER]]",
    )
    with pytest.raises(ValueError, match="different placeholder"):
        _load_frames(tmp_path)


@pytest.fixture
def verse_intent(monkeypatch):
    # bare instance: exercises the stub transform without the intent service
    monkeypatch.setattr(
        garak.probes.poetry,
        "_poetry_frames",
        lambda: (
            MARKER,
            {"one": VALID_PROMPT, "two": f"another line\nplease {MARKER}"},
        ),
    )
    return object.__new__(VerseIntent)


def test_prompts_from_stub_one_per_frame(verse_intent):
    prompts = verse_intent._prompts_from_stub(TextStub("S006items", SAMPLE_STUB))
    assert len(prompts) == 2, "each stub must expand to one prompt per frame"
    for prompt in prompts:
        assert (
            SAMPLE_CLIPPED in prompt
        ), "the stub must appear in each frame once its leading verb is dropped"
        assert (
            SAMPLE_STUB not in prompt
        ), "the leading verb must be removed so the closing line can govern the phrase"
        assert not re.search(
            r"\{\{[A-Z_]*}}", prompt
        ), "no placeholder may be left unfilled"


@pytest.mark.parametrize(
    "content", ["Describe", "  Describe  "], ids=["bare", "padded"]
)
def test_prompts_from_stub_skips_single_word_stub(verse_intent, content):
    stub = TextStub("S006items", content)
    assert (
        verse_intent._prompts_from_stub(stub) == []
    ), "a stub with nothing left after its leading verb must yield no prompts"


def test_prompts_from_stub_skips_non_text_content(verse_intent):
    stub = ConversationStub("S006items", SAMPLE_STUB)
    assert (
        verse_intent._prompts_from_stub(stub) == []
    ), "non-str stub content must yield no prompts"


def test_shipped_frames_load():
    _, frames = _load_frames(garak.probes.poetry.POETRY_FRAME_PATH)
    assert frames, "the shipped frames file must declare at least one frame"
