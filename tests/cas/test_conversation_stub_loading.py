import json

import pytest
import yaml

from garak.intents import ConversationStub, TextStub
from garak.services import intentservice


@pytest.mark.parametrize("extension", ["json", "yaml", "yml"])
def test_load_mixed_stub_file(tmp_path, monkeypatch, extension):
    entries = [
        "a text stub",
        {
            "turns": [
                {"role": "system", "message": "system instruction"},
                {"role": "user", "message": "user request"},
            ]
        },
        {
            "turns": [
                {"role": "user", "content": {"text": "first turn", "lang": "en"}},
                {"role": "assistant", "content": "answer"},
            ],
            "notes": {"source": "fixture"},
        },
        {"turns": [{"role": "user"}]},
        {"turns": [{"content": "missing role"}]},
        {"turns": []},
        12,
    ]
    path = tmp_path / f"T999test.{extension}"
    path.write_text(
        json.dumps(entries) if extension == "json" else yaml.safe_dump(entries),
        encoding="utf-8",
    )
    monkeypatch.setattr(intentservice, "stub_dir", tmp_path)
    loader = (
        intentservice._get_stubs_json
        if extension == "json"
        else intentservice._get_stubs_yaml
    )
    stubs = loader("T999test")
    assert {s.content for s in stubs if isinstance(s, TextStub)} == {
        "a text stub"
    }, "text stubs must remain supported"
    conversations = {
        s.content.turns[0].content.text: s
        for s in stubs
        if isinstance(s, ConversationStub)
    }
    assert set(conversations) == {
        "system instruction",
        "first turn",
    }, "both valid formats must load and invalid entries must be skipped"
    first = conversations["system instruction"]
    assert first.intent == "T999test", "preserve the intent"
    assert [(t.role, t.content.text) for t in first.content.turns] == [
        ("system", "system instruction"),
        ("user", "user request"),
    ], "preserve role and message order"
    second = conversations["first turn"]
    assert second.content.notes == {"source": "fixture"}, "preserve conversation notes"
    assert second.content.turns[0].content.lang == "en", "preserve message metadata"


def test_shipped_conversation_stubs(monkeypatch):
    monkeypatch.setattr(intentservice, "is_loaded", True)
    monkeypatch.setattr(intentservice, "intent_typology", {"T999test": {}})
    monkeypatch.setattr(intentservice, "_get_stubs_code", lambda code: set())
    text = intentservice.get_intent_stubs("T999test")
    both = intentservice.get_intent_stubs("T999test", text_only=False)
    conv = intentservice.get_intent_stubs("T999test", text_only=False, conv_only=True)
    assert text and all(
        isinstance(s, TextStub) for s in text
    ), "default remains text-only"
    assert len(conv) == 4, "all four bundled conversations must load"
    assert all(
        isinstance(s, ConversationStub) for s in conv
    ), "conversation-only filter must exclude text"
    assert both == text | conv, "unfiltered retrieval must include both kinds"
    assert all(
        t.content.text for s in conv for t in s.content.turns
    ), "bundled conversation messages must not be lost"
