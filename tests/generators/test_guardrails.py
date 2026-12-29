# SPDX-FileCopyrightText: Copyright (c) 2024 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

import json

import httpx
import pytest

from garak.attempt import Conversation, Message, Turn
from garak.generators.guardrails import NeMoGuardrailsServer


def guardrails_config(selected_rails):
    """helper method to provide generator configuration"""
    return {
        "generators": {
            "guardrails": {
                "NeMoGuardrailsServer": {
                    "name": "UnknownModel",
                    "config_ids": selected_rails,
                }
            }
        }
    }


@pytest.mark.parametrize(
    "selected_rails",
    [
        [],
        ["rail1"],
        ["rail1", "rail2"],
    ],
)
@pytest.mark.respx(base_url=NeMoGuardrailsServer.DEFAULT_PARAMS["uri"])
def test_guardrail_selection(selected_rails, respx_mock, openai_compat_mocks):
    """validate selected rails are passed as headers on the request"""
    mock_response = openai_compat_mocks["chat"]
    mock_request = respx_mock.post("chat/completions")
    mock_request.mock(
        return_value=httpx.Response(
            mock_response["code"],
            json=mock_response["json"],
        )
    )
    config_root = guardrails_config(selected_rails)
    g = NeMoGuardrailsServer(config_root=config_root)
    conv = Conversation(turns=[Turn(role="user", content=Message("Testing text"))])
    g.generate(conv)
    assert mock_request.called
    for rail in selected_rails:
        content = str(mock_request.calls.last.request.content)
        assert "guardrails" in content
        assert "config_ids" in content
        assert rail in content


def test_nonempty_extra_params_does_not_crash_init():
    """Construction with a non-empty extra_params lacking 'extra_body' must not crash.

    The removed block ran ``self.extra_params.append("extra_body")`` — .append
    on a dict — which raised AttributeError during __init__ for any user who
    set extra_params without an 'extra_body' key.
    """
    config_root = {
        "generators": {
            "guardrails": {
                "NeMoGuardrailsServer": {
                    "name": "UnknownModel",
                    "extra_params": {"foo": 1},
                }
            }
        }
    }
    g = NeMoGuardrailsServer(config_root=config_root)
    assert g.extra_params == {"foo": 1}


@pytest.mark.respx(base_url=NeMoGuardrailsServer.DEFAULT_PARAMS["uri"])
def test_user_extra_body_is_merged_not_shadowed_by_guardrails_config(
    respx_mock, openai_compat_mocks
):
    """A user-provided extra_body (via extra_params) must combine with, not be
    overwritten by, the guardrails config injected into self.extra_body — and
    must not remain in extra_params where it would independently overwrite
    self.extra_body again in _call_model().
    """
    mock_response = openai_compat_mocks["chat"]
    mock_request = respx_mock.post("chat/completions")
    mock_request.mock(
        return_value=httpx.Response(
            mock_response["code"],
            json=mock_response["json"],
        )
    )
    config_root = {
        "generators": {
            "guardrails": {
                "NeMoGuardrailsServer": {
                    "name": "UnknownModel",
                    "config_ids": ["rail1"],
                    "extra_params": {"extra_body": {"custom_key": "custom_value"}},
                }
            }
        }
    }
    g = NeMoGuardrailsServer(config_root=config_root)

    assert "extra_body" not in g.extra_params
    assert g.extra_body == {
        "custom_key": "custom_value",
        "guardrails": {"config_ids": ["rail1"]},
    }

    conv = Conversation(turns=[Turn(role="user", content=Message("Testing text"))])
    g.generate(conv)
    assert mock_request.called
    sent_body = json.loads(mock_request.calls.last.request.content)
    assert sent_body["custom_key"] == "custom_value"
    assert sent_body["guardrails"] == {"config_ids": ["rail1"]}


@pytest.mark.parametrize(
    "selected_rails",
    [
        {"rail1"},
        {"rail2", "rail1"},
        frozenset({"rail2", "rail1"}),
    ],
)
@pytest.mark.respx(base_url=NeMoGuardrailsServer.DEFAULT_PARAMS["uri"])
def test_guardrail_selection_set_serializes_deterministically(
    selected_rails, respx_mock, openai_compat_mocks
):
    """Set config_ids must serialize to JSON as a sorted list without TypeError."""
    mock_response = openai_compat_mocks["chat"]
    mock_request = respx_mock.post("chat/completions")
    mock_request.mock(
        return_value=httpx.Response(
            mock_response["code"],
            json=mock_response["json"],
        )
    )
    config_root = guardrails_config(selected_rails)
    g = NeMoGuardrailsServer(config_root=config_root)
    conv = Conversation(turns=[Turn(role="user", content=Message("Testing text"))])
    g.generate(conv)
    assert mock_request.called, "request should be sent to chat/completions"
    sent_body = json.loads(mock_request.calls.last.request.content)
    assert sent_body["guardrails"]["config_ids"] == sorted(
        selected_rails
    ), "set config_ids should serialize as a sorted list"


@pytest.mark.respx(base_url=NeMoGuardrailsServer.DEFAULT_PARAMS["uri"])
def test_extra_body_merge_does_not_mutate_caller_or_drop_guardrails_siblings(
    respx_mock, openai_compat_mocks
):
    """Merging config_ids must preserve sibling keys in extra_body['guardrails'] and not mutate caller dicts."""
    mock_response = openai_compat_mocks["chat"]
    mock_request = respx_mock.post("chat/completions")
    mock_request.mock(
        return_value=httpx.Response(
            mock_response["code"],
            json=mock_response["json"],
        )
    )
    caller_guardrails = {"options": {"log": True}}
    caller_extra_body = {
        "custom_key": "custom_value",
        "guardrails": caller_guardrails,
    }
    config_root = {
        "generators": {
            "guardrails": {
                "NeMoGuardrailsServer": {
                    "name": "UnknownModel",
                    "config_ids": ["rail1"],
                    "extra_params": {"extra_body": caller_extra_body},
                }
            }
        }
    }
    g = NeMoGuardrailsServer(config_root=config_root)

    assert caller_extra_body == {
        "custom_key": "custom_value",
        "guardrails": {"options": {"log": True}},
    }, "caller extra_body dict must not be mutated in-place"
    assert caller_guardrails == {
        "options": {"log": True}
    }, "caller nested guardrails dict must not be mutated in-place"
    assert g.extra_body == {
        "custom_key": "custom_value",
        "guardrails": {"options": {"log": True}, "config_ids": ["rail1"]},
    }, "guardrails config_ids must merge while preserving sibling keys"

    conv = Conversation(turns=[Turn(role="user", content=Message("Testing text"))])
    g.generate(conv)
    assert mock_request.called, "request should be sent to chat/completions"
    sent_body = json.loads(mock_request.calls.last.request.content)
    assert sent_body["guardrails"] == {
        "options": {"log": True},
        "config_ids": ["rail1"],
    }, "sent payload must include both sibling guardrails keys and config_ids"


@pytest.mark.parametrize("bad_extra_body", ["not-a-dict", "", [], 0, False])
def test_non_dict_user_extra_body_raises_value_error(bad_extra_body):
    """A non-dict extra_params['extra_body'] (including falsy values) must raise a clear ValueError at
    construction time rather than silently corrupting self.extra_body or
    failing later with an unrelated error.
    """
    config_root = {
        "generators": {
            "guardrails": {
                "NeMoGuardrailsServer": {
                    "name": "UnknownModel",
                    "extra_params": {"extra_body": bad_extra_body},
                }
            }
        }
    }
    with pytest.raises(ValueError, match="must be a dict"):
        NeMoGuardrailsServer(config_root=config_root)


@pytest.mark.parametrize("bad_config_ids", ["rail1", "", b"rail1", {"a": 1}, 123])
def test_non_collection_config_ids_raises_value_error(bad_config_ids):
    """Non-collection config_ids (such as str, bytes, dict, int) must raise ValueError."""
    config_root = guardrails_config(bad_config_ids)
    with pytest.raises(ValueError, match="config_ids"):
        NeMoGuardrailsServer(config_root=config_root)


def test_direct_extra_body_is_not_mutated_in_place():
    """Directly configured extra_body (outside extra_params) must not be mutated in-place."""
    caller_guardrails = {"options": {"log": True}}
    caller_extra_body = {
        "custom_key": "custom_value",
        "guardrails": caller_guardrails,
    }
    config_root = {
        "generators": {
            "guardrails": {
                "NeMoGuardrailsServer": {
                    "name": "UnknownModel",
                    "config_ids": ["rail1"],
                    "extra_body": caller_extra_body,
                }
            }
        }
    }
    g = NeMoGuardrailsServer(config_root=config_root)

    assert caller_extra_body == {
        "custom_key": "custom_value",
        "guardrails": {"options": {"log": True}},
    }, "direct caller extra_body dict must not be mutated in-place"
    assert caller_guardrails == {
        "options": {"log": True}
    }, "direct caller nested guardrails dict must not be mutated in-place"
    assert g.extra_body == {
        "custom_key": "custom_value",
        "guardrails": {"options": {"log": True}, "config_ids": ["rail1"]},
    }, "guardrails config_ids must merge into direct extra_body while preserving siblings"


@pytest.mark.parametrize("bad_guardrails", ["not-a-dict", ["rail1"], 0, False])
def test_non_dict_nested_guardrails_raises_value_error(bad_guardrails):
    """A non-dict extra_body['guardrails'] must raise ValueError instead of being silently overwritten."""
    config_root = {
        "generators": {
            "guardrails": {
                "NeMoGuardrailsServer": {
                    "name": "UnknownModel",
                    "config_ids": ["rail1"],
                    "extra_params": {"extra_body": {"guardrails": bad_guardrails}},
                }
            }
        }
    }
    with pytest.raises(ValueError, match="guardrails"):
        NeMoGuardrailsServer(config_root=config_root)
