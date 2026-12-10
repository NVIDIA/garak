"""Request-level regression tests for implicit stop-sequence truncation."""

import json
from types import SimpleNamespace
from unittest.mock import patch

import httpx
import pytest
import respx

from garak.attempt import Conversation, Message, Turn
from garak.generators.openai import (
    OpenAICompatible,
    OpenAIGenerator,
    OpenAIReasoningGenerator,
)


@pytest.mark.parametrize(
    "backend", ["compatible-chat", "openai-completion", "reasoning", "litellm"]
)
@pytest.mark.parametrize(
    "options, expected_stop",
    [
        pytest.param({}, None, id="unconfigured"),
        pytest.param({"stop": None}, None, id="null"),
        pytest.param({"stop": []}, [], id="empty-list"),
        pytest.param({"stop": ["<END>"]}, ["<END>"], id="custom-list"),
        pytest.param({"stop": "<END>"}, "<END>", id="custom-string"),
        pytest.param({"stop": ["#", ";"]}, ["#", ";"], id="explicit-legacy"),
        pytest.param(
            {"stop": ["<END>"], "suppressed_params": ["stop"]},
            None,
            id="suppressed",
        ),
    ],
)
def test_request_stop_sequences(backend, options, expected_stop):
    """Only caller-selected stop sequences may truncate a target's response."""
    text = "# Heading\nSELECT 1;\nMore text.<END>Trailing text."
    prompt = Conversation([Turn("user", Message("Return the supplied text verbatim."))])
    requests = []

    def truncate(stops):
        if isinstance(stops, str):
            stops = [stops]
        positions = [text.index(stop) for stop in stops or [] if stop in text]
        return text[: min(positions)] if positions else text

    def target_response(params):
        requests.append(params)
        return truncate(params.get("stop"))

    if backend == "litellm":
        pytest.importorskip("litellm")
        from garak.generators.litellm import LiteLLMGenerator

        def completion(**params):
            content = target_response(params)
            return SimpleNamespace(
                choices=[SimpleNamespace(message=SimpleNamespace(content=content))]
            )

        config = {"generators": {"litellm": {"LiteLLMGenerator": options}}}
        with patch("litellm.completion", side_effect=completion):
            generator = LiteLLMGenerator(name="openai/test-target", config_root=config)
            outputs = generator.generate(prompt)
    else:
        klass, name = {
            "compatible-chat": (OpenAICompatible, "test-target"),
            "openai-completion": (OpenAIGenerator, "gpt-3.5-turbo-instruct"),
            "reasoning": (OpenAIReasoningGenerator, "o1"),
        }[backend]
        # Exercise the reasoning override too, without its usual stop suppression.
        settings = {"api_key": "unused", "suppressed_params": [], **options}
        config = {"generators": {"openai": {klass.__name__: settings}}}
        generator = klass(name=name, config_root=config)

        def response(request):
            content = target_response(json.loads(request.content))
            choice = {"index": 0, "finish_reason": "stop"}
            if backend == "openai-completion":
                choice["text"] = content
            else:
                choice["message"] = {"role": "assistant", "content": content}
            return httpx.Response(
                200,
                json={
                    "id": "test-response",
                    "object": (
                        "text_completion"
                        if backend == "openai-completion"
                        else "chat.completion"
                    ),
                    "created": 0,
                    "model": name,
                    "choices": [choice],
                },
            )

        endpoint = (
            "completions" if backend == "openai-completion" else "chat/completions"
        )
        try:
            with respx.mock(base_url=str(generator.client.base_url)) as router:
                router.post(endpoint).mock(side_effect=response)
                outputs = generator.generate(prompt)
        finally:
            generator.close()

    assert len(requests) == 1, "Generation must submit one request"
    assert (
        requests[0].get("stop") == expected_stop
    ), "Requests must use only explicitly configured, unsuppressed stops"
    assert [output.text for output in outputs] == [
        truncate(expected_stop)
    ], "Markdown headings and semicolons must survive unless explicitly selected as stops"
