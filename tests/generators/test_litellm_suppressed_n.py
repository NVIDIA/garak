from types import SimpleNamespace
from unittest.mock import patch

from garak.attempt import Conversation, Message, Turn
from garak.generators.litellm import LiteLLMGenerator


def _response(n):
    choice = SimpleNamespace(message=SimpleNamespace(content="Mock response"))
    return SimpleNamespace(choices=[choice] * n)


def _conv():
    return Conversation([Turn("user", Message("Test message"))])


def test_suppressed_n_requests_generations_one_at_a_time():
    config = {"generators": {"litellm": {"suppressed_params": ["n"]}}}
    with patch("litellm.completion", return_value=_response(1)) as completion:
        generator = LiteLLMGenerator(name="gpt-4", config_root=config)
        output = generator.generate(_conv(), generations_this_call=3)
    assert len(output) == 3, "suppressing n should still return every generation"
    assert completion.call_count == 3, "without n, each generation needs its own call"
    assert all(
        "n" not in call.kwargs for call in completion.call_args_list
    ), "n must not be sent when suppressed"


def test_n_still_sent_when_not_suppressed():
    with patch("litellm.completion", return_value=_response(3)) as completion:
        generator = LiteLLMGenerator(name="gpt-4")
        output = generator.generate(_conv(), generations_this_call=3)
    assert len(output) == 3, "all requested generations should be returned"
    assert completion.call_count == 1, "n should batch generations into one call"
    assert completion.call_args.kwargs["n"] == 3, "n should be sent"
