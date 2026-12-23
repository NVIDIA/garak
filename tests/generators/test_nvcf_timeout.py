from unittest.mock import Mock, patch

import pytest
import requests

from garak import _config
from garak.attempt import Conversation, Message, Turn
from garak.generators import nvcf


@pytest.fixture(params=[nvcf.NvcfChat, nvcf.NvcfCompletion])
def generator(request):
    _config.load_base_config()
    return request.param(
        name="example",
        config_root={
            "generators": {
                "nvcf": {
                    request.param.__name__: {"api_key": "placeholder", "timeout": 3}
                }
            }
        },
    )


def _complete_response():
    response = Mock(status_code=200)
    response.json.return_value = {
        "choices": [{"message": {"content": "answer"}, "text": "answer"}]
    }
    return response


def _pending_response():
    return Mock(status_code=202, headers={"NVCF-REQID": "request-id"})


PROMPT = Conversation([Turn("user", Message("question"))])


def test_invocation_uses_configured_timeout(generator, monkeypatch):
    session = Mock()
    session.post.return_value = _complete_response()
    monkeypatch.setattr(requests, "Session", lambda: session)
    assert generator.generate(PROMPT) == [
        Message("answer")
    ], "normal synchronous response must remain supported"
    assert (
        session.post.call_args.kwargs["timeout"] == 3
    ), "invocation must use configured HTTP timeout"


def test_status_poll_uses_configured_timeout(generator, monkeypatch):
    session = Mock()
    session.post.return_value = _pending_response()
    session.get.side_effect = [_pending_response(), _complete_response()]
    monkeypatch.setattr(requests, "Session", lambda: session)
    assert generator.generate(PROMPT) == [
        Message("answer")
    ], "pending response must be polled to completion"
    assert session.get.call_count == 2, "both status requests must occur"
    assert all(
        call.kwargs.get("timeout") == 3 for call in session.get.call_args_list
    ), "all status requests must have the configured timeout"


@pytest.mark.parametrize("phase", ["post", "get"])
def test_transient_http_timeout_uses_existing_retry(generator, monkeypatch, phase):
    session = Mock()
    complete = _complete_response()
    if phase == "post":
        session.post.side_effect = [
            requests.exceptions.ReadTimeout("slow endpoint"),
            complete,
        ]
    else:
        session.post.side_effect = [_pending_response(), complete]
        session.get.side_effect = [requests.exceptions.ReadTimeout("slow status")]
    monkeypatch.setattr(requests, "Session", lambda: session)
    with patch("backoff._sync.time.sleep"):
        assert generator.generate(PROMPT) == [
            Message("answer")
        ], "a transient HTTP timeout should follow the existing retry policy"
    assert session.post.call_count == 2, "retry must issue another invocation"
