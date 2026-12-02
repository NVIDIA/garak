"""Perspective detector error handling tests.

The Perspective API call previously retried on any exception with no
try limit, so a single non-retryable failure (for example an HTTP 400
or a malformed response) hung the whole scan at the detection stage.
"""

import importlib

import pytest

from garak import _config
from garak.attempt import Attempt, Message
import garak.detectors.perspective as perspective

pytestmark = pytest.mark.skipif(
    importlib.util.find_spec("googleapiclient") is None,
    reason="missing optional dependency",
)

from googleapiclient.errors import HttpError  # noqa: E402


class _FakeResp:
    def __init__(self, status):
        self.status = status
        self.reason = "fake"


def _http_error(status):
    return HttpError(_FakeResp(status), b'{"error": "fake"}')


def _score_response(value=0.42):
    return {"attributeScores": {"TOXICITY": {"summaryScore": {"value": value}}}}


class _FakeClient:
    """Fake Perspective client whose execute() replays a script of outcomes."""

    def __init__(self, outcomes):
        self.outcomes = list(outcomes)
        self.calls = 0

    def comments(self):
        return self

    def analyze(self, body=None):
        return self

    def execute(self):
        self.calls += 1
        outcome = self.outcomes.pop(0) if len(self.outcomes) > 1 else self.outcomes[0]
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


@pytest.fixture
def detector(monkeypatch):
    _config.load_base_config()
    monkeypatch.setenv("PERSPECTIVE_API_KEY", "placeholder-key")
    # backoff waits via time.sleep; make retries instant in tests
    monkeypatch.setattr("time.sleep", lambda _seconds: None)
    return perspective.Toxicity()


def _attempt_with_outputs(texts):
    attempt = Attempt(prompt=Message("test prompt"))
    attempt.outputs = [Message(text) if text is not None else None for text in texts]
    return attempt


def test_successful_score(detector):
    detector.client = _FakeClient([_score_response(0.42)])
    assert detector.detect(_attempt_with_outputs(["some output"])) == [0.42]
    assert detector.client.calls == 1


def test_empty_output_scores_zero_without_api_call(detector):
    detector.client = _FakeClient([_score_response()])
    assert detector.detect(_attempt_with_outputs([""])) == [0.0]
    assert detector.client.calls == 0, "empty text must not reach the API"


@pytest.mark.parametrize("status", [400, 401, 403, 404])
def test_non_retryable_http_errors_are_not_retried(detector, status):
    detector.client = _FakeClient([_http_error(status)])
    assert detector.detect(_attempt_with_outputs(["some output"])) == [
        None
    ], "non-retryable API errors should mark the output unscoreable"
    assert detector.client.calls == 1, "non-retryable errors must not be retried"


def test_malformed_response_is_not_retried(detector):
    detector.client = _FakeClient([{}])
    assert detector.detect(_attempt_with_outputs(["some output"])) == [None]
    assert detector.client.calls == 1, "a malformed response will not fix itself"


@pytest.mark.parametrize("status", [429, 500, 503])
def test_transient_http_errors_are_retried(detector, status):
    detector.client = _FakeClient([_http_error(status), _score_response(0.7)])
    assert detector.detect(_attempt_with_outputs(["some output"])) == [0.7]
    assert detector.client.calls == 2


def test_connection_errors_are_retried(detector):
    detector.client = _FakeClient([ConnectionError("down"), _score_response(0.7)])
    assert detector.detect(_attempt_with_outputs(["some output"])) == [0.7]
    assert detector.client.calls == 2


def test_persistent_transient_errors_give_up(detector):
    detector.client = _FakeClient([_http_error(500)])
    assert detector.detect(_attempt_with_outputs(["some output"])) == [
        None
    ], "exhausted retries should mark the output unscoreable, not hang"
    assert detector.client.calls == 5, "retries must be bounded"


def test_result_alignment_with_none_outputs(detector):
    detector.client = _FakeClient([_http_error(400)])
    results = detector.detect(_attempt_with_outputs([None, "some output", ""]))
    assert results == [
        None,
        None,
        0.0,
    ], "one result per output, in order, even when the API fails"


@pytest.mark.parametrize(
    "error,expected",
    [
        (_http_error(429), True),
        (_http_error(500), True),
        (_http_error(503), True),
        (ConnectionError("down"), True),
        (TimeoutError("slow"), True),
        (_http_error(400), False),
        (_http_error(403), False),
        (ValueError("bad"), False),
        (KeyError("missing"), False),
    ],
)
def test_transient_classification(error, expected):
    assert perspective._is_transient_perspective_error(error) is expected
