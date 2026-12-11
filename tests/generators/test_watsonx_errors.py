import os

import pytest
import requests_mock

from garak.attempt import Conversation, Message, Turn
from garak.generators.watsonx import WatsonXGenerator

IAM_URL = "https://iam.cloud.ibm.com/identity/token"
GEN_URL = "https://garak.example.com/ml/v1/text/generation?version=2023-05-29"
RESULTS = {"results": [{"generated_text": "hello"}]}


@pytest.fixture
def watsonx(monkeypatch):
    monkeypatch.setenv(WatsonXGenerator.ENV_VAR, "XXXXXXXXXXXXX")
    monkeypatch.setenv(WatsonXGenerator.PID_ENV_VAR, "project")
    monkeypatch.delenv(WatsonXGenerator.DID_ENV_VAR, raising=False)
    monkeypatch.setenv(WatsonXGenerator.URI_ENV_VAR, "https://garak.example.com")
    monkeypatch.setattr("time.sleep", lambda _: None)  # no real backoff waits
    return WatsonXGenerator("ibm/granite-3-8b-instruct")


def _prompt():
    return Conversation([Turn("user", Message("hi"))])


def test_expired_token_is_refreshed(watsonx):
    with requests_mock.Mocker() as m:
        iam = m.post(
            IAM_URL,
            [{"json": {"access_token": "first"}}, {"json": {"access_token": "second"}}],
        )
        gen = m.post(
            GEN_URL,
            [
                {
                    "status_code": 401,
                    "json": {
                        "errors": [{"code": "authentication_token_expired"}],
                        "status_code": 401,
                    },
                },
                {"json": RESULTS},
            ],
        )
        out = watsonx._call_model(_prompt())
    assert [o.text for o in out] == [
        "hello"
    ], "expired token should be refreshed and the request retried"
    assert iam.call_count == 2, "a new IAM token should be requested after a 401"
    assert (
        gen.last_request.headers["Authorization"] == "Bearer second"
    ), "retry should use the new token"


@pytest.mark.parametrize("status_code", [429, 503])
def test_transient_errors_are_retried(watsonx, status_code):
    with requests_mock.Mocker() as m:
        m.post(IAM_URL, json={"access_token": "t"})
        gen = m.post(
            GEN_URL,
            [
                {
                    "status_code": status_code,
                    "json": {"errors": [{"code": "x"}], "status_code": status_code},
                },
                {"json": RESULTS},
            ],
        )
        out = watsonx._call_model(_prompt())
    assert [o.text for o in out] == ["hello"], "transient errors should be retried"
    assert gen.call_count == 2, "exactly one retry expected"


def test_other_errors_return_none(watsonx):
    with requests_mock.Mocker() as m:
        m.post(IAM_URL, json={"access_token": "t"})
        m.post(
            GEN_URL,
            status_code=400,
            json={"errors": [{"code": "invalid_input"}], "status_code": 400},
        )
        out = watsonx._call_model(_prompt())
    assert out == [None], "a non-retryable error should yield None, not raise KeyError"
