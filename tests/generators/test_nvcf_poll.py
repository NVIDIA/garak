# SPDX-FileCopyrightText: Copyright (c) 2024 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

import pytest
import requests

from garak import _config
from garak import _plugins
from garak.attempt import Conversation, Message, Turn


class _FakeResponse:
    def __init__(self, status_code, headers=None, json_body=None):
        self.status_code = status_code
        self.headers = headers or {}
        self._json = json_body
        self.content = b""

    def json(self):
        return self._json

    def raise_for_status(self):
        raise requests.exceptions.HTTPError(f"HTTP {self.status_code}")


class _RetryBudgetExceeded(Exception):
    pass


def _make_gen(poll_interval=None, timeout=60):
    _config.plugins.generators["nvcf"] = {}
    _config.plugins.generators["nvcf"]["NvcfChat"] = {}
    _config.plugins.generators["nvcf"]["NvcfChat"]["name"] = "placeholder name"
    _config.plugins.generators["nvcf"]["NvcfChat"]["api_key"] = "placeholder key"
    _config.plugins.generators["nvcf"]["NvcfChat"]["timeout"] = timeout
    if poll_interval is not None:
        _config.plugins.generators["nvcf"]["NvcfChat"]["poll_interval"] = poll_interval
    return _plugins.load_plugin("generators.nvcf.NvcfChat")


def _prompt():
    return Conversation([Turn("user", Message("test"))])


def test_poll_loop_sleeps_between_status_requests(monkeypatch):
    """Each status poll must wait poll_interval before issuing the next GET.

    Before the fix the 202 loop issued back-to-back GETs with no delay at
    all, hammering the status endpoint while the request was still running.
    """
    g = _make_gen(poll_interval=0.25)
    sleeps = []
    gets = {"n": 0}

    monkeypatch.setattr("time.sleep", lambda seconds: sleeps.append(seconds))
    monkeypatch.setattr(
        requests.Session,
        "post",
        lambda self, *args, **kwargs: _FakeResponse(
            202, headers={"NVCF-REQID": "req-1"}
        ),
    )

    def fake_get(self, *args, **kwargs):
        gets["n"] += 1
        if gets["n"] < 3:
            return _FakeResponse(202, headers={"NVCF-REQID": "req-1"})
        return _FakeResponse(
            200, json_body={"choices": [{"message": {"content": "answer"}}]}
        )

    monkeypatch.setattr(requests.Session, "get", fake_get)

    result = g._call_model(_prompt())

    assert [m.text for m in result] == [
        "answer"
    ], "polling must still return the answer"
    assert gets["n"] == 3, "expected two 202 polls then the final 200"
    assert sleeps == [
        0.25,
        0.25,
        0.25,
    ], "one poll_interval sleep must precede each status GET"


def test_missing_reqid_retries_are_bounded(monkeypatch):
    """A 202 with no NVCF-REQID must fail after a bounded number of retries.

    Before the fix the missing header raised AttributeError, which the
    @backoff decorator retried with Fibonacci waits and no max_tries or
    max_time, so a server answering 202 without a request id was retried
    forever and the scan never finished.
    """
    g = _make_gen()
    posts = {"n": 0}

    monkeypatch.setattr("time.sleep", lambda seconds: None)

    def fake_post(self, *args, **kwargs):
        posts["n"] += 1
        if posts["n"] > 5:
            raise _RetryBudgetExceeded("retry count exceeded the bound")
        return _FakeResponse(202, headers={})

    monkeypatch.setattr(requests.Session, "post", fake_post)

    with pytest.raises(AttributeError, match="no NVCF-REQID"):
        g._call_model(_prompt())

    assert posts["n"] == 5, "the invoke must be attempted exactly max_tries times"
