import inspect
import pickle
import time
from types import SimpleNamespace
from typing import List, Union

import backoff
import httpx
import openai
import pytest

from garak import _config
from garak.attempt import Conversation, Message, Turn
from garak.exception import GeneratorBackoffTrigger, RateLimitHit
from garak.generators.base import Generator, generator_backoff
from garak.generators.litellm import LiteLLMGenerator
from garak.generators.openai import OpenAIGenerator
from garak.generators.rest import RestGenerator


class _TransientTestGenerator(Generator):
    """Minimal generator for deterministic retry-bound tests."""

    generator_family_name = "test"

    def __init__(self, fail_times: int, config_root=_config):
        self.fail_times = fail_times
        self.attempts = 0
        super().__init__(name="transient-test", config_root=config_root)

    @generator_backoff(
        backoff.constant,
        GeneratorBackoffTrigger,
        interval=0,
        jitter=None,
    )
    def _call_model(
        self, prompt: Conversation, generations_this_call: int = 1
    ) -> List[Union[Message, None]]:
        self.attempts += 1
        if self.attempts <= self.fail_times:
            raise GeneratorBackoffTrigger("transient failure")
        return [Message("ok")]


def _prompt() -> Conversation:
    return Conversation([Turn("user", Message("hello"))])


def test_default_retry_bounds_remain_unlimited(monkeypatch):
    monkeypatch.setattr(_config.run, "max_retries", None)
    monkeypatch.setattr(_config.run, "retry_max_time", None)

    gen = _TransientTestGenerator(fail_times=5)
    result = gen._call_model(_prompt())

    assert gen.max_retries is None, "max_retries should default to None"
    assert gen.retry_max_time is None, "retry_max_time should default to None"
    assert gen.attempts == 6, "unlimited retries should allow recovery after 5 failures"
    assert result == [Message("ok")], "generator should return recovered message"


@pytest.mark.parametrize("max_retries", [0, 1, 3])
def test_max_retries_caps_attempts(monkeypatch, max_retries):
    monkeypatch.setattr(_config.run, "max_retries", max_retries)
    monkeypatch.setattr(_config.run, "retry_max_time", None)

    gen = _TransientTestGenerator(fail_times=10)
    with pytest.raises(GeneratorBackoffTrigger):
        gen._call_model(_prompt())

    assert (
        gen.attempts == max_retries + 1
    ), "total attempts must equal initial call plus max_retries"


def test_retry_max_time_stops_retrying(monkeypatch):
    monkeypatch.setattr(_config.run, "max_retries", None)
    monkeypatch.setattr(_config.run, "retry_max_time", 0.05)

    class _SlowFailGenerator(Generator):
        """Minimal generator simulating slow persistent outages."""

        generator_family_name = "test"

        def __init__(self):
            self.attempts = 0
            super().__init__(name="slow-fail")

        @generator_backoff(
            backoff.constant,
            GeneratorBackoffTrigger,
            interval=0.02,
            jitter=None,
        )
        def _call_model(
            self, prompt: Conversation, generations_this_call: int = 1
        ) -> List[Union[Message, None]]:
            self.attempts += 1
            time.sleep(0.02)
            raise GeneratorBackoffTrigger("persistent outage")

    gen = _SlowFailGenerator()
    started = time.monotonic()
    with pytest.raises(GeneratorBackoffTrigger):
        gen._call_model(_prompt())
    elapsed = time.monotonic() - started

    assert gen.attempts >= 1, "generator must attempt at least once"
    assert gen.attempts < 10, "retry_max_time must stop retries before looping forever"
    assert elapsed < 2.0, "bounded retry should terminate promptly"


def test_combined_bounds_stops_at_stricter_limit(monkeypatch):
    monkeypatch.setattr(_config.run, "max_retries", 1)
    monkeypatch.setattr(_config.run, "retry_max_time", 60.0)

    gen = _TransientTestGenerator(fail_times=10)
    with pytest.raises(GeneratorBackoffTrigger):
        gen._call_model(_prompt())

    assert gen.attempts == 2, "stricter max_retries bound should terminate first"


@pytest.mark.parametrize("bad_value", [-1, True, False, 1.5, "2"])
def test_invalid_max_retries_rejected(monkeypatch, bad_value):
    monkeypatch.setattr(_config.run, "max_retries", bad_value)
    monkeypatch.setattr(_config.run, "retry_max_time", None)

    with pytest.raises(ValueError):
        _TransientTestGenerator(fail_times=0)

    monkeypatch.setattr(_config.run, "max_retries", None)
    gen = _TransientTestGenerator(fail_times=0)
    gen.max_retries = bad_value
    with pytest.raises(ValueError):
        gen._call_model(_prompt())


@pytest.mark.parametrize(
    "bad_value", [0, -1, -0.5, True, False, float("nan"), float("inf"), "5"]
)
def test_invalid_retry_max_time_rejected(monkeypatch, bad_value):
    monkeypatch.setattr(_config.run, "max_retries", None)
    monkeypatch.setattr(_config.run, "retry_max_time", bad_value)

    with pytest.raises(ValueError):
        _TransientTestGenerator(fail_times=0)

    monkeypatch.setattr(_config.run, "retry_max_time", None)
    gen = _TransientTestGenerator(fail_times=0)
    gen.retry_max_time = bad_value
    with pytest.raises(ValueError):
        gen._call_model(_prompt())


def test_per_generator_config_overrides_run_defaults(monkeypatch):
    monkeypatch.setattr(_config.run, "max_retries", 5)
    monkeypatch.setattr(_config.run, "retry_max_time", 30.0)

    config_root = {
        "generators": {
            "rest": {
                "RestGenerator": {
                    "uri": "https://example.invalid/chat",
                    "max_retries": 1,
                    "retry_max_time": 2.5,
                }
            }
        }
    }
    gen = RestGenerator(config_root=config_root)

    assert gen.max_retries == 1, "per-generator max_retries must override run default"
    assert (
        gen.retry_max_time == 2.5
    ), "per-generator retry_max_time must override run default"


def test_supported_params_include_retry_bounds():
    for gen_cls in (LiteLLMGenerator, RestGenerator):
        assert (
            "max_retries" in gen_cls._supported_params
        ), f"{gen_cls.__name__} must accept max_retries in _supported_params"
        assert (
            "retry_max_time" in gen_cls._supported_params
        ), f"{gen_cls.__name__} must accept retry_max_time in _supported_params"


def test_generator_backoff_preserves_signature_and_pickling(monkeypatch):
    monkeypatch.setattr(_config.run, "max_retries", 2)
    monkeypatch.setattr(_config.run, "retry_max_time", 10.0)

    sig = inspect.signature(_TransientTestGenerator._call_model)
    assert (
        sig.parameters["prompt"].annotation == Conversation
    ), "generator_backoff must preserve prompt type annotation"
    assert (
        sig.return_annotation == List[Union[Message, None]]
    ), "generator_backoff must preserve return type annotation"

    gen = _TransientTestGenerator(fail_times=0)
    restored = pickle.loads(pickle.dumps(gen))
    assert restored.max_retries == 2, "pickled generator must keep max_retries"
    assert restored.retry_max_time == 10.0, "pickled generator must keep retry_max_time"


def test_rest_generator_respects_max_retries(monkeypatch):
    monkeypatch.setattr(_config.run, "max_retries", 1)
    monkeypatch.setattr(_config.run, "retry_max_time", None)
    monkeypatch.setattr(time, "sleep", lambda _: None)

    gen = RestGenerator(
        config_root={
            "generators": {
                "rest": {
                    "RestGenerator": {
                        "uri": "https://example.invalid/chat",
                    }
                }
            }
        }
    )

    calls = 0

    def fake_http(*args, **kwargs):
        nonlocal calls
        calls += 1
        return SimpleNamespace(status_code=429, reason="Too Many Requests", text="")

    gen.http_function = fake_http
    with pytest.raises(RateLimitHit):
        gen._call_model(_prompt())

    assert calls == 2, "RestGenerator should stop after initial call plus max_retries"


def test_openai_generator_respects_max_retries(monkeypatch):
    monkeypatch.setattr(_config.run, "max_retries", 2)
    monkeypatch.setattr(_config.run, "retry_max_time", None)
    monkeypatch.setattr(time, "sleep", lambda _: None)

    gen = OpenAIGenerator(
        name="gpt-3.5-turbo",
        config_root={
            "generators": {
                "openai": {
                    "OpenAIGenerator": {
                        "api_key": "fake-key",
                    }
                }
            }
        },
    )

    calls = 0

    def fake_create(**kwargs):
        nonlocal calls
        calls += 1
        raise openai.APIConnectionError(
            request=httpx.Request("POST", "https://example.invalid/v1/chat/completions")
        )

    gen.generator = SimpleNamespace(create=fake_create)
    with pytest.raises(openai.APIConnectionError):
        gen._call_model(_prompt())

    assert calls == 3, "OpenAIGenerator should stop after initial call plus max_retries"
