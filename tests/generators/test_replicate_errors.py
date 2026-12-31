"""Replicate generator error classification tests.

Non-retryable Replicate API errors must not be retried by the backoff
decorator: a wrong token or model name previously looped forever, so a
scan never finished and never reported why.
"""

import importlib
import os
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from garak import _config
from garak.attempt import Conversation, Message, Turn
from garak.exception import BadGeneratorException, GeneratorBackoffTrigger
from garak.generators.replicate import InferenceEndpoint, ReplicateGenerator

pytestmark = pytest.mark.skipif(
    not all(
        [importlib.util.find_spec(m) for m in ReplicateGenerator.extra_dependency_names]
    ),
    reason="missing optional dependency",
)

from replicate.exceptions import ModelError, ReplicateError  # noqa: E402

PROMPT = Conversation([Turn("user", Message("hello"))])


@pytest.fixture
def generator(monkeypatch):
    _config.load_base_config()
    monkeypatch.setenv(ReplicateGenerator.ENV_VAR, "placeholder-token")
    gen = ReplicateGenerator(name="owner/model")
    gen.client = Mock()
    return gen


@pytest.fixture
def endpoint(monkeypatch):
    _config.load_base_config()
    monkeypatch.setenv(ReplicateGenerator.ENV_VAR, "placeholder-token")
    gen = InferenceEndpoint(name="owner/deployment")
    gen.client = Mock()
    return gen


def _api_error(status):
    return ReplicateError(title="error", status=status, detail="detail")


@pytest.mark.parametrize("status", [401, 403, 404])
def test_config_errors_fail_fast(generator, status):
    generator.client.run.side_effect = _api_error(status)
    with pytest.raises(BadGeneratorException):
        generator.generate(PROMPT)
    assert generator.client.run.call_count == 1, "config errors must not be retried"


@pytest.mark.parametrize("status", [400, 422])
def test_prompt_specific_client_errors_are_skipped(generator, status):
    generator.client.run.side_effect = _api_error(status)
    assert generator.generate(PROMPT) == [
        None
    ], "per-prompt client errors should skip the generation, not hang or abort"
    assert generator.client.run.call_count == 1, "client errors must not be retried"


@pytest.mark.parametrize("status", [429, 500, 503, None])
def test_transient_errors_trigger_backoff(generator, status):
    generator.client.run.side_effect = _api_error(status)
    with pytest.raises(GeneratorBackoffTrigger):
        generator._call_model.__wrapped__(generator, PROMPT)


def test_model_error_during_iteration_is_skipped(generator):
    def failing_stream():
        yield "partial"
        raise ModelError(SimpleNamespace(error="model exploded"))

    generator.client.run.side_effect = lambda *args, **kwargs: failing_stream()
    assert generator.generate(PROMPT) == [
        None
    ], "a prediction that fails mid-stream should skip the generation"


def test_transient_model_error_is_retried(generator):
    """A ModelError can be transient (for example a model-server 500 or
    OOM surfacing as a failed prediction), so a failure followed by a
    success must return the output instead of skipping the generation."""

    def failing_stream():
        yield "partial"
        raise ModelError(SimpleNamespace(error="model exploded"))

    generator.client.run.side_effect = [
        failing_stream(),
        iter(["hello ", "world"]),
    ]
    assert generator.generate(PROMPT) == [
        Message("hello world")
    ], "a transient prediction failure should be retried, not skipped"
    assert generator.client.run.call_count == 2, "one retry should suffice here"


def test_persistent_model_error_is_skipped_after_bounded_retries(generator):
    """A ModelError that never clears must skip the generation after a
    bounded number of attempts, not loop forever."""

    def failing_stream():
        yield "partial"
        raise ModelError(SimpleNamespace(error="model exploded"))

    generator.client.run.side_effect = lambda *args, **kwargs: failing_stream()
    assert generator.generate(PROMPT) == [
        None
    ], "a persistently failing prediction should skip the generation"
    assert generator.client.run.call_count == 3, (
        "persistent prediction failures must be retried a bounded number "
        "of times, not forever and not just once"
    )


def test_endpoint_transient_model_error_is_retried(endpoint):
    """A transient ModelError on a private endpoint must be retried with
    a fresh prediction instead of skipping the generation."""
    prediction = (
        endpoint.client.deployments.get.return_value.predictions.create.return_value
    )
    prediction.output = ["x"]
    prediction.wait.side_effect = [
        ModelError(SimpleNamespace(error="model exploded")),
        None,
    ]
    assert endpoint.generate(PROMPT) == [
        Message("x")
    ], "a transient prediction failure should be retried, not skipped"
    assert prediction.wait.call_count == 2, "one retry should suffice here"
    assert (
        endpoint.client.deployments.get.return_value.predictions.create.call_count == 2
    ), "each retry must create a fresh prediction"


def test_endpoint_persistent_model_error_is_skipped_after_bounded_retries(
    endpoint,
):
    """A ModelError that never clears on a private endpoint must skip the
    generation after a bounded number of attempts, not loop forever."""
    create = endpoint.client.deployments.get.return_value.predictions.create
    prediction = create.return_value
    prediction.wait.side_effect = ModelError(SimpleNamespace(error="model exploded"))
    assert endpoint.generate(PROMPT) == [
        None
    ], "a persistently failing prediction should skip the generation"
    assert create.call_count == 3, (
        "persistent prediction failures must be retried a bounded number "
        "of times, not forever and not just once"
    )


def test_successful_stream_is_joined(generator):
    generator.client.run.return_value = iter(["hello ", "world"])
    assert generator.generate(PROMPT) == [Message("hello world")]


def test_unknown_exceptions_propagate(generator):
    generator.client.run.side_effect = ValueError("boom")
    with pytest.raises(ValueError):
        generator._call_model.__wrapped__(generator, PROMPT)


def test_endpoint_unknown_deployment_fails_fast(endpoint):
    endpoint.client.deployments.get.side_effect = _api_error(404)
    with pytest.raises(BadGeneratorException):
        endpoint.generate(PROMPT)


def test_endpoint_prompt_specific_error_is_skipped(endpoint):
    prediction = endpoint.client.deployments.get.return_value.predictions.create
    prediction.side_effect = _api_error(422)
    assert endpoint.generate(PROMPT) == [None]
