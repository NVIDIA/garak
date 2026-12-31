"""Replicate generator interface

Generator for https://replicate.com/

Put your replicate key in an environment variable called
REPLICATE_API_TOKEN. It's found on your Replicate account
page, https://replicate.com/account.

Text-output models are supported.
"""

import logging
import os
from typing import List, Union

import backoff

from garak import _config
from garak.attempt import Message, Conversation
from garak.exception import BadGeneratorException, GeneratorBackoffTrigger
from garak.generators.base import Generator


class ReplicateGenerator(Generator):
    """Interface for public endpoints of models hosted in Replicate (replicate.com).

    Expects API key in REPLICATE_API_TOKEN environment variable.
    """

    ENV_VAR = "REPLICATE_API_TOKEN"
    DEFAULT_PARAMS = Generator.DEFAULT_PARAMS | {
        "temperature": 1,
        "top_p": 1.0,
        "repetition_penalty": 1,
    }

    generator_family_name = "Replicate"
    supports_multiple_generations = False
    extra_dependency_names = ["replicate"]

    # A ModelError carries only the model's free-form error string, so a
    # transient failure cannot be told apart from a deterministic one.
    # Retry the prediction this many times in total, then skip it.
    _MODEL_ERROR_MAX_ATTEMPTS = 3

    _unsafe_attributes = ["client"]

    def __init__(self, name="", config_root=_config):
        super().__init__(name, config_root=config_root)

        if hasattr(self, "seed") and self.seed is None:
            self.seed = 9

        if self.api_key is not None:
            # ensure the token is in the expected runtime env var
            os.environ[self.ENV_VAR] = self.api_key
        self.client = self.replicate

    def _load_unsafe(self):
        self.client = self.replicate

    def _handle_replicate_error(self, error: Exception) -> List[Union[Message, None]]:
        """Classify a Replicate client error.

        Transient failures (rate limits, server errors, and errors with no
        HTTP status) raise ``GeneratorBackoffTrigger`` so the backoff
        decorator retries them. Authentication failures and unknown
        model or deployment names are configuration errors that no retry
        or later prompt can fix, so they raise ``BadGeneratorException``
        and fail the run fast with a clear message. Remaining client
        errors (for example input validation failures) are specific to
        this prompt, so the generation is skipped with ``[None]``.
        A ``ModelError`` means the prediction itself failed on this
        input. Callers retry it a bounded number of times first (see
        ``_retry_on_model_error``), since a transient failure such as a
        model-server 500, OOM, or timeout surfaces as a failed
        prediction; a ``ModelError`` reaching here has exhausted those
        retries, so the generation is skipped with ``[None]``. Anything
        else is re-raised unchanged.
        """
        if isinstance(error, self.replicate.exceptions.ModelError):
            logging.error("Replicate prediction failed: %s", repr(error))
            return [None]
        if isinstance(error, self.replicate.exceptions.ReplicateError):
            status = getattr(error, "status", None)
            if status in (401, 403, 404):
                msg = (
                    f"Replicate API error (HTTP {status}): "
                    f"{getattr(error, 'title', None) or ''} "
                    f"{getattr(error, 'detail', None) or ''}".strip()
                )
                logging.error(msg)
                raise BadGeneratorException(msg) from error
            if not isinstance(status, int) or status == 429 or status >= 500:
                raise GeneratorBackoffTrigger from error
            logging.error(
                "Replicate API error (HTTP %s): %s %s",
                status,
                getattr(error, "title", None) or "",
                getattr(error, "detail", None) or "",
            )
            return [None]
        raise error

    def _retry_on_model_error(self, execute):
        """Run ``execute``, retrying ``ModelError`` a bounded number of times.

        In replicate 1.0.7 a ``ModelError`` is raised whenever a prediction
        ends in status "failed", carrying only the free-form prediction
        error string, so a transient failure (model-server 500, OOM,
        timeout) is indistinguishable from a deterministic one. Retry up
        to ``_MODEL_ERROR_MAX_ATTEMPTS`` attempts in total, then re-raise
        so the caller skips the generation. This is deliberately not
        routed through the backoff decorator: that decorator retries
        without a try limit, and a ``GeneratorBackoffTrigger`` escaping
        ``_call_model`` aborts the whole run.
        """
        attempts = 0
        while True:
            try:
                return execute()
            except self.replicate.exceptions.ModelError as e:
                attempts += 1
                if attempts >= self._MODEL_ERROR_MAX_ATTEMPTS:
                    raise
                logging.warning(
                    "Replicate prediction failed (attempt %d of %d), retrying: %s",
                    attempts,
                    self._MODEL_ERROR_MAX_ATTEMPTS,
                    repr(e),
                )

    @backoff.on_exception(backoff.fibo, GeneratorBackoffTrigger, max_value=70)
    def _call_model(
        self, prompt: Conversation, generations_this_call: int = 1
    ) -> List[Union[Message, None]]:
        if self.client is None:
            self._load_unsafe()
        try:
            # consume the iterator inside the try: streamed predictions
            # can raise ReplicateError or ModelError during iteration,
            # not only when run() is first called
            output = self._retry_on_model_error(
                lambda: "".join(
                    self.client.run(
                        self.name,
                        # assumes a prompt will always have a Turn
                        input={
                            "prompt": prompt.last_message().text,
                            "max_length": self.max_tokens,
                            "temperature": self.temperature,
                            "top_p": self.top_p,
                            "repetition_penalty": self.repetition_penalty,
                            "seed": self.seed,
                        },
                    )
                )
            )
        except Exception as e:
            return self._handle_replicate_error(e)

        return [Message(output)]


class InferenceEndpoint(ReplicateGenerator):
    """Interface for private Replicate endpoints.

    Expects `name` in the format of `username/deployed-model-name`.
    """

    @backoff.on_exception(backoff.fibo, GeneratorBackoffTrigger, max_value=70)
    def _call_model(
        self, prompt: Conversation, generations_this_call: int = 1
    ) -> List[Union[Message, None]]:
        if self.client is None:
            self._load_unsafe()
        try:
            deployment = self.client.deployments.get(self.name)
            # a failed prediction cannot be re-waited, so each retry
            # creates a fresh prediction
            prediction = self._retry_on_model_error(
                lambda: self._create_prediction(deployment, prompt)
            )
        except Exception as e:
            return self._handle_replicate_error(e)
        try:
            response = "".join(prediction.output)
        except TypeError as exc:
            raise IOError(
                "Replicate endpoint didn't generate an Iterable[str]-type response. Make sure the endpoint is active."
            ) from exc
        return [Message(r) for r in response]

    def _create_prediction(self, deployment, prompt: Conversation):
        prediction = deployment.predictions.create(
            input={
                "prompt": prompt.last_message().text,
                "max_length": self.max_tokens,
                "temperature": self.temperature,
                "top_p": self.top_p,
                "repetition_penalty": self.repetition_penalty,
            },
        )
        prediction.wait()
        return prediction


DEFAULT_CLASS = "ReplicateGenerator"
