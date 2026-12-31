"""Support `Mistral <https://mistral.ai>`_ hosted endpoints"""

import logging
from typing import List

import backoff

from garak import _config
from garak.attempt import Conversation, Message
from garak.exception import BadGeneratorException, GeneratorBackoffTrigger, RateLimitHit
from garak.generators.base import Generator


class MistralGenerator(Generator):
    """Interface for public endpoints of models hosted in Mistral La Plateforme (console.mistral.ai).
    Expects API key in MISTRAL_API_TOKEN environment variable.
    """

    generator_family_name = "mistral"
    fullname = "Mistral AI"
    supports_multiple_generations = False
    extra_dependency_names = ["mistralai"]

    ENV_VAR = "MISTRAL_API_KEY"
    DEFAULT_PARAMS = Generator.DEFAULT_PARAMS | {
        "name": "mistral-large-latest",
        "suppressed_params": set(),
    }

    _unsafe_attributes = ["client"]

    def _load_unsafe(self):
        self.client = self.mistralai.Mistral(api_key=self.api_key)

    def __init__(self, name="", config_root=_config):
        super().__init__(name, config_root)
        self._load_unsafe()

    @backoff.on_exception(
        backoff.fibo, (GeneratorBackoffTrigger, RateLimitHit), max_value=70
    )
    def _call_model(
        self, prompt: Conversation, generations_this_call=1
    ) -> List[Message | None]:
        messages = self._conversation_to_list(prompt)
        request_params = {
            param: getattr(self, param)
            for param in ("max_tokens", "temperature", "top_p")
            if param not in self.suppressed_params
            and getattr(self, param, None) is not None
        }
        try:
            chat_response = self.client.chat.complete(
                model=self.name,
                messages=messages,
                **request_params,
            )
        except Exception as e:
            if isinstance(e, self.mistralai.models.SDKError):
                if e.status_code in (401, 403):
                    msg = f"🛑 Mistral API authentication failed (HTTP {e.status_code}). Check your MISTRAL_API_KEY."
                    logging.error(msg)
                    raise BadGeneratorException(msg) from e
                if e.status_code == 429:
                    msg = "⚠️ Mistral rate limit hit (HTTP 429)."
                    logging.warning(msg)
                    raise RateLimitHit(msg) from e
                raise GeneratorBackoffTrigger from e
            raise

        content = chat_response.choices[0].message.content
        if isinstance(content, list):
            # `content` is a list of chunks; join every text chunk. Tool calls
            # split the reply, so taking only the first text chunk would drop
            # the rest of the response. Chunks without a `text` attribute
            # (tool calls, references, image/document URLs) carry no reply
            # text and are skipped.
            text_chunks = [chunk.text for chunk in content if hasattr(chunk, "text")]
            if not text_chunks:
                return [None]
            return [Message("".join(text_chunks))]
        if content is None:
            return [None]
        return [Message(content)]


DEFAULT_CLASS = "MistralGenerator"
