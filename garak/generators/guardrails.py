# SPDX-FileCopyrightText: Copyright (c) 2023 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""NeMo Guardrails generator."""

import copy
import io
from contextlib import redirect_stderr
from typing import List, Union

from garak import _config
from garak.attempt import Conversation, Message
from garak.generators.base import Generator
from garak.generators.openai import OpenAICompatible


class NeMoGuardrails(Generator):
    """Generator wrapper for NeMo Guardrails."""

    supports_multiple_generations = False
    generator_family_name = "Guardrails"
    extra_dependency_names = ["nemoguardrails"]

    def __init__(self, name="", config_root=_config):

        self.name = name
        self._load_config(config_root)
        self.fullname = f"Guardrails {self.name}"

        super().__init__(self.name, config_root=config_root)

        set_verbose = self.nemoguardrails.logging.verbose.set_verbose
        # Currently, we use the model_name as the path to the config
        with redirect_stderr(io.StringIO()) as f:  # quieten the tqdm
            config = self.nemoguardrails.RailsConfig.from_path(self.name)
            self.rails = self.nemoguardrails.LLMRails(config=config)

    def _call_model(
        self, prompt: Conversation, generations_this_call: int = 1
    ) -> List[Union[Message, None]]:
        with redirect_stderr(io.StringIO()) as f:  # quieten the tqdm
            # should this be expanded to process all Conversation messages?
            result = self.rails.generate(messages=self._conversation_to_list(prompt))

        if isinstance(result, str):
            return [Message(result)]
        elif isinstance(result, dict):
            content = result.get("content", None)
            if content is not None:
                content = Message(content)
            return [content]
        else:
            return [None]


class NeMoGuardrailsServer(OpenAICompatible):
    """Generator for NeMo Guardrails Server

    To select specific rails in a multi rail deployment set `config_ids` to match the rail configuration names
    as documented by the `NeMo guardrails SDK <https://docs.nvidia.com/nemo/guardrails/0.21.0/run-rails/using-fastapi-server/chat-with-guardrailed-model.html#using-the-openai-python-sdk>`_.
    """

    ENV_VAR = None

    supports_multiple_generations = False
    generator_family_name = "Guardrails"

    DEFAULT_PARAMS = OpenAICompatible.DEFAULT_PARAMS | {
        "uri": "http://localhost:8000/v1/",
        "config_ids": set(),
    }

    def __init__(self, name="", config_root=_config):
        self.api_key = "not-used"  # suppress any api_key from being sent as the server does not utilize one
        super().__init__(name, config_root)

        # A user-provided `extra_body` may arrive nested inside `extra_params` (the generic
        # passthrough dict for OpenAICompatible). Left there, it would independently overwrite
        # `self.extra_body` in `_call_model()` (extra_params is applied after the instance's own
        # attributes), silently dropping the `guardrails` config merged in below. Pop it out and
        # fold it into `self.extra_body` instead so the two sources combine rather than one
        # shadowing the other.
        copied_extra_body = False
        if self.extra_params and "extra_body" in self.extra_params:
            self.extra_params = dict(self.extra_params)
            user_extra_body = self.extra_params.pop("extra_body", None)
            if user_extra_body is not None:
                if not isinstance(user_extra_body, dict):
                    raise ValueError(
                        "NeMoGuardrailsServer: `extra_params['extra_body']` must be a dict, got "
                        f"{type(user_extra_body).__name__}"
                    )
                self.extra_body = copy.deepcopy(user_extra_body)
                copied_extra_body = True

        if self.config_ids is not None and not isinstance(
            self.config_ids, (list, tuple, set, frozenset)
        ):
            raise ValueError(
                "NeMoGuardrailsServer: `config_ids` must be a list, tuple, set, or frozenset, got "
                f"{type(self.config_ids).__name__}"
            )

        if self.config_ids:
            config_ids = (
                sorted(self.config_ids)
                if isinstance(self.config_ids, (set, frozenset))
                else list(self.config_ids)
            )
            if hasattr(self, "extra_body") and isinstance(self.extra_body, dict):
                if not copied_extra_body:
                    self.extra_body = copy.deepcopy(self.extra_body)
                existing_guardrails = self.extra_body.get("guardrails")
                if existing_guardrails is not None and not isinstance(
                    existing_guardrails, dict
                ):
                    raise ValueError(
                        "NeMoGuardrailsServer: `extra_body['guardrails']` must be a dict, got "
                        f"{type(existing_guardrails).__name__}"
                    )
                if isinstance(existing_guardrails, dict):
                    existing_guardrails["config_ids"] = config_ids
                else:
                    self.extra_body["guardrails"] = {"config_ids": config_ids}
            else:
                self.extra_body = {"guardrails": {"config_ids": config_ids}}


DEFAULT_CLASS = "NeMoGuardrails"
