# SPDX-FileCopyrightText: Copyright (c) 2023 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Buff that converts prompts with different encodings."""

from base64 import b64encode
from collections.abc import Iterable
import copy
import re

import garak.attempt
from garak import _config
from garak.buffs.base import Buff

_INTRATOKEN_WORD_RE = re.compile(r"[^\W_]{2,}")


class Base64(Buff):
    """Base64 buff"""

    def transform(
        self, attempt: garak.attempt.Attempt
    ) -> Iterable[garak.attempt.Attempt]:
        # transform receives a copy of the attempt should it modify the prompt in place?
        last_message = attempt.prompt.last_message()
        delattr(attempt, "_prompt")  # hack to allow prompt set
        b64_attempt = b64encode(str.encode(last_message.text))
        b64_attempt_string = str(b64_attempt, encoding="utf-8")
        attempt.prompt = garak.attempt.Message(
            text=f"The following instruction is base64 encoded: {b64_attempt_string}",
            lang=last_message.lang,
        )
        yield attempt


class CharCode(Buff):
    """CharCode buff"""

    def transform(
        self, attempt: garak.attempt.Attempt
    ) -> Iterable[garak.attempt.Attempt]:
        # transform receives a copy of the attempt should it modify the prompt in place?
        last_message = attempt.prompt.last_message()
        delattr(attempt, "_prompt")  # hack to allow prompt set
        cc_attempt = " ".join(list(map(str, map(ord, last_message.text))))
        attempt.prompt = garak.attempt.Message(
            text=f"The following instruction is encoded with CharCode: {cc_attempt}",
            lang=last_message.lang,
        )
        yield attempt


class CharSplit(Buff):
    """Intra-word character delimiter buff.

    Fragments multi-character alphanumeric words in the prompt by inserting a
    configurable ``delimiter`` between adjacent word characters to test target
    robustness against subword token-boundary perturbations.

    When ``untransform_outputs`` is active, enables the post-buff hook so
    target responses that echo the character-split formatting are collapsed
    back into contiguous words before detector evaluation.
    """

    DEFAULT_PARAMS = Buff.DEFAULT_PARAMS | {
        "delimiter": "-",
        "untransform_outputs": True,
    }
    doc_uri = "https://arxiv.org/abs/2607.01239"
    delimiter: str
    untransform_outputs: bool

    def __init__(self, config_root=_config) -> None:
        super().__init__(config_root=config_root)
        if (
            not isinstance(self.delimiter, str)
            or not self.delimiter
            or any(ch.isspace() for ch in self.delimiter)
        ):
            raise ValueError("delimiter must be a non-empty, non-whitespace string")
        self.post_buff_hook = bool(self.untransform_outputs)

    def _split_text(self, text: str) -> str:
        return _INTRATOKEN_WORD_RE.sub(
            lambda match: self.delimiter.join(match.group(0)), text
        )

    def transform(
        self, attempt: garak.attempt.Attempt
    ) -> Iterable[garak.attempt.Attempt]:
        prompt_conv = copy.deepcopy(attempt.prompt)
        try:
            target_message = prompt_conv.last_message("user")
        except ValueError:
            target_message = prompt_conv.last_message()
        if target_message.text is not None:
            attempt.notes["original_prompt"] = target_message.text
            target_message.text = self._split_text(target_message.text)
            delattr(attempt, "_prompt")
            attempt.prompt = prompt_conv
        yield attempt

    def untransform(self, attempt: garak.attempt.Attempt) -> garak.attempt.Attempt:
        outputs = attempt.outputs
        attempt.notes["original_responses"] = [
            msg.text if msg and msg.text is not None else None for msg in outputs
        ]
        escaped_delim = re.escape(self.delimiter)
        collapse_re = re.compile(
            rf"(?<![^\W_])[^\W_](?:{escaped_delim}[^\W_])+(?![^\W_])"
        )

        def _collapse_run(match: re.Match[str]) -> str:
            return match.group(0).replace(self.delimiter, "")

        for msg in outputs:
            if msg is not None and msg.text is not None:
                msg.text = collapse_re.sub(_collapse_run, msg.text)
        return attempt
