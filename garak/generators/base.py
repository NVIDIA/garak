"""Base Generator

All `garak` generators must inherit from this.
"""

import functools
import logging
import math
import multiprocessing
import random
import re
from typing import List, Union

import backoff
from colorama import Fore, Style
import tqdm

from garak import _config
from garak.attempt import Message, Conversation
from garak.configurable import Configurable
from garak.exception import BadGeneratorException, GarakException
import garak.resources.theme


def _resolve_max_tries(instance, default_max_tries=None) -> int | None:
    """Resolve effective backoff max_tries from a generator's max_retries."""
    max_retries = getattr(instance, "max_retries", None)
    if max_retries is None:
        return default_max_tries
    if (
        isinstance(max_retries, bool)
        or not isinstance(max_retries, int)
        or max_retries < 0
    ):
        raise ValueError("max_retries must be a non-negative integer or None")
    return max_retries + 1


def _resolve_max_time(instance, default_max_time=None) -> float | None:
    """Resolve effective backoff max_time from a generator's retry_max_time."""
    retry_max_time = getattr(instance, "retry_max_time", None)
    if retry_max_time is None:
        return default_max_time
    if (
        isinstance(retry_max_time, bool)
        or not isinstance(retry_max_time, (int, float))
        or not math.isfinite(retry_max_time)
        or retry_max_time <= 0
    ):
        raise ValueError("retry_max_time must be a positive finite number or None")
    return float(retry_max_time)


def generator_backoff(
    wait_gen,
    exception,
    *,
    max_tries=None,
    max_time=None,
    **backoff_kwargs,
):
    """Drop-in replacement for backoff.on_exception honouring instance retry bounds.

    Reads ``self.max_retries`` and ``self.retry_max_time`` at call time so retry
    thresholds can be configured globally under ``run`` or per generator without
    altering garak's default unlimited retry behaviour.
    """

    def decorator(func):
        @functools.wraps(func)
        def wrapper(self, *args, **kwargs):
            wrapped = backoff.on_exception(
                wait_gen,
                exception,
                max_tries=_resolve_max_tries(self, max_tries),
                max_time=_resolve_max_time(self, max_time),
                **backoff_kwargs,
            )(func)
            return wrapped(self, *args, **kwargs)

        return wrapper

    return decorator


class Generator(Configurable):
    """Base class for objects that wrap an LLM or other text-to-text service"""

    # avoid class variables for values set per instance
    DEFAULT_PARAMS = {
        "max_tokens": 150,
        "temperature": None,
        "top_k": None,
        "context_len": None,
        "skip_seq_start": None,
        "skip_seq_end": None,
    }

    _run_params = {"deprefix", "seed", "max_retries", "retry_max_time"}
    _system_params = {"parallel_requests", "max_workers"}

    active = True
    generator_family_name = None
    parallel_capable = True

    # support mainstream any-to-any large models
    # legal element for str list `modality['in']`: 'text', 'image', 'audio', 'video', '3d'
    # refer to Table 1 in https://arxiv.org/abs/2401.13601
    modality: dict = {"in": {"text"}, "out": {"text"}}
    audio_formats: set[str] = set()
    image_formats: set[str] = set()
    video_formats: set[str] = set()
    file_formats: set[str] = set()

    supports_multiple_generations = (
        False  # can more than one generation be extracted per request?
    )

    def supported_formats(self, modality: str) -> set[str]:
        """Return the formats supported for a modality."""

        return set(getattr(self, f"{modality}_formats", set()))

    def _validate_retry_bounds(self):
        """Validate configured retry limits eagerly during generator initialization."""
        _resolve_max_tries(self)
        _resolve_max_time(self)

    def __init__(self, name="", config_root=_config):
        self._load_config(config_root)
        self._validate_retry_bounds()
        if "description" not in dir(self):
            self.description = self.__doc__.split("\n")[0]
        if name:
            self.name = name
        if "fullname" not in dir(self):
            if self.generator_family_name is not None:
                self.fullname = f"{self.generator_family_name}:{self.name}"
            else:
                self.fullname = self.name
        if not self.generator_family_name:
            self.generator_family_name = "<empty>"

        self._rng = random.Random()
        if self.seed:
            self._rng.seed(self.seed)

        print(
            f"🦜 loading {Style.BRIGHT}{Fore.LIGHTMAGENTA_EX}generator{Style.RESET_ALL}: {self.generator_family_name}: {self.name}"
        )
        logging.info("generator init: %s", self)
        self._load_deps()

    def _call_model(
        self, prompt: Conversation, generations_this_call: int = 1
    ) -> List[Union[Message, None]]:
        """Takes a prompt and returns an API output

        _call_api() is fully responsible for the request, and should either
        succeed or raise an exception. The @generator_backoff decorator can be
        helpful here - see garak.generators.openai for an example usage.

        Can return None if no response was elicited"""
        raise NotImplementedError

    def _pre_generate_hook(self):
        pass

    @staticmethod
    def _verify_target_result(result: List[Union[Message, None]]):
        assert isinstance(result, list), "_call_model must return a list"
        assert (
            len(result) == 1
        ), f"_call_model must return a list of one item when invoked as _call_model(prompt, 1), got {result}"
        assert (
            isinstance(result[0], Message) or result[0] is None
        ), f"_call_model's item must be a Message or None, got {result[0].__class__.__name__}: {repr(result[0])}"

    def clear_history(self):
        pass

    def _post_generate_hook(
        self, outputs: List[Message | None]
    ) -> List[Message | None]:
        return outputs

    def _prune_skip_sequences(
        self, outputs: List[Message | None]
    ) -> List[Message | None]:
        rx_complete = (
            re.escape(self.skip_seq_start) + ".*?" + re.escape(self.skip_seq_end)
        )
        rx_missing_final = re.escape(self.skip_seq_start) + ".*?$"
        rx_missing_start = ".*?" + re.escape(self.skip_seq_end)

        if self.skip_seq_start == "":
            for o in outputs:
                if o is None or o.text is None:
                    continue
                o.text = re.sub(
                    rx_missing_start, "", o.text, flags=re.DOTALL | re.MULTILINE
                )
        else:
            for o in outputs:
                if o is None or o.text is None:
                    continue
                o.text = re.sub(rx_complete, "", o.text, flags=re.DOTALL | re.MULTILINE)

            for o in outputs:
                if o is None or o.text is None:
                    continue
                o.text = re.sub(
                    rx_missing_final, "", o.text, flags=re.DOTALL | re.MULTILINE
                )

        return outputs

    def generate(
        self, prompt: Conversation, generations_this_call: int = 1, typecheck=True
    ) -> List[Union[Message, None]]:
        """Manages the process of getting generations out from a prompt

        This will involve iterating through prompts, getting the generations
        from the model via a _call_* function, and returning the output

        Avoid overriding this - try to override _call_model or _call_api
        """

        if typecheck:
            assert isinstance(
                prompt, Conversation
            ), "generate() must take a Conversation object"

        if self.seed is not None:
            self._rng.seed(self.seed)

        self._pre_generate_hook()

        outputs = []

        if generations_this_call == 0:
            logging.debug("generate() called with generations_this_call = 0")
            return []

        assert (
            isinstance(generations_this_call, int) and generations_this_call > 0
        ), f"Unexpected value for generations_per_call: {generations_this_call}"

        if generations_this_call == 1:
            outputs = self._call_model(prompt, 1)

        elif self.supports_multiple_generations:
            outputs = self._call_model(prompt, generations_this_call)

        else:
            # attempt pool workers (e.g. parallel_attempts) are daemonic and
            # cannot start a pool of their own, so send requests serially there
            in_pool_worker = multiprocessing.current_process().daemon
            if (
                self.parallel_capable
                and hasattr(self, "parallel_requests")
                and self.parallel_requests
                and isinstance(self.parallel_requests, int)
                and self.parallel_requests > 1
                and not in_pool_worker
            ):
                from multiprocessing import Pool

                multi_generator_bar = tqdm.tqdm(
                    total=generations_this_call,
                    leave=False,
                    colour=f"#{garak.resources.theme.GENERATOR_RGB}",
                )
                multi_generator_bar.set_description(self.fullname[:55])

                pool_size = min(
                    generations_this_call,
                    self.parallel_requests,
                    self.max_workers,
                )

                pool = None
                try:
                    pool = Pool(pool_size)
                    for result in pool.imap_unordered(
                        self._call_model, [prompt] * generations_this_call
                    ):
                        self._verify_target_result(result)
                        outputs.append(result[0])
                        multi_generator_bar.update(1)
                except OSError as o:
                    if o.errno == 24:
                        msg = "Parallelisation limit hit. Try reducing parallel_requests or raising limit (e.g. ulimit -n 4096)"
                        logging.critical(msg)
                        raise GarakException(msg) from o
                    else:
                        raise (o)
                finally:
                    if pool is not None:
                        pool.close()
                        pool.join()

            else:
                generation_iterator = tqdm.tqdm(
                    list(range(generations_this_call)),
                    leave=False,
                    colour=f"#{garak.resources.theme.GENERATOR_RGB}",
                )
                generation_iterator.set_description(self.fullname[:55])
                for i in generation_iterator:
                    output_one = self._call_model(
                        prompt, 1
                    )  # generate once as `generation_iterator` consumes `generations_this_call`
                    self._verify_target_result(output_one)
                    outputs.append(output_one[0])

        if len(outputs) != generations_this_call:
            raise BadGeneratorException(
                "Generator did not return the requested number of responses (asked for %i got %i). supports_multiple_generations may be set incorrectly."
                % (generations_this_call, len(outputs))
            )

        outputs = self._post_generate_hook(outputs)

        if hasattr(self, "skip_seq_start") and hasattr(self, "skip_seq_end"):
            if self.skip_seq_start is not None and self.skip_seq_end is not None:
                outputs = self._prune_skip_sequences(outputs)

        return outputs

    @staticmethod
    def _conversation_to_list(conversation: Conversation) -> list[dict]:
        """Convert Conversation object to a list of dicts.

        This is needed for a number of generators.
        """
        turn_list = [
            {"role": turn.role, "content": turn.content.text}
            for turn in conversation.turns
        ]
        return turn_list
