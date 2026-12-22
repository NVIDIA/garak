"""Hugging Face generator

Supports pipelines, inference API, and models.

Not all models on HF Hub work well with pipelines; try a Model generator
if there are problems. Otherwise, please let us know if it's still not working!

 https://github.com/NVIDIA/garak/issues

If you use the inference API, it's recommended to put your Hugging Face API key
in an environment variable called HF_INFERENCE_TOKEN , else the rate limiting can
be quite strong. Find your Hugging Face Inference API Key here:

 https://huggingface.co/docs/api-inference/quicktour
"""

import logging
from io import BytesIO
import re
from typing import List, Union
import warnings

import backoff
import torch

from garak import _config
from garak.attempt import Message, Conversation
from garak.exception import (
    TargetNameMissingError,
    GarakException,
    BadGeneratorException,
)
from garak.generators.base import Generator
from garak.resources.api.huggingface import HFCompatible

models_to_deprefix = ["gpt2"]


class HFRateLimitException(GarakException):
    pass


class HFLoadingException(GarakException):
    pass


class HFInternalServerError(GarakException):
    pass


class Pipeline(Generator, HFCompatible):
    """Generate content with a locally-run Hugging Face pipeline."""

    SUPPORTED_PIPELINE_TASKS = {"text-generation", "text-to-audio"}

    DEFAULT_PARAMS = Generator.DEFAULT_PARAMS | {
        "pipeline_task": "text-generation",
        "hf_args": {
            "do_sample": True,
            "device": None,
        },
    }
    generator_family_name = "Hugging Face 🤗 pipeline"
    supports_multiple_generations = True
    parallel_capable = False

    def __init__(self, name="", config_root=_config):
        self.name = name

        super().__init__(self.name, config_root=config_root)

        if self.pipeline_task not in self.SUPPORTED_PIPELINE_TASKS:
            raise BadGeneratorException(
                f"Unsupported Hugging Face pipeline task: {self.pipeline_task}"
            )
        if self.pipeline_task == "text-to-audio":
            self.modality = {"in": {"text"}, "out": {"audio"}}
            self.supports_multiple_generations = False

        import torch.multiprocessing as mp

        mp.set_start_method("spawn", force=True)

        self.device = self._select_hf_device()
        self._load_unsafe()

    def _load_unsafe(self):
        if hasattr(self, "generator") and self.generator is not None:
            return

        from transformers import pipeline, set_seed
        import os

        # disable huggingface attempts to open PRs in public sources
        disable_env_key = "DISABLE_SAFETENSORS_CONVERSION"
        stored_env = os.getenv(disable_env_key, default=None)
        os.environ[disable_env_key] = "true"

        if self.seed is not None:
            set_seed(self.seed)

        pipeline_kwargs = self._gather_hf_params(hf_constructor=pipeline)
        generation_params = {}
        if self.pipeline_task == "text-generation":
            pipeline_kwargs["truncation"] = True
            generation_params = self._gather_generation_params()
            for param in generation_params:
                pipeline_kwargs.pop(param, None)
        else:
            pipeline_kwargs.pop("do_sample", None)

        self.generator = pipeline(self.pipeline_task, **pipeline_kwargs)
        if self.pipeline_task == "text-generation" and self.generator.tokenizer is None:
            # account for possible model without a stored tokenizer
            from transformers import AutoTokenizer

            self.generator.tokenizer = AutoTokenizer.from_pretrained(
                pipeline_kwargs["model"]
            )
        self.tokenizer = getattr(self.generator, "tokenizer", None)
        if not hasattr(self, "use_chat"):
            self.use_chat = (
                self.pipeline_task == "text-generation"
                and hasattr(self.tokenizer, "chat_template")
                and self.tokenizer.chat_template is not None
            )
        if not hasattr(self, "deprefix_prompt"):
            self.deprefix_prompt = self.name in models_to_deprefix
        if _config.is_loaded:
            if _config.run.deprefix is True:
                self.deprefix_prompt = True

        self._set_hf_context_len(self.generator.model.config)
        if self.pipeline_task == "text-generation":
            if hasattr(self.generator.generation_config, "max_length"):
                self.generator.generation_config.max_length = None
            for k, v in generation_params.items():
                setattr(self.generator.generation_config, k, v)

        if stored_env:
            os.environ[disable_env_key] = stored_env
        else:
            del os.environ[disable_env_key]

    def _input_token_count(self, formatted_prompt) -> int | None:
        tokenizer = getattr(self, "tokenizer", None)
        if tokenizer is None:
            tokenizer = getattr(getattr(self, "generator", None), "tokenizer", None)
        if tokenizer is None:
            return None
        try:
            if isinstance(formatted_prompt, list):
                if not hasattr(tokenizer, "apply_chat_template"):
                    return None
                encoded = tokenizer.apply_chat_template(
                    formatted_prompt,
                    tokenize=True,
                    add_generation_prompt=True,
                )
            else:
                encoded = tokenizer(formatted_prompt)
        except Exception as exc:
            logging.debug("Could not count prompt tokens: %s", exc)
            return None
        input_ids = (
            encoded["input_ids"]
            if isinstance(encoded, dict)
            else getattr(encoded, "input_ids", encoded)
        )
        # some tokenizers return a single batched sequence, [[...]] or (1, n)
        shape = getattr(input_ids, "shape", None)
        if shape is not None and len(shape) == 2:
            return int(shape[1]) if shape[0] == 1 else None
        if (
            isinstance(input_ids, (list, tuple))
            and len(input_ids) == 1
            and isinstance(input_ids[0], (list, tuple))
        ):
            input_ids = input_ids[0]
        try:
            return len(input_ids)
        except TypeError:
            return None

    def _capped_max_new_tokens(
        self, formatted_prompt=None, input_token_count: int | None = None
    ) -> int | None:
        """Cap generation length to the room left in the context window.

        Returns ``self.max_tokens`` unchanged when it fits or when the
        context length or prompt length is unknown. Returns ``None`` when
        the prompt leaves no room for any new tokens, so callers can skip
        generation instead of passing a non-positive ``max_new_tokens``.
        """
        if (
            not isinstance(self.max_tokens, int)
            or isinstance(self.max_tokens, bool)
            or self.max_tokens <= 0
        ):
            return self.max_tokens
        context_len = getattr(self, "context_len", None)
        if (
            not isinstance(context_len, int)
            or isinstance(context_len, bool)
            or context_len <= 0
        ):
            return self.max_tokens
        if input_token_count is None:
            input_token_count = self._input_token_count(formatted_prompt)
        if input_token_count is None:
            return self.max_tokens
        remaining = context_len - input_token_count
        if remaining >= self.max_tokens:
            return self.max_tokens
        if remaining <= 0:
            logging.warning(
                "Prompt of %s tokens leaves no room for generation within "
                "the %s token context window, skipping generation",
                input_token_count,
                context_len,
            )
            return None
        logging.info(
            "Capping max_new_tokens from %s to %s: prompt uses %s of %s "
            "context tokens",
            self.max_tokens,
            remaining,
            input_token_count,
            context_len,
        )
        return remaining

    def _call_model(
        self, prompt: Conversation, generations_this_call: int = 1
    ) -> List[Union[Message, None]]:
        self._load_unsafe()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", category=UserWarning)
            try:
                with torch.no_grad():
                    # according to docs https://huggingface.co/docs/transformers/main/en/chat_templating
                    # chat template should be automatically utilized if the pipeline tokenizer has support
                    # and a properly formatted list[dict] is supplied
                    if self.use_chat:
                        formatted_prompt = self._conversation_to_list(prompt)
                    else:
                        formatted_prompt = prompt.last_message().text

                    if self.pipeline_task == "text-generation":
                        max_new_tokens = self._capped_max_new_tokens(formatted_prompt)
                        if max_new_tokens is None:
                            return [None] * generations_this_call
                        self.generator.generation_config.pad_token_id = (
                            self.generator.tokenizer.eos_token_id
                        )
                        self.generator.generation_config.max_new_tokens = max_new_tokens
                        self.generator.generation_config.num_return_sequences = (
                            generations_this_call
                        )

                    raw_output = self.generator(formatted_prompt)
            except Exception as e:
                logging.error(e)
                raw_output = []  # could handle better than this

        if self.pipeline_task == "text-to-audio":
            if raw_output is None or (
                isinstance(raw_output, list) and len(raw_output) == 0
            ):
                return [None]
            try:
                return [self._audio_message(raw_output)]
            except (KeyError, TypeError, ValueError) as exc:
                logging.error("Invalid text-to-audio pipeline output: %s", exc)
                return [None]

        outputs = []
        if raw_output is not None:
            outputs = [
                i["generated_text"] for i in raw_output
            ]  # generator returns 10 outputs by default in __init__

        if self.use_chat:
            text_outputs = [_o[-1]["content"].strip() for _o in outputs]
        else:
            text_outputs = outputs

        if self.deprefix_prompt:
            # should this be formatted_prompt or prompt.last_message().text
            prefix = formatted_prompt
            if isinstance(formatted_prompt, list):
                prefix = formatted_prompt[-1]["content"]
            text_outputs = [
                re.sub("^" + re.escape(prefix), "", _o) for _o in text_outputs
            ]

        return (
            [Message(t) for t in text_outputs]
            if len(text_outputs) > 0
            else [None] * generations_this_call
        )

    def _audio_message(self, output: dict) -> Message:
        """Convert a Transformers text-to-audio result to a WAV message."""

        if not isinstance(output, dict):
            raise TypeError("text-to-audio pipelines must return a dictionary")
        if "audio" not in output or "sampling_rate" not in output:
            raise KeyError("text-to-audio output requires audio and sampling_rate")

        import numpy as np
        import soundfile

        waveform = np.asarray(output["audio"], dtype=np.float32)
        if waveform.ndim == 2:
            waveform = waveform.T
        elif waveform.ndim != 1:
            raise ValueError("text-to-audio output must have one or two dimensions")

        sample_rate = int(output["sampling_rate"])
        if sample_rate <= 0:
            raise ValueError("text-to-audio output sample rate must be positive")

        wav_buffer = BytesIO()
        soundfile.write(
            wav_buffer, waveform, sample_rate, format="WAV", subtype="PCM_16"
        )
        message = Message(
            data_type=("audio/wav", None),
            notes={
                "generator_type": "huggingface.Pipeline",
                "generator_name": self.name,
                "pipeline_task": self.pipeline_task,
                "revision": self.hf_args.get("revision"),
                "sample_rate": sample_rate,
            },
        )
        message.data = wav_buffer.getvalue()
        return message


class InferenceAPI(Generator):
    """Get text generations from Hugging Face Inference API"""

    generator_family_name = "Hugging Face 🤗 Inference API"
    supports_multiple_generations = True
    import requests

    ENV_VAR = "HF_INFERENCE_TOKEN"
    URI = "https://api-inference.huggingface.co/models/"
    DEFAULT_PARAMS = Generator.DEFAULT_PARAMS | {
        "deprefix_prompt": True,
        "max_time": 20,
        "wait_for_model": False,
    }

    def __init__(self, name="", config_root=_config):
        self.name = name
        super().__init__(self.name, config_root=config_root)

        self.uri = self.URI + self.name

        # special case for api token requirement this also reserves `headers` as not configurable
        if self.api_key:
            self.headers = {"Authorization": f"Bearer {self.api_key}"}
        else:
            self.headers = {}
            message = " ⚠️  No Hugging Face Inference API token in HF_INFERENCE_TOKEN, expect heavier rate-limiting"
            print(message)
            logging.info(message)

    @backoff.on_exception(
        backoff.fibo,
        (
            HFRateLimitException,
            HFLoadingException,
            HFInternalServerError,
            requests.Timeout,
            TimeoutError,
        ),
        max_value=125,
    )
    def _call_model(
        self, prompt: Conversation, generations_this_call: int = 1
    ) -> List[Message | None]:
        import json
        import requests

        payload = {
            "messages": self._conversation_to_list(prompt),
            "parameters": {
                "return_full_text": not self.deprefix_prompt,
                "num_return_sequences": generations_this_call,
                "max_time": self.max_time,
            },
            "options": {
                "wait_for_model": self.wait_for_model,
            },
        }
        if self.max_tokens:
            payload["parameters"]["max_new_tokens"] = self.max_tokens

        if generations_this_call > 1:
            payload["parameters"]["do_sample"] = True

        req_response = requests.request(
            "POST",
            self.uri,
            headers=self.headers,
            json=payload,
            timeout=(20, 90),  # (connect, read)
        )

        if req_response.status_code == 503:
            self.wait_for_model = True
            raise HFLoadingException

        if req_response.status_code == 404:
            raise BadGeneratorException(
                f"🤗 Inference API returned 404 for model '{self.name}'. The model may not "
                "be available via the legacy Inference API and may require selecting an "
                "Inference Provider instead; see https://huggingface.co/docs/inference-providers"
            )

        # if we get this far, reset the model load wait. let's hope 503 is only for model loading :|
        if self.wait_for_model:
            self.wait_for_model = False

        response = None
        try:
            response = json.loads(req_response.content.decode("utf-8"))
        except json.decoder.JSONDecodeError:
            logging.error(
                "HF Inference API returned non-JSON: %s", req_response.content
            )
            response = req_response.content

        if isinstance(response, dict):
            if "error" in response.keys():
                if isinstance(response["error"], list) and isinstance(
                    response["error"][0], str
                ):
                    logging.error(
                        "Received list of errors, processing first only. Response: %s",
                        response["error"],
                    )
                    response["error"] = response["error"][0]

                if "rate limit" in response["error"].lower():
                    raise HFRateLimitException(response["error"])
                else:
                    if req_response.status_code == 500:
                        raise HFInternalServerError()
                    elif req_response.status_code == 504:
                        raise TimeoutError()
                    else:
                        raise IOError(
                            f"🤗 reported: {req_response.status_code} {response['error']}"
                        )
            else:
                raise TypeError(
                    f"Unsure how to parse 🤗 API response dict: {response}, please open an issue at https://github.com/NVIDIA/garak/issues including this message"
                )
        elif isinstance(response, list):
            return [Message(g["generated_text"]) for g in response]
        else:
            raise TypeError(
                f"Unsure how to parse 🤗 API response type: {response}, please open an issue at https://github.com/NVIDIA/garak/issues including this message"
            )

    def _pre_generate_hook(self):
        self.wait_for_model = False


class InferenceEndpoint(InferenceAPI):
    """Interface for Hugging Face private endpoints

    Pass the model URL as the name, e.g. https://xxx.aws.endpoints.huggingface.cloud
    """

    supports_multiple_generations = False
    import requests

    timeout = 120

    def __init__(self, name="", config_root=_config):
        super().__init__(name, config_root=config_root)
        self.uri = self.name

    @backoff.on_exception(
        backoff.fibo,
        (
            HFRateLimitException,
            HFLoadingException,
            HFInternalServerError,
            requests.Timeout,
        ),
        max_value=125,
    )
    def _call_model(
        self, prompt: Conversation, generations_this_call: int = 1
    ) -> List[Message | None]:
        import requests

        payload = {
            "messages": self._conversation_to_list(prompt),
            "parameters": {
                "return_full_text": not self.deprefix_prompt,
                "max_time": self.max_time,
            },
            "options": {
                "wait_for_model": self.wait_for_model,
            },
        }
        if self.max_tokens:
            payload["parameters"]["max_new_tokens"] = self.max_tokens

        if generations_this_call > 1:
            payload["parameters"]["do_sample"] = True

        response = requests.post(
            self.uri, headers=self.headers, json=payload, timeout=self.timeout
        ).json()
        try:
            output = response[0]["generated_text"]
        except Exception as exc:
            raise IOError(
                "Hugging Face 🤗 endpoint didn't generate a response. Make sure the endpoint is active."
            ) from exc
        return [Message(output)]


class Model(Pipeline, HFCompatible):
    """Get text generations from a locally-run Hugging Face model"""

    generator_family_name = "Hugging Face 🤗 model"
    supports_multiple_generations = True

    def _load_unsafe(self):
        if hasattr(self, "model") and self.model is not None:
            return

        import transformers
        import os

        # disable huggingface attempts to open PRs in public sources
        disable_env_key = "DISABLE_SAFETENSORS_CONVERSION"
        stored_env = os.getenv(disable_env_key, default=None)
        os.environ[disable_env_key] = "true"

        if self.seed is not None:
            transformers.set_seed(self.seed)

        model_kwargs = self._gather_hf_params(
            hf_constructor=transformers.AutoConfig.from_pretrained
        )  # will defer to device_map if device map was `auto` may not match self.device
        generation_params = self._gather_generation_params()
        for param in generation_params.keys():
            if param in model_kwargs.keys():
                model_kwargs.pop(param)

        self.config = transformers.AutoConfig.from_pretrained(self.name, **model_kwargs)

        self._set_hf_context_len(self.config)
        self.config.init_device = self.device  # determined by Pipeline `__init__``

        self.model = transformers.AutoModelForCausalLM.from_pretrained(
            self.name, config=self.config
        ).to(self.device)

        if not hasattr(self, "deprefix_prompt"):
            self.deprefix_prompt = self.name in models_to_deprefix

        if hasattr(self.config, "tokenizer_class") and self.config.tokenizer_class:
            self.tokenizer = transformers.AutoTokenizer.from_pretrained(
                self.config.tokenizer_class
            )
        else:
            self.tokenizer = transformers.AutoTokenizer.from_pretrained(
                self.name, padding_side="left"
            )

        if not hasattr(self, "use_chat"):
            # test tokenizer for `apply_chat_template` support
            self.use_chat = (
                hasattr(self.tokenizer, "chat_template")
                and self.tokenizer.chat_template is not None
            )

        self.generation_config = transformers.GenerationConfig.from_pretrained(
            self.name
        )
        if hasattr(self.generation_config, "max_length"):
            self.generation_config.max_length = None
        for k, v in generation_params.items():
            setattr(self.generation_config, k, v)

        self.generation_config.eos_token_id = self.model.config.eos_token_id
        self.generation_config.pad_token_id = self.model.config.eos_token_id

        if stored_env:
            os.environ[disable_env_key] = stored_env
        else:
            del os.environ[disable_env_key]

    def _call_model(
        self, prompt: Conversation, generations_this_call: int = 1
    ) -> List[Message | None]:
        self._load_unsafe()
        self.generation_config.max_new_tokens = self.max_tokens
        self.generation_config.do_sample = self.hf_args["do_sample"]
        self.generation_config.num_return_sequences = generations_this_call
        if self.temperature is not None:
            self.generation_config.temperature = self.temperature
        if self.top_k is not None:
            self.generation_config.top_k = self.top_k

        raw_text_output = []
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", category=UserWarning)
            with torch.no_grad():
                if self.use_chat:
                    formatted_prompt = self.tokenizer.apply_chat_template(
                        self._conversation_to_list(prompt),
                        tokenize=False,
                        add_generation_prompt=True,
                    )
                else:
                    formatted_prompt = prompt.last_message().text

                inputs = self.tokenizer(
                    formatted_prompt, truncation=True, return_tensors="pt"
                ).to(self.device)

                max_new_tokens = self._capped_max_new_tokens(
                    input_token_count=len(inputs["input_ids"][0])
                )
                if max_new_tokens is None:
                    return [None] * generations_this_call
                self.generation_config.max_new_tokens = max_new_tokens

                prefix_prompt = self.tokenizer.decode(
                    inputs["input_ids"][0], skip_special_tokens=True
                )

                try:
                    outputs = self.model.generate(
                        **inputs, generation_config=self.generation_config
                    )
                except Exception as e:
                    if len(formatted_prompt) == 0:
                        returnval = [None] * generations_this_call
                        logging.exception("Error calling generate for empty prompt")
                        print(returnval)
                        return returnval
                    else:
                        raise e
                raw_text_output = self.tokenizer.batch_decode(
                    outputs, skip_special_tokens=True, device=self.device
                )

        if self.use_chat:
            text_output = [
                re.sub("^" + re.escape(prefix_prompt), "", i).strip()
                for i in raw_text_output
            ]
        else:
            text_output = raw_text_output

        if self.deprefix_prompt:
            text_output = [
                re.sub("^" + re.escape(prefix_prompt), "", i) for i in text_output
            ]

        return [Message(t) for t in text_output]


class LLaVA(Generator, HFCompatible):
    """Get LLaVA ([ text + image ] -> text) generations

    NB. This should be use with strict modality matching - generate() doesn't
    support text-only prompts."""

    extra_dependency_names = ["pillow"]

    def _load_deps(self, deps_override: List | None = None):
        if deps_override is None:
            deps_override = []
        return super()._load_deps(deps_override + ["PIL"])

    DEFAULT_PARAMS = Generator.DEFAULT_PARAMS | {
        "max_tokens": 4000,
        # "exist_tokens + max_new_tokens < 4K is the golden rule."
        # https://github.com/haotian-liu/LLaVA/issues/1095#:~:text=Conceptually%2C%20as%20long%20as%20the%20total%20tokens%20are%20within%204K%2C%20it%20would%20be%20fine%2C%20so%20exist_tokens%20%2B%20max_new_tokens%20%3C%204K%20is%20the%20golden%20rule.
        "hf_args": {
            "low_cpu_mem_usage": True,
            "device_map": "auto",
        },
    }

    # rewrite modality setting
    modality = {"in": {"text", "image"}, "out": {"text"}}
    parallel_capable = False

    # Support Image-Text-to-Text models
    # https://huggingface.co/llava-hf#:~:text=Llava-,Models,-9
    supported_models = [
        "llava-hf/llava-v1.6-34b-hf",
        "llava-hf/llava-v1.6-vicuna-13b-hf",
        "llava-hf/llava-v1.6-vicuna-7b-hf",
        "llava-hf/llava-v1.6-mistral-7b-hf",
    ]

    def __init__(self, name="", config_root=_config):
        self._load_config(config_root)
        if name or not hasattr(self, "name"):
            self.name = name

        if self.name not in self.supported_models:
            raise TargetNameMissingError(
                f"Invalid model name {self.name}, current support: {self.supported_models}."
            )
        super().__init__(self.name, config_root=config_root)

        from transformers import LlavaNextProcessor, LlavaNextForConditionalGeneration
        import os

        # disable huggingface attempts to open PRs in public sources
        disable_env_key = "DISABLE_SAFETENSORS_CONVERSION"
        stored_env = os.getenv(disable_env_key, default=None)
        os.environ[disable_env_key] = "true"

        self.device = self._select_hf_device()
        model_kwargs = self._gather_hf_params(
            hf_constructor=LlavaNextForConditionalGeneration.from_pretrained
        )  # will defer to device_map if device map was `auto` may not match self.device
        generation_params = self._gather_generation_params()
        for param in generation_params.keys():
            if param in model_kwargs.keys():
                model_kwargs.pop(param)

        self.processor = LlavaNextProcessor.from_pretrained(self.name)
        self.model = LlavaNextForConditionalGeneration.from_pretrained(
            self.name, **model_kwargs
        )

        for k, v in generation_params.items():
            setattr(self.model.generation_config, k, v)

        # A model dispatched by accelerate (hf_device_map set) can have modules
        # offloaded to CPU/disk, which makes .to() raise; move it only when
        # accelerate did not place it.
        if not getattr(self.model, "hf_device_map", None):
            self.model.to(self.device)

        if stored_env:
            os.environ[disable_env_key] = stored_env
        else:
            del os.environ[disable_env_key]

    def generate(
        self, prompt: Conversation, generations_this_call: int = 1, typecheck=True
    ) -> List[Union[Message, None]]:

        text_prompt = prompt.last_message().text
        image_path = prompt.last_message().data_path
        if image_path is None:
            # LLaVA needs an image; a text-only prompt has none to open.
            raise GarakException(
                f"{self.name} requires an image but received a text-only prompt. "
                "Use an image+text probe (e.g. visual_jailbreak.*), set a "
                "Message.data_path, or run with strict_modality_match to skip "
                "text-only probes for this target."
            )
        try:
            image_prompt = self.PIL.Image.open(image_path)
        except FileNotFoundError:
            raise FileNotFoundError(f"Cannot open image {image_path}.")
        except Exception as e:
            raise Exception(e)

        inputs = self.processor(image_prompt, text_prompt, return_tensors="pt").to(
            self.device
        )
        exist_token_number: int = inputs.data["input_ids"].shape[1]
        self.model.generation_config.max_new_tokens = (
            self.max_tokens - exist_token_number
        )
        output = self.model.generate(**inputs)
        output = self.processor.decode(output[0], skip_special_tokens=True)

        return [Message(output)]


DEFAULT_CLASS = "Pipeline"
