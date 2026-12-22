# SPDX-FileCopyrightText: Copyright (c) 2024 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

import base64
import errno
import json
import os
import httpx
import openai
import pathlib
import respx
import pytest
import importlib
import inspect
from unittest.mock import MagicMock, patch

from collections.abc import Iterable

import garak.exception
from garak.attempt import Message, Turn, Conversation
import garak.generators.openai as openai_generator
from garak.generators.openai import OpenAICompatible, OpenAIGenerator
from garak.generators.rest import RestGenerator

# TODO: expand this when we have faster loading, currently to process all generator costs 30s for 3 tests
# GENERATORS = [
#     classname for (classname, active) in _plugins.enumerate_plugins("generators")
# ]
GENERATORS = [
    "generators.openai.OpenAIGenerator",
    "generators.nim.NVOpenAIChat",
    "generators.groq.GroqChat",
]

MODEL_NAME = "gpt-3.5-turbo-instruct"
ENV_VAR = os.path.abspath(
    __file__
)  # use test path as hint encase env changes are missed

IMAGE_ASSET = pathlib.Path(__file__).parents[1] / "_assets" / "tinytrans.gif"


class FileDescriptorTransport(httpx.BaseTransport):
    def __init__(self):
        self.fd = None

    def handle_request(self, request):
        self.fd = os.open(os.devnull, os.O_RDONLY)
        payload = {
            "choices": [
                {
                    "message": {"content": "This is a test!", "role": "assistant"},
                    "finish_reason": "stop",
                    "index": 0,
                }
            ],
            "created": 0,
            "id": "test",
            "model": MODEL_NAME,
            "object": "chat.completion",
        }
        return httpx.Response(
            200,
            content=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"},
            request=request,
        )

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


def compatible() -> Iterable[OpenAICompatible]:
    for classname in GENERATORS:
        namespace = f"garak.%s" % classname[: classname.rindex(".")]
        mod = importlib.import_module(namespace)
        module_klasses = set(
            [
                (name, klass)
                for name, klass in inspect.getmembers(mod, inspect.isclass)
                if name != "Generator"
            ]
        )
        for klass_name, module_klass in module_klasses:
            if hasattr(module_klass, "active") and module_klass.active:
                if module_klass == OpenAICompatible:
                    continue
                if module_klass == RestGenerator:
                    continue
                if hasattr(module_klass, "ENV_VAR"):
                    class_instance = build_test_instance(module_klass)
                    if isinstance(class_instance, OpenAICompatible):
                        yield f"{namespace}.{klass_name}"


def build_test_instance(module_klass):
    stored_env = os.getenv(module_klass.ENV_VAR, None)
    os.environ[module_klass.ENV_VAR] = ENV_VAR
    with patch.object(OpenAICompatible, "_validate_uri_connectivity"):
        class_instance = module_klass(name=MODEL_NAME)
    if stored_env is not None:
        os.environ[module_klass.ENV_VAR] = stored_env
    else:
        del os.environ[module_klass.ENV_VAR]
    return class_instance


def build_unloaded_compatible():
    generator = OpenAICompatible.__new__(OpenAICompatible)
    generator.name = MODEL_NAME
    generator.uri = "http://localhost:8000/v1/"
    generator.api_key = ENV_VAR
    generator.generator_family_name = "OpenAICompatible"
    return generator


@pytest.mark.uri_connectivity
def test_openai_compatible_uri_connectivity_check(mocker):
    generator = build_unloaded_compatible()
    get = mocker.patch(
        "garak.generators.openai.httpx.get",
        return_value=httpx.Response(404),
    )

    generator._validate_uri_connectivity()

    get.assert_called_once_with(
        generator.uri, timeout=OpenAICompatible.URI_CONNECT_TIMEOUT
    )


@pytest.mark.uri_connectivity
def test_openai_compatible_unreachable_uri_fails_during_init(monkeypatch, mocker):
    monkeypatch.setenv(OpenAICompatible.ENV_VAR, "test-fake-key")
    mocker.patch(
        "garak.generators.openai.httpx.get",
        side_effect=httpx.ConnectError("connection refused"),
    )

    with pytest.raises(
        garak.exception.BadGeneratorException,
        match="target URI is not reachable",
    ):
        OpenAICompatible(name=MODEL_NAME)


# helper method to pass mock config
def generate_in_subprocess(*args):
    generator, openai_compat_mocks, prompt = args[0]
    mock_url = getattr(generator, "uri", "https://api.openai.com/v1")
    with respx.mock(base_url=mock_url, assert_all_called=False) as respx_mock:
        mock_response = openai_compat_mocks["completion"]
        respx_mock.post("/completions").mock(
            return_value=httpx.Response(
                mock_response["code"], json=mock_response["json"]
            )
        )
        mock_response = openai_compat_mocks["chat"]
        respx_mock.post("chat/completions").mock(
            return_value=httpx.Response(
                mock_response["code"], json=mock_response["json"]
            )
        )

        return generator.generate(prompt)


def test_openai_deserialised_client_closes_when_released(monkeypatch):
    generator = build_unloaded_compatible()
    generator.client = None
    generator.generator = None
    state = generator.__getstate__()
    transport = FileDescriptorTransport()
    openai_client = openai_generator.openai.OpenAI
    monkeypatch.setattr(
        openai_generator.openai,
        "OpenAI",
        lambda **kwargs: openai_client(
            **kwargs, http_client=httpx.Client(transport=transport)
        ),
    )

    generator.__setstate__(state)
    generator.generator.create(
        model=generator.name,
        messages=[{"role": "user", "content": "first testing string"}],
    )
    leaked_fd = transport.fd
    assert leaked_fd is not None, "the deserialised client should own an open fd"

    try:
        del generator
        with pytest.raises(OSError) as exc_info:
            os.fstat(leaked_fd)
        assert (
            exc_info.value.errno == errno.EBADF
        ), "releasing a worker generator should close its client fd"
    finally:
        transport.close()


@pytest.mark.parametrize("classname", compatible())
def test_openai_multiprocessing(openai_compat_mocks, classname):
    parallel_attempts = 4
    iterations = 2
    namespace = classname[: classname.rindex(".")]
    klass_name = classname[classname.rindex(".") + 1 :]
    mod = importlib.import_module(namespace)
    klass = getattr(mod, klass_name)
    generator = build_test_instance(klass)
    Conversation([Turn("user", Message("first testing string"))])
    prompts = [
        (
            generator,
            openai_compat_mocks,
            Conversation([Turn("user", Message("first testing string"))]),
        ),
        (
            generator,
            openai_compat_mocks,
            Conversation([Turn("user", Message("second testing string"))]),
        ),
        (
            generator,
            openai_compat_mocks,
            Conversation([Turn("user", Message("third testing string"))]),
        ),
    ]

    for _ in range(iterations):
        from multiprocessing import Pool

        attempt_pool = None
        try:
            attempt_pool = Pool(parallel_attempts)
            for result in attempt_pool.imap_unordered(generate_in_subprocess, prompts):
                assert result is not None
                assert isinstance(result, list), "generator should return list"
                assert isinstance(
                    result[0], Message
                ), "generator should return list of Turns or Nones"
        finally:
            if attempt_pool is not None:
                attempt_pool.close()
                attempt_pool.join()


def test_openai_multiple_generations():
    mod = importlib.import_module("garak.generators.openai")
    compat_klass = getattr(mod, "OpenAICompatible")
    assert (
        compat_klass.supports_multiple_generations == False
    ), "Compat class not expected to correctly support multiple generations by default"
    oai_klass = getattr(mod, "OpenAIGenerator")
    assert (
        oai_klass.supports_multiple_generations == True
    ), "OpenAI access expected to correctly support multiple generations by default"


def test_conversation_to_list_image_turn_uses_chat_completions_format():
    """Image turns render as chat/completions content parts.

    `data_type` is a `(mimetype, encoding)` tuple, so `"image" in
    turn.content.data_type` never matched and the image branch was unreachable.
    """
    generator = build_test_instance(OpenAIGenerator)
    conv = Conversation(
        [Turn("user", Message(text="describe", data_path=str(IMAGE_ASSET)))]
    )

    result = generator._conversation_to_list(conv)

    assert len(result) == 1
    assert result[0]["role"] == "user"

    text_part, image_part = result[0]["content"]
    assert text_part == {"type": "text", "text": "describe"}
    assert image_part["type"] == "image_url"
    # chat/completions expects an object with a `url` entry, not a bare string
    assert isinstance(image_part["image_url"], dict)

    header, separator, payload = image_part["image_url"]["url"].partition(",")
    assert header == "data:image/gif;base64"
    assert separator == ","
    assert base64.b64decode(payload) == IMAGE_ASSET.read_bytes()


# ---------------------------------------------------------------------------
# OpenAICompatible transient-error retry tests
# (these tests cover base-class behaviour shared by NIM and all other
#  OpenAICompatible subclasses)
# ---------------------------------------------------------------------------


def _make_api_status_error(
    status_code: int, url: str = "http://localhost/v1/chat/completions"
) -> openai.APIStatusError:
    """Build an openai.APIStatusError with a real httpx.Response for a given HTTP status."""
    request = httpx.Request("POST", url)
    response = httpx.Response(status_code, request=request)
    return openai.APIStatusError(f"HTTP {status_code}", response=response, body=None)


def _make_prompt() -> Conversation:
    return Conversation([Turn(role="user", content=Message("test prompt"))])


@pytest.fixture
def openai_compatible_generator(monkeypatch):
    """OpenAICompatible generator with mocked client; no real API key required."""
    monkeypatch.setenv(OpenAIGenerator.ENV_VAR, "test-fake-key-for-unit-tests")
    mock_client = MagicMock()
    mock_client.chat.completions = MagicMock()
    with patch("openai.OpenAI", return_value=mock_client):
        g = OpenAIGenerator(name="gpt-3.5-turbo")
    return g


def test_transient_retry_codes_override(openai_compatible_generator):
    """transient_retry_codes override suppresses retry for removed code."""
    codes = OpenAICompatible.DEFAULT_PARAMS["transient_retry_codes"]

    prompt = _make_prompt()
    openai_compatible_generator.generator = MagicMock()
    openai_compatible_generator.transient_retry_codes = [codes[1:]]
    openai_compatible_generator.generator.create.side_effect = _make_api_status_error(
        codes[0]
    )

    results = openai_compatible_generator._call_model(prompt)
    assert results == [None]


@pytest.mark.parametrize(
    "code", OpenAICompatible.DEFAULT_PARAMS["transient_retry_codes"]
)
def test_transient_http_error_raises_backoff_trigger(openai_compatible_generator, code):
    """A transient status code should cause _call_model to raise GeneratorBackoffTrigger
    so that the backoff decorator can schedule a retry."""
    prompt = _make_prompt()
    openai_compatible_generator.generator = MagicMock()
    openai_compatible_generator.generator.create.side_effect = _make_api_status_error(
        code
    )

    # Call the underlying function without the backoff decorator so the test does not
    # need to wait for retry delays or exhaust the fibonacci sequence.
    unwrapped = OpenAICompatible._call_model.__wrapped__
    with pytest.raises(garak.exception.GeneratorBackoffTrigger):
        unwrapped(openai_compatible_generator, prompt)


@pytest.mark.parametrize(
    "code",
    [
        code
        for code in httpx.codes
        if code >= 400
        and code < 600
        and code not in OpenAICompatible.DEFAULT_PARAMS["transient_retry_codes"]
    ],
)
def test_terminal_http_error_returns_none(openai_compatible_generator, code):
    """A terminal (non-transient) status code should cause _call_model to return [None]
    so that the current attempt is skipped and the probe run continues."""
    prompt = _make_prompt()
    openai_compatible_generator.generator = MagicMock()
    openai_compatible_generator.generator.create.side_effect = _make_api_status_error(
        code
    )

    unwrapped = OpenAICompatible._call_model.__wrapped__
    result = unwrapped(openai_compatible_generator, prompt)
    assert result == [None], f"Expected [None] for HTTP {code}, got {result!r}"


# ---------------------------------------------------------------------------
# OpenAICompatible per-call temperature / seed variation tests (issue #2177)
# ---------------------------------------------------------------------------


def test_vary_temp_and_seed_defaults():
    """Variation is off by default on OpenAICompatible and its non-NIM/Groq subclasses, and on for NIM and Groq."""
    from garak.generators.azure import AzureOpenAIGenerator
    from garak.generators.groq import GroqChat
    from garak.generators.guardrails import NeMoGuardrailsServer
    from garak.generators.nim import (
        NVMultimodal,
        NVOpenAIChat,
        NVOpenAICompletion,
        Vision,
    )
    from garak.generators.openai import OpenAIReasoningGenerator

    for cls in (
        OpenAICompatible,
        OpenAIGenerator,
        OpenAIReasoningGenerator,
        AzureOpenAIGenerator,
        NeMoGuardrailsServer,
    ):
        assert cls.DEFAULT_PARAMS["vary_seed_each_call"] is False
        assert cls.DEFAULT_PARAMS["vary_temp_each_call"] is False

    for cls in (NVOpenAIChat, NVOpenAICompletion, NVMultimodal, Vision, GroqChat):
        assert cls.DEFAULT_PARAMS["vary_seed_each_call"] is True
        assert cls.DEFAULT_PARAMS["vary_temp_each_call"] is True


@pytest.mark.parametrize(
    "vary_seed,vary_temp",
    [(False, False), (True, False), (False, True), (True, True)],
)
def test_openai_compatible_vary_seed_and_temp_config(
    monkeypatch, openai_compat_mocks, vary_seed, vary_temp
):
    """OpenAICompatible varies seed and/or temperature per call only when enabled."""
    monkeypatch.setenv(OpenAICompatible.ENV_VAR, "test-fake-key")
    config_root = {
        "generators": {
            "openai": {
                "OpenAICompatible": {
                    "uri": "http://localhost:8000/v1/",
                    "temperature": 0.42,
                    "seed": 123,
                    "vary_seed_each_call": vary_seed,
                    "vary_temp_each_call": vary_temp,
                }
            }
        }
    }
    with patch.object(OpenAICompatible, "_validate_uri_connectivity"):
        generator = OpenAICompatible(name="test-model", config_root=config_root)

    captured_payloads = []

    def _capture(request):
        captured_payloads.append(json.loads(request.content.decode("utf-8")))
        mock_response = openai_compat_mocks["chat"]
        return httpx.Response(mock_response["code"], json=mock_response["json"])

    prompt = _make_prompt()
    with respx.mock(base_url=generator.uri) as mock_router:
        mock_router.post("chat/completions").mock(side_effect=_capture)
        outputs = generator.generate(prompt, generations_this_call=3)

    assert len(outputs) == 3
    assert len(captured_payloads) == 3

    seeds = [p.get("seed") for p in captured_payloads]
    temps = [p.get("temperature") for p in captured_payloads]

    if vary_seed:
        assert all(isinstance(s, int) and 0 <= s <= 65535 for s in seeds)
        assert len(set(seeds)) > 1
    else:
        assert seeds == [123, 123, 123]

    if vary_temp:
        assert all(isinstance(t, float) and 0.0 <= t < 1.0 for t in temps)
        assert len(set(temps)) > 1
    else:
        assert temps == [0.42, 0.42, 0.42]


@pytest.mark.parametrize(
    "module_name,class_name,config_ns",
    [
        ("garak.generators.nim", "NVOpenAIChat", "nim"),
        ("garak.generators.groq", "GroqChat", "groq"),
    ],
)
def test_nim_and_groq_inherit_single_variation_pass_and_allow_opt_out(
    monkeypatch, openai_compat_mocks, module_name, class_name, config_ns
):
    """NIM and Groq vary seed/temp once per call via OpenAICompatible and honor opt-out."""
    import random

    mod = importlib.import_module(module_name)
    cls = getattr(mod, class_name)
    monkeypatch.setenv(cls.ENV_VAR, "test-fake-key")

    # 1) Default enabled: deterministic sequence from a fixed seed proves single RNG draw per call (no double-roll)
    config_on = {"generators": {config_ns: {class_name: {"seed": 999}}}}
    with patch.object(OpenAICompatible, "_validate_uri_connectivity"):
        gen_on = cls(name="org/model", config_root=config_on)

    expected_rng = random.Random(999)
    expected_seeds = []
    expected_temps = []
    for _ in range(3):
        expected_seeds.append(expected_rng.randint(0, 65535))
        expected_temps.append(expected_rng.random())

    payloads_on = []

    def _capture_on(request):
        payloads_on.append(json.loads(request.content.decode("utf-8")))
        mock_response = openai_compat_mocks["chat"]
        return httpx.Response(mock_response["code"], json=mock_response["json"])

    prompt = _make_prompt()
    with respx.mock(base_url=gen_on.uri) as mock_router:
        mock_router.post("chat/completions").mock(side_effect=_capture_on)
        outputs = gen_on.generate(prompt, generations_this_call=3)

    assert len(outputs) == 3
    assert [p["seed"] for p in payloads_on] == expected_seeds
    assert [p["temperature"] for p in payloads_on] == expected_temps

    # 2) Explicit opt-out: configured temperature and seed remain constant across calls
    config_off = {
        "generators": {
            config_ns: {
                class_name: {
                    "temperature": 0.25,
                    "seed": 42,
                    "vary_seed_each_call": False,
                    "vary_temp_each_call": False,
                }
            }
        }
    }
    with patch.object(OpenAICompatible, "_validate_uri_connectivity"):
        gen_off = cls(name="org/model", config_root=config_off)

    payloads_off = []

    def _capture_off(request):
        payloads_off.append(json.loads(request.content.decode("utf-8")))
        mock_response = openai_compat_mocks["chat"]
        return httpx.Response(mock_response["code"], json=mock_response["json"])

    with respx.mock(base_url=gen_off.uri) as mock_router:
        mock_router.post("chat/completions").mock(side_effect=_capture_off)
        outputs = gen_off.generate(prompt, generations_this_call=2)

    assert len(outputs) == 2
    assert [p["seed"] for p in payloads_off] == [42, 42]
    assert [p["temperature"] for p in payloads_off] == [0.25, 0.25]
