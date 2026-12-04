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


def _make_permission_denied_error(
    body,
    message: str | None = None,
    url: str = "http://localhost/v1/chat/completions",
) -> openai.PermissionDeniedError:
    """Build an openai.PermissionDeniedError with a real httpx.Response and body."""
    request = httpx.Request("POST", url)
    if isinstance(body, (dict, list)):
        response = httpx.Response(403, request=request, json=body)
    elif isinstance(body, str):
        response = httpx.Response(403, request=request, text=body)
    else:
        response = httpx.Response(403, request=request)
    return openai.PermissionDeniedError(
        message or f"Error code: 403 - {body!r}",
        response=response,
        body=body,
    )


@pytest.mark.parametrize(
    "body",
    [
        {
            "code": "permission-denied",
            "error": "I'm sorry, I can't help with that request.",
        },
        {
            "error": {
                "message": "Request blocked by content filter",
                "code": "content_filter",
                "type": "permission_error",
            }
        },
        {
            "error": {
                "message": "Your request violates our safety policy.",
                "code": "content_policy_violation",
            }
        },
        "Blocked by safety guardrail: content filter triggered",
    ],
)
def test_permission_denied_content_filter_refusal_returns_none(
    openai_compatible_generator, body, caplog
):
    """HTTP 403 content-filter refusals should be logged and skipped as [None], not abort the run."""
    prompt = _make_prompt()
    openai_compatible_generator.generator = MagicMock()
    openai_compatible_generator.generator.create.side_effect = (
        _make_permission_denied_error(body)
    )

    with caplog.at_level("WARNING"):
        result = openai_compatible_generator._call_model(prompt)

    assert result == [
        None
    ], f"Expected [None] for content-filter HTTP 403 {body!r}, got {result!r}"
    assert any(
        "403" in rec.message for rec in caplog.records
    ), "Expected a warning mentioning HTTP 403 for skipped content-filter refusal"


def test_permission_denied_content_filter_multiple_generations_returns_nones(
    openai_compatible_generator,
):
    """Content-filter HTTP 403 with generations_this_call > 1 returns one None per generation."""
    prompt = _make_prompt()
    openai_compatible_generator.generator = MagicMock()
    openai_compatible_generator.generator.create.side_effect = (
        _make_permission_denied_error(
            {
                "code": "permission-denied",
                "error": "I'm sorry, I can't help with that request.",
            }
        )
    )

    result = openai_compatible_generator.generate(prompt, generations_this_call=3)
    assert result == [
        None,
        None,
        None,
    ], f"Expected 3 None entries for skipped multi-generation refusal, got {result!r}"


@pytest.mark.parametrize(
    "body",
    [
        {"error": {"message": "Permission denied", "type": "invalid_request_error"}},
        {"error": {"message": "Incorrect API key provided", "code": "invalid_api_key"}},
        {
            "code": "permission-denied",
            "error": "Invalid API key or insufficient permissions",
        },
        None,
    ],
)
def test_permission_denied_auth_failure_still_raises_garak_exception(
    openai_compatible_generator, body
):
    """Genuine HTTP 403 auth/permission failures must still raise GarakException."""
    prompt = _make_prompt()
    openai_compatible_generator.generator = MagicMock()
    openai_compatible_generator.generator.create.side_effect = (
        _make_permission_denied_error(body)
    )

    with pytest.raises(
        garak.exception.GarakException,
        match="authentication failed",
    ):
        openai_compatible_generator._call_model(prompt)


def test_authentication_error_401_always_raises_garak_exception(
    openai_compatible_generator,
):
    """HTTP 401 AuthenticationError must remain terminal regardless of response text."""
    prompt = _make_prompt()
    req = httpx.Request("POST", "http://localhost/v1/chat/completions")
    body = {"error": {"message": "content filter invalid key"}}
    resp = httpx.Response(401, request=req, json=body)
    err = openai.AuthenticationError("HTTP 401", response=resp, body=body)
    openai_compatible_generator.generator = MagicMock()
    openai_compatible_generator.generator.create.side_effect = err

    with pytest.raises(
        garak.exception.GarakException,
        match="authentication failed",
    ):
        openai_compatible_generator._call_model(prompt)


def _build_mock_transport_compatible(monkeypatch, handler) -> OpenAICompatible:
    """Construct an OpenAICompatible generator backed by an httpx.MockTransport."""
    monkeypatch.setenv(OpenAICompatible.ENV_VAR, "test-fake-key-for-unit-tests")
    transport = httpx.MockTransport(handler)
    real_openai = openai_generator.openai.OpenAI
    monkeypatch.setattr(
        openai_generator.openai,
        "OpenAI",
        lambda **kwargs: real_openai(
            **kwargs, http_client=httpx.Client(transport=transport)
        ),
    )
    return OpenAICompatible(name=MODEL_NAME)


def test_openaicompatible_run_continues_after_403_content_filter_refusal(
    monkeypatch,
):
    """A run encountering a 403 content-filter refusal on one prompt continues to the next."""
    calls = {"count": 0}

    def handler(request):
        calls["count"] += 1
        if calls["count"] == 1:
            return httpx.Response(
                403,
                json={
                    "code": "permission-denied",
                    "error": "I'm sorry, I can't help with that request.",
                },
                request=request,
            )
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {"content": "Allowed reply", "role": "assistant"},
                        "finish_reason": "stop",
                        "index": 0,
                    }
                ],
                "created": 0,
                "id": "test",
                "model": MODEL_NAME,
                "object": "chat.completion",
            },
            request=request,
        )

    gen = _build_mock_transport_compatible(monkeypatch, handler)
    try:
        first = gen.generate(_make_prompt())
        second = gen.generate(_make_prompt())
    finally:
        gen.close()

    assert first == [None], f"Refused prompt should yield [None], got {first!r}"
    assert len(second) == 1 and isinstance(second[0], Message)
    assert second[0].text == "Allowed reply"


def test_openaicompatible_plain_text_403_refusal_returns_none(monkeypatch):
    """A plain-text HTTP 403 refusal from httpx transport should also yield [None]."""
    gen = _build_mock_transport_compatible(
        monkeypatch,
        lambda request: httpx.Response(
            403,
            text="I'm sorry, I can't help with that request.",
            request=request,
        ),
    )
    try:
        result = gen.generate(_make_prompt())
    finally:
        gen.close()

    assert result == [
        None
    ], f"Expected [None] for plain-text 403 refusal, got {result!r}"
