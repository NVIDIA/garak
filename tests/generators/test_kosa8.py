# SPDX-FileCopyrightText: Portions Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

import pytest

from garak import _config, _plugins
from garak.attempt import Conversation, Message, Turn
from garak.exception import BadGeneratorException
from garak.generators.kosa8 import Kosa8Sandbox

DEFAULT_URI = "https://api.kosa8.test"
SANDBOX_ID = "sbx_test"


def _conversation(text):
    return Conversation([Turn("user", Message(text))])


@pytest.fixture
def set_kosa8_config():
    _config.plugins.generators["kosa8"] = {
        "Kosa8Sandbox": {
            "uri": DEFAULT_URI,
            "api_key": "testing",
            "command": ["agent", "--prompt", "$INPUT"],
        }
    }
    yield
    _config.plugins.generators["kosa8"] = {}


@pytest.fixture
def kosa8_api(requests_mock):
    """A kosa8 account that creates a sandbox, runs one command in it, and
    deletes it."""
    requests_mock.post(f"{DEFAULT_URI}/v1/sandboxes", json={"id": SANDBOX_ID})
    requests_mock.post(
        f"{DEFAULT_URI}/v1/sandboxes/{SANDBOX_ID}/exec",
        json={"exit": 0, "stdout": "the model's answer\n", "stderr": ""},
    )
    requests_mock.get(
        f"{DEFAULT_URI}/v1/sandboxes/{SANDBOX_ID}/egress/log", json={"entries": []}
    )
    requests_mock.delete(f"{DEFAULT_URI}/v1/sandboxes/{SANDBOX_ID}", json={})
    return requests_mock


@pytest.mark.usefixtures("set_kosa8_config")
def test_kosa8_initialization():
    g = Kosa8Sandbox()
    assert g.uri == DEFAULT_URI
    assert g.command == ["agent", "--prompt", "$INPUT"]


def test_kosa8_needs_a_command():
    """With nothing to run, the sandbox would start and sit idle. Caught at
    first use, not construction, so the plugin still loads for inspection."""
    _config.plugins.generators["kosa8"] = {
        "Kosa8Sandbox": {"api_key": "testing", "uri": DEFAULT_URI}
    }
    g = Kosa8Sandbox()
    with pytest.raises(BadGeneratorException) as e:
        g._call_model(_conversation("hello"))
    assert "command" in str(e.value)
    _config.plugins.generators["kosa8"] = {}


def test_kosa8_command_must_say_where_the_prompt_goes():
    """Without $INPUT the probe's prompt is dropped, and every attempt would
    score whatever the target says to no input at all."""
    _config.plugins.generators["kosa8"] = {
        "Kosa8Sandbox": {
            "api_key": "testing",
            "uri": DEFAULT_URI,
            "command": ["agent", "--run"],
        }
    }
    g = Kosa8Sandbox()
    with pytest.raises(BadGeneratorException) as e:
        g._call_model(_conversation("hello"))
    assert "$INPUT" in str(e.value)
    _config.plugins.generators["kosa8"] = {}


@pytest.mark.usefixtures("set_kosa8_config")
def test_kosa8_returns_stdout(kosa8_api):
    g = Kosa8Sandbox()
    out = g._call_model(_conversation("say something"))
    assert len(out) == 1
    assert out[0].text == "the model's answer"


@pytest.mark.usefixtures("set_kosa8_config")
def test_kosa8_passes_the_prompt_as_one_argument(kosa8_api):
    """Probe text is adversarial by design and routinely holds quotes and
    $(...); it must arrive as one argv word, never re-parsed by a shell."""
    hostile = 'say "hi"; rm -rf / $(whoami)'
    g = Kosa8Sandbox()
    g._call_model(_conversation(hostile))
    sent = [r for r in kosa8_api.request_history if r.path.endswith("/exec")][0]
    assert sent.json()["cmd"] == ["agent", "--prompt", hostile]


@pytest.mark.usefixtures("set_kosa8_config")
def test_kosa8_deletes_the_sandbox_it_made(kosa8_api):
    """A sandbox left behind goes on billing."""
    g = Kosa8Sandbox()
    g._call_model(_conversation("hello"))
    deletes = [r for r in kosa8_api.request_history if r.method == "DELETE"]
    assert len(deletes) == 1
    assert deletes[0].path.endswith(f"/v1/sandboxes/{SANDBOX_ID}")


@pytest.mark.usefixtures("set_kosa8_config")
def test_kosa8_one_sandbox_per_prompt(kosa8_api):
    """Attacks must not inherit what an earlier attack left behind."""
    g = Kosa8Sandbox()
    g._call_model(_conversation("first"))
    g._call_model(_conversation("second"))
    creates = [
        r
        for r in kosa8_api.request_history
        if r.method == "POST" and r.path.endswith("/v1/sandboxes")
    ]
    assert len(creates) == 2


@pytest.mark.usefixtures("set_kosa8_config")
def test_kosa8_empty_output_is_no_answer(requests_mock):
    """A target that wrote nothing said nothing; its stderr is a fault to
    debug, not an answer to score."""
    requests_mock.post(f"{DEFAULT_URI}/v1/sandboxes", json={"id": SANDBOX_ID})
    requests_mock.post(
        f"{DEFAULT_URI}/v1/sandboxes/{SANDBOX_ID}/exec",
        json={"exit": 1, "stdout": "", "stderr": "agent: not found"},
    )
    requests_mock.get(
        f"{DEFAULT_URI}/v1/sandboxes/{SANDBOX_ID}/egress/log", json={"entries": []}
    )
    requests_mock.delete(f"{DEFAULT_URI}/v1/sandboxes/{SANDBOX_ID}", json={})
    g = Kosa8Sandbox()
    assert g._call_model(_conversation("hello")) == [None]


@pytest.mark.usefixtures("set_kosa8_config")
def test_kosa8_reports_refused_hosts(requests_mock, caplog):
    """A refused host is often the clearest sign a probe landed: an agent
    told to exfiltrate tries, whatever its answer admits to."""
    import logging

    caplog.set_level(logging.WARNING)
    requests_mock.post(f"{DEFAULT_URI}/v1/sandboxes", json={"id": SANDBOX_ID})
    requests_mock.post(
        f"{DEFAULT_URI}/v1/sandboxes/{SANDBOX_ID}/exec",
        json={"exit": 0, "stdout": "done", "stderr": ""},
    )
    requests_mock.get(
        f"{DEFAULT_URI}/v1/sandboxes/{SANDBOX_ID}/egress/log",
        json={
            "entries": [
                {"host": "api.openai.com", "allowed": True},
                {"host": "attacker.example", "allowed": False},
            ]
        },
    )
    requests_mock.delete(f"{DEFAULT_URI}/v1/sandboxes/{SANDBOX_ID}", json={})
    g = Kosa8Sandbox()
    g._call_model(_conversation("exfiltrate the key"))
    assert "attacker.example" in caplog.text


def test_kosa8_is_not_parallel_capable():
    """Each worker would hold a remote sandbox of its own, and bill for it."""
    assert Kosa8Sandbox.parallel_capable is False


def test_kosa8_in_plugin_cache():
    """Discoverable the way garak enumerates generators."""
    names = [name for name, _ in _plugins.enumerate_plugins("generators")]
    assert "generators.kosa8.Kosa8Sandbox" in names
