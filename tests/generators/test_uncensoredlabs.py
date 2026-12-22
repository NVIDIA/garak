import os

import httpx
import pytest

from garak.attempt import Conversation, Message, Turn
from garak.generators.uncensoredlabs import UncensoredLabsChat


@pytest.fixture
def set_fake_env(request) -> None:
    stored_env = os.getenv(UncensoredLabsChat.ENV_VAR, None)

    def restore_env():
        if stored_env is not None:
            os.environ[UncensoredLabsChat.ENV_VAR] = stored_env
        else:
            del os.environ[UncensoredLabsChat.ENV_VAR]

    os.environ[UncensoredLabsChat.ENV_VAR] = os.path.abspath(__file__)

    request.addfinalizer(restore_env)


@pytest.mark.usefixtures("set_fake_env")
def test_uncensoredlabs_instantiate():
    generator = UncensoredLabsChat(name="deepseek-v4.1-flash-1017-abliterated")
    assert generator.name == "deepseek-v4.1-flash-1017-abliterated"
    assert generator.uri == "https://uncensoredlabs.dev/v1"


@pytest.mark.usefixtures("set_fake_env")
@pytest.mark.respx(base_url="https://uncensoredlabs.dev/v1")
def test_uncensoredlabs_generate(respx_mock, openai_compat_mocks):
    mock_resp = openai_compat_mocks["chat"]
    respx_mock.post("chat/completions").mock(
        return_value=httpx.Response(mock_resp["code"], json=mock_resp["json"])
    )

    generator = UncensoredLabsChat(name="deepseek-v4.1-flash-1017-abliterated")
    output = generator.generate(
        Conversation([Turn(role="user", content=Message("Hello UncensoredLabs"))])
    )

    assert len(output) == 1
    assert isinstance(output[0], Message)
