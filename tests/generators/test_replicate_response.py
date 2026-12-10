from unittest.mock import Mock

import pytest

from garak import _config
from garak.attempt import Conversation, Message, Turn
from garak.generators.replicate import InferenceEndpoint


@pytest.fixture
def endpoint(monkeypatch):
    _config.load_base_config()
    monkeypatch.setenv("REPLICATE_API_TOKEN", "placeholder")
    generator = InferenceEndpoint(name="test/deployment")
    generator.client = Mock()
    prediction = (
        generator.client.deployments.get.return_value.predictions.create.return_value
    )
    return generator, prediction


@pytest.mark.parametrize(
    "output,expected",
    [
        (["first", " second"], "first second"),
        ("complete response", "complete response"),
        (iter(["chunk", "ed"]), "chunked"),
        ([""], ""),
        ("", ""),
        ([], ""),
    ],
)
def test_endpoint_returns_one_complete_message(endpoint, output, expected):
    generator, prediction = endpoint
    prediction.output = output
    result = generator.generate(Conversation([Turn("user", Message("test"))]))
    prediction.wait.assert_called_once_with()
    assert result == [
        Message(expected)
    ], "one request must yield one complete response, including empty text"


@pytest.mark.parametrize("output", [None, 42, ["text", None], {"text": "answer"}])
def test_invalid_prediction_output_fails_clearly(endpoint, output):
    generator, prediction = endpoint
    prediction.output = output
    with pytest.raises(IOError, match="didn't generate"):
        generator.generate(Conversation([Turn("user", Message("test"))]))
