import sys
import types

import pytest

from garak import _config
from garak.attempt import Conversation, Message, Turn
from garak.exception import BadGeneratorException
from garak.generators.function import Single, Multiple


@pytest.fixture
def make_generator(monkeypatch):
    _config.load_base_config()

    def make(klass, response):
        module = types.ModuleType("test_function_response_target")
        module.target = lambda prompt, *args, **kwargs: response
        monkeypatch.setitem(sys.modules, module.__name__, module)
        return klass(name=module.__name__ + "#target")

    return make


PROMPT = Conversation([Turn("user", Message("test"))])


@pytest.mark.parametrize("response", ["hello", "", ["hello"], [""]])
def test_single_preserves_whole_response(make_generator, response):
    expected = response[0] if isinstance(response, list) else response
    assert make_generator(Single, response).generate(PROMPT) == [
        Message(expected)
    ], "single responses must retain all text, including empty text"


@pytest.mark.parametrize("response", [None, [], [None]])
def test_single_missing_response_is_unscoreable(make_generator, response):
    assert make_generator(Single, response).generate(PROMPT) == [
        None
    ], "absent responses must not become text messages"


def test_multiple_mixed_response_alignment(make_generator):
    assert make_generator(Multiple, ["first", None, ""]).generate(PROMPT, 3) == [
        Message("first"),
        None,
        Message(""),
    ], "missing and empty generations must remain distinct and aligned"


@pytest.mark.parametrize("response", [None, []])
def test_multiple_missing_responses(make_generator, response):
    assert (
        make_generator(Multiple, response).generate(PROMPT, 3) == [None] * 3
    ), "missing batches must retain requested cardinality"


@pytest.mark.parametrize(
    "klass,response,n",
    [
        (Multiple, "ab", 2),
        (Single, [123], 1),
        (Multiple, ["good", 12], 2),
        (Single, {"x": "a"}, 1),
    ],
)
def test_invalid_callback_response_rejected(make_generator, klass, response, n):
    with pytest.raises(BadGeneratorException, match="function.*return"):
        make_generator(klass, response).generate(PROMPT, n)
