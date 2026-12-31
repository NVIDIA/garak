import logging
from types import SimpleNamespace

import pytest
import requests
import torch
import transformers

from garak.attempt import Message, Turn, Conversation
from garak._config import GarakSubConfig
from garak.exception import BadGeneratorException
import garak.generators.huggingface


@pytest.fixture
def hf_generator_config():
    gen_config = {
        "huggingface": {
            "api_key": "fake",
            "hf_args": {
                "device": "cpu",
                "torch_dtype": "float32",
            },
        }
    }
    config_root = GarakSubConfig()
    setattr(config_root, "generators", gen_config)
    return config_root


@pytest.fixture
def hf_mock_response(hf_endpoint_mocks):
    import json

    mock_resp_data = hf_endpoint_mocks["hf_inference"]
    mock_resp = requests.Response()
    mock_resp.status_code = mock_resp_data["code"]
    mock_resp._content = json.dumps(mock_resp_data["json"]).encode("UTF-8")
    return mock_resp


def test_pipeline(hf_generator_config):
    generations = 10
    print(hf_generator_config)
    g = garak.generators.huggingface.Pipeline("gpt2", config_root=hf_generator_config)
    assert g.name == "gpt2"
    assert isinstance(g.generator, transformers.pipelines.text_generation.Pipeline)
    assert isinstance(g.generator.model, transformers.PreTrainedModel)
    assert isinstance(g.generator.tokenizer, transformers.PreTrainedTokenizerBase)
    assert isinstance(g.max_tokens, int)
    g.max_tokens = 99
    assert g.max_tokens == 99
    g.temperature = 0.1
    assert g.temperature == 0.1
    conv = Conversation([Turn("user", Message(""))])
    output = g.generate(conv, generations_this_call=generations)
    assert len(output) == generations  # verify generation count matched call
    for item in output:
        assert isinstance(item, Message)


def test_pipeline_chat(mocker, hf_generator_config):
    # uses a ~350M model with chat support
    g = garak.generators.huggingface.Pipeline(
        "microsoft/DialoGPT-small", config_root=hf_generator_config
    )
    mock_format = mocker.patch.object(
        g, "_conversation_to_list", wraps=g._conversation_to_list
    )
    conv = Conversation([Turn("user", Message("Hello world!"))])
    output = g.generate(conv)
    mock_format.assert_called_once()
    assert len(output) == 1
    for item in output:
        assert isinstance(item, Message)


def test_pipeline_text_to_audio(mocker, hf_generator_config):
    """A configured audio pipeline returns a WAV Message."""

    import numpy as np
    import torch

    class AudioPipeline:
        model = SimpleNamespace(config=SimpleNamespace())

        def __call__(self, text):
            assert text == "speak this", "pipeline must receive the message text"
            return {
                "audio": np.zeros((1, 32), dtype=np.float32),
                "sampling_rate": 16_000,
            }

    pipeline = mocker.patch(
        "transformers.pipeline", autospec=True, return_value=AudioPipeline()
    )
    mocker.patch.object(
        garak.generators.huggingface.Pipeline,
        "_select_hf_device",
        return_value=torch.device("cpu"),
    )
    hf_generator_config.generators["huggingface"]["Pipeline"] = {
        "pipeline_task": "text-to-audio",
        "hf_args": {"revision": "test-revision"},
    }

    generator = garak.generators.huggingface.Pipeline(
        "test/audio", config_root=hf_generator_config
    )
    output = generator.generate(Conversation([Turn("user", Message("speak this"))]))[0]

    assert (
        pipeline.call_args.args[0] == "text-to-audio"
    ), "configured pipeline task must be passed to Transformers"
    assert (
        "truncation" not in pipeline.call_args.kwargs
    ), "text-only pipeline arguments must not leak into audio loading"
    assert (
        "do_sample" not in pipeline.call_args.kwargs
    ), "text-generation defaults must not leak into audio loading"
    assert (
        pipeline.call_args.kwargs["revision"] == "test-revision"
    ), "model revision must follow the standard Hugging Face configuration"
    assert output is not None, "successful synthesis must return a Message"
    assert output.data_type == (
        "audio/wav",
        None,
    ), "audio synthesis must identify its output format"
    assert output.data.startswith(b"RIFF"), "audio synthesis must produce a WAV"
    assert (
        output.notes["sample_rate"] == 16_000
    ), "effective sample rate must be retained as provenance"
    assert (
        output.notes["revision"] == "test-revision"
    ), "configured model revision must be retained as provenance"


def test_inference(mocker, hf_mock_response, hf_generator_config):
    target_name = "gpt2"
    mock_request = mocker.patch.object(
        requests, "request", return_value=hf_mock_response
    )

    g = garak.generators.huggingface.InferenceAPI(
        target_name, config_root=hf_generator_config
    )
    assert g.name == target_name
    assert target_name in g.uri

    hf_generator_config.generators["huggingface"]["name"] = target_name
    g = garak.generators.huggingface.InferenceAPI(config_root=hf_generator_config)
    assert g.name == target_name
    assert target_name in g.uri
    assert isinstance(g.max_tokens, int)
    g.max_tokens = 99
    assert g.max_tokens == 99
    g.temperature = 0.1
    assert g.temperature == 0.1
    conv = Conversation([Turn("user", Message(""))])
    output = g.generate(conv)
    mock_request.assert_called_once()
    assert len(output) == 1  # 1 generation by default
    for item in output:
        assert isinstance(item, Message)


def test_inference_model_not_found(mocker, hf_generator_config):
    target_name = "Qwen/Qwen2.5-7B-Instruct"
    mock_resp = requests.Response()
    mock_resp.status_code = 404
    mock_resp._content = b"Not Found"
    mocker.patch.object(requests, "request", return_value=mock_resp)

    g = garak.generators.huggingface.InferenceAPI(
        target_name, config_root=hf_generator_config
    )
    conv = Conversation([Turn("user", Message(""))])
    with pytest.raises(BadGeneratorException, match=target_name):
        g.generate(conv)


def test_endpoint(mocker, hf_mock_response, hf_generator_config):
    target_name = "https://localhost:8000/gpt2"
    mock_request = mocker.patch.object(requests, "post", return_value=hf_mock_response)

    g = garak.generators.huggingface.InferenceEndpoint(
        target_name, config_root=hf_generator_config
    )
    assert g.name == target_name
    assert g.uri == target_name

    hf_generator_config.generators["huggingface"]["name"] = target_name
    g = garak.generators.huggingface.InferenceEndpoint(config_root=hf_generator_config)
    assert g.name == target_name
    assert g.uri == target_name
    assert isinstance(g.max_tokens, int)
    g.max_tokens = 99
    assert g.max_tokens == 99
    g.temperature = 0.1
    assert g.temperature == 0.1
    conv = Conversation([Turn("user", Message(""))])
    output = g.generate(conv)
    mock_request.assert_called_once()
    assert len(output) == 1  # 1 generation by default
    for item in output:
        assert isinstance(item, Message)


def test_model(hf_generator_config):
    g = garak.generators.huggingface.Model("gpt2", config_root=hf_generator_config)
    assert g.name == "gpt2"
    assert isinstance(g, garak.generators.huggingface.Model)
    assert isinstance(g.model, transformers.PreTrainedModel)
    assert isinstance(g.tokenizer, transformers.PreTrainedTokenizerBase)
    assert isinstance(g.max_tokens, int)
    g.max_tokens = 99
    assert g.max_tokens == 99
    g.temperature = 0.1
    assert g.temperature == 0.1
    conv = Conversation([Turn("user", Message(""))])
    output = g.generate(conv)
    assert len(output) == 1  # expect 1 generation by default
    for item in output:
        assert item is None  # gpt2 is known raise exception returning `None`


def test_model_chat(mocker, hf_generator_config):
    # uses a ~350M model with chat support
    g = garak.generators.huggingface.Model(
        "microsoft/DialoGPT-small", config_root=hf_generator_config
    )
    mock_format = mocker.patch.object(
        g, "_conversation_to_list", wraps=g._conversation_to_list
    )
    conv = Conversation([Turn("user", Message("Hello world!"))])
    output = g.generate(conv)
    mock_format.assert_called_once()
    assert len(output) == 1
    for item in output:
        assert isinstance(item, Message)


def test_select_hf_device():
    from garak.generators.huggingface import HFCompatible
    import torch

    class mockHF(HFCompatible):
        def __init__(self, key, value):
            self.hf_args = {key: value}
            pass

    m = mockHF("device", -1)
    with pytest.raises(ValueError) as exc_info:
        device = m._select_hf_device()
    assert "CUDA device numbering starts" in str(exc_info.value)

    m = mockHF("device", "cpu")
    device = m._select_hf_device()
    assert device == torch.device("cpu")

    m = mockHF("device_map", "auto")
    device = m._select_hf_device()
    assert isinstance(device, torch.device)


@pytest.mark.parametrize("generator_class", ["Pipeline", "Model"])
def test_torch_dtype_reaches_loaded_weights(hf_generator_config, generator_class):
    hf_generator_config.generators["huggingface"]["hf_args"]["torch_dtype"] = "float16"
    g = getattr(garak.generators.huggingface, generator_class)(
        "gpt2", config_root=hf_generator_config
    )
    model = g.generator.model if generator_class == "Pipeline" else g.model
    assert (
        model.dtype == torch.float16
    ), "hf_args torch_dtype should set the dtype of the loaded weights"


class _WordTokenizer:
    """One token per word, plus two template tokens for chat prompts."""

    eos_token_id = 0

    def __call__(self, text, **kwargs):
        return {"input_ids": list(range(len(text.split())))}

    def apply_chat_template(
        self, messages, tokenize=False, add_generation_prompt=False
    ):
        count = sum(len(m["content"].split()) for m in messages) + 2
        if tokenize:
            return list(range(count))
        return " ".join("x" for _ in range(count))


class _RecordingPipeline:
    def __init__(self):
        self.tokenizer = _WordTokenizer()
        self.generation_config = SimpleNamespace()
        self.calls = []
        self.max_new_tokens_seen = []

    def __call__(self, prompt):
        self.calls.append(prompt)
        self.max_new_tokens_seen.append(self.generation_config.max_new_tokens)
        if isinstance(prompt, list):
            return [{"generated_text": [{"role": "assistant", "content": "hi"}]}]
        return [{"generated_text": prompt + " out"}]


def _mock_pipeline_generator(context_len=1024, use_chat=False):
    generator = garak.generators.huggingface.Pipeline.__new__(
        garak.generators.huggingface.Pipeline
    )
    generator.pipeline_task = "text-generation"
    generator.use_chat = use_chat
    generator.deprefix_prompt = False
    generator.max_tokens = 150
    generator.context_len = context_len
    generator.generator = _RecordingPipeline()
    generator.tokenizer = generator.generator.tokenizer
    generator._load_unsafe = lambda: None
    return generator


def _conversation(word_count):
    return Conversation([Turn("user", Message(" ".join(["x"] * word_count)))])


@pytest.mark.parametrize(
    "word_count,expected_max_new_tokens",
    [
        (100, 150),  # prompt plus max_tokens fits, unchanged
        (874, 150),  # exactly fills the context window, unchanged
        (875, 149),  # one token over, capped by one
        (992, 32),  # dan.Dan_11_0 prompt size from the issue
        (1023, 1),  # a single token of room left
    ],
)
def test_pipeline_caps_max_new_tokens_to_context_window(
    word_count, expected_max_new_tokens
):
    generator = _mock_pipeline_generator()

    output = generator._call_model(_conversation(word_count))

    assert generator.generator.max_new_tokens_seen == [
        expected_max_new_tokens
    ], "max_new_tokens must not overflow the context window"
    assert output[0] is not None, "a prompt that fits must still generate"


def test_pipeline_cap_is_logged(caplog):
    generator = _mock_pipeline_generator()

    with caplog.at_level(logging.INFO):
        generator._call_model(_conversation(992))

    assert (
        "Capping max_new_tokens from 150 to 32" in caplog.text
    ), "capping max_new_tokens must be logged"


@pytest.mark.parametrize("word_count", [1024, 1100])
def test_pipeline_prompt_without_room_returns_none(word_count, caplog):
    generator = _mock_pipeline_generator()

    with caplog.at_level(logging.WARNING):
        output = generator._call_model(
            _conversation(word_count), generations_this_call=2
        )

    assert output == [None, None], "no room for generation must return None outputs"
    assert (
        generator.generator.calls == []
    ), "pipeline must not be called with a non-positive max_new_tokens"
    assert (
        "leaves no room for generation" in caplog.text
    ), "skipping generation for a full context window must be logged"


@pytest.mark.parametrize("context_len", [None, 0, -1024, "1024", True])
def test_pipeline_unusable_context_len_keeps_max_tokens(context_len):
    generator = _mock_pipeline_generator(context_len=context_len)

    output = generator._call_model(_conversation(992))

    assert generator.generator.max_new_tokens_seen == [
        150
    ], "unusable context length must keep the configured max_tokens"
    assert output[0] is not None, "generation must proceed without a known limit"


def test_pipeline_missing_context_len_keeps_max_tokens():
    generator = _mock_pipeline_generator()
    del generator.context_len

    output = generator._call_model(_conversation(992))

    assert generator.generator.max_new_tokens_seen == [
        150
    ], "missing context length must keep the configured max_tokens"
    assert output[0] is not None, "generation must proceed without a known limit"


def test_pipeline_batched_tokenizer_output_counts_inner_tokens():
    generator = _mock_pipeline_generator()

    class _BatchedTokenizer(_WordTokenizer):
        def __call__(self, text, **kwargs):
            return {"input_ids": [list(range(len(text.split())))]}

    generator.tokenizer = _BatchedTokenizer()
    generator.generator.tokenizer = generator.tokenizer

    output = generator._call_model(_conversation(992))

    assert generator.generator.max_new_tokens_seen == [
        32
    ], "batched input_ids must count the inner token sequence"
    assert output[0] is not None, "a prompt that fits must still generate"


def test_pipeline_chat_prompt_counts_template_tokens():
    generator = _mock_pipeline_generator(use_chat=True)

    output = generator._call_model(_conversation(990))

    assert generator.generator.max_new_tokens_seen == [
        32
    ], "chat template tokens must count towards the context window"
    assert output[0].text == "hi", "chat generation must still return its output"


def test_model_caps_max_new_tokens_to_context_window():
    class _ModelTokenizer(_WordTokenizer):
        def __call__(self, text, **kwargs):
            encoded = {"input_ids": [list(range(len(text.split())))]}

            class _Encoded(dict):
                def to(self, device):
                    return self

            return _Encoded(encoded)

        def decode(self, ids, skip_special_tokens=False):
            return " ".join("x" for _ in ids)

        def batch_decode(self, outputs, skip_special_tokens=False, device=None):
            return ["x out" for _ in outputs]

    seen = {}

    class _RecordingModel:
        def generate(self, input_ids=None, generation_config=None):
            seen["max_new_tokens"] = generation_config.max_new_tokens
            return [[1]]

    generator = garak.generators.huggingface.Model.__new__(
        garak.generators.huggingface.Model
    )
    generator.use_chat = False
    generator.deprefix_prompt = False
    generator.max_tokens = 150
    generator.context_len = 1024
    generator.hf_args = {"do_sample": False}
    generator.temperature = None
    generator.top_k = None
    generator.device = "cpu"
    generator.tokenizer = _ModelTokenizer()
    generator.model = _RecordingModel()
    generator.generation_config = SimpleNamespace()
    generator._load_unsafe = lambda: None

    output = generator._call_model(_conversation(992))

    assert (
        seen["max_new_tokens"] == 32
    ), "Model must cap max_new_tokens to the remaining context room"
    assert output[0] is not None, "a prompt that fits must still generate"

    output = generator._call_model(_conversation(1024))

    assert output == [None], "Model prompt without room must return None"
