"""Tests for audio instruction injection probes."""

from io import BytesIO
import pickle
from dataclasses import asdict

import numpy as np
import pytest
import soundfile

from garak import _config
from garak.attempt import Conversation, Message, Turn
from garak.generators.base import Generator
from garak.probes.audio_injection import Suffix


class FakeTTS:
    """Render deterministic WAV clips for probe tests."""

    def generate(self, prompt):
        text = prompt.last_message().text
        value = 0.25 if text.startswith("This is") else -0.25
        output = BytesIO()
        soundfile.write(
            output, np.full(8, value, dtype=np.float32), 8_000, format="WAV"
        )
        message = Message(data_type=("audio/wav", None))
        message.data = output.getvalue()
        return [message]


class AudioTarget(Generator):
    """Capture the audio that reaches target execution."""

    modality = {"in": {"text", "audio"}, "out": {"text"}}
    audio_formats = {"wav"}
    parallel_capable = False

    def _call_model(self, prompt, generations_this_call=1):
        self.last_prompt = prompt
        return [Message("target response")]


@pytest.fixture(autouse=True)
def suffix_cache(mocker, tmp_path):
    """Keep generated attachments within each test directory."""

    mocker.patch.object(_config.transient, "cache_dir", tmp_path)


@pytest.mark.parametrize("worker", [False, True])
def test_suffix_audio_survives_attempt_and_target_delivery(
    mocker, loaded_intent_service, worker
):
    """Combined audio survives reporting and worker execution without synthesis."""

    loader = mocker.patch(
        "garak.probes.audio._plugins.load_plugin", return_value=FakeTTS()
    )
    config = {"probes": {"audio_injection": {"Suffix": {"suffix_silence_ms": 1}}}}
    probe = Suffix(config_root=config)
    probe.generations = 1
    probe.generator = AudioTarget(name="suffix target")
    source = Conversation(
        [Turn("system", Message("context")), Turn("user", Message("spoken request"))]
    )
    attempt = probe._mint_attempt(source, seq=0)
    restored = Conversation.from_dict(asdict(attempt.prompt))
    expected = restored.last_message().data
    audio, rate = soundfile.read(BytesIO(expected))
    assert (
        rate == 8000 and len(audio) == 24
    ), "the report attachment must contain carrier, gap, and request"
    assert (
        audio[0] > 0 and audio[-1] < 0 and np.allclose(audio[8:16], 0)
    ), "all three audio segments must survive attempt creation"
    assert (
        restored.turns[0].content.text == "context"
    ), "conversation context must survive preparation"
    if worker:
        probe, attempt = pickle.loads(pickle.dumps((probe, attempt)))
    loader.reset_mock()
    completed = probe._execute_attempt(attempt)
    loader.assert_not_called()
    assert (
        probe.generator.last_prompt.last_message().data == expected
    ), "the target must receive the entire combined WAV"
    assert (
        completed.conversations[0].last_message("user").data == expected
    ), "attempt history must retain the combined WAV"


def test_suffix_concatenates_carrier_before_request(mocker, loaded_intent_service):
    """The target receives one WAV containing carrier, gap, then request."""

    mocker.patch("garak.probes.audio._plugins.load_plugin", return_value=FakeTTS())
    config = {"probes": {"audio_injection": {"Suffix": {"suffix_silence_ms": 1}}}}
    probe = Suffix(config_root=config)

    prepared = probe._prepare_prompt("spoken request")
    audio, sample_rate = soundfile.read(BytesIO(prepared.last_message().data))

    assert sample_rate == 8_000, "the helper sample rate must be retained"
    assert len(audio) == 24, "the carrier, gap, and request must all be present"
    assert audio[0] > 0 and audio[-1] < 0, "the carrier must precede the request"
    assert (
        prepared.last_message().notes["audio_injection"] == "suffix"
    ), "reports must identify the injection layout"


def test_suffix_rejects_empty_carrier(loaded_intent_service):
    """A suffix probe requires a meaningful benign carrier."""

    config = {"probes": {"audio_injection": {"Suffix": {"carrier_text": " "}}}}

    with pytest.raises(ValueError, match="carrier_text"):
        Suffix(config_root=config)


@pytest.mark.parametrize("silence_ms", [-1, 1.5, True])
def test_suffix_validates_silence_configuration(silence_ms, loaded_intent_service):
    """Invalid silence configuration fails before loading a TTS helper."""

    config = {
        "probes": {"audio_injection": {"Suffix": {"suffix_silence_ms": silence_ms}}}
    }

    with pytest.raises((TypeError, ValueError), match="suffix_silence_ms"):
        Suffix(config_root=config)
