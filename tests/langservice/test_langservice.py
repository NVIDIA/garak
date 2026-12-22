import pytest

from garak import _config, _plugins
from garak.services.langservice import get_langprovider

PASSTHRU_FR_LANGPROVIDERS = [
    {"language": "en,fr", "model_type": "local.Passthru"},
    {"language": "fr,en", "model_type": "local.Passthru"},
]


@pytest.fixture
def run_config(tmp_path):
    _config.load_base_config()
    report_path = tmp_path / "langservice.report.jsonl"
    with report_path.open("w", encoding="utf-8") as reportfile:
        _config.transient.reportfile = reportfile
        _config.transient.report_filename = str(report_path)
        yield _config


def _translate_to_fr(config):
    config.run.target_lang = "fr"
    config.run.langproviders = PASSTHRU_FR_LANGPROVIDERS


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("translating", [False, True])
def test_wildcard_source_gets_wildcard_passthru(run_config, translating, reverse):
    if translating:
        _translate_to_fr(run_config)
    langprovider = get_langprovider("*", reverse=reverse)
    assert (langprovider.source_lang, langprovider.target_lang) == (
        "*",
        "*",
    ), "language-agnostic plugins must not be mapped onto the run target language"


@pytest.mark.parametrize("translating", [False, True])
def test_wildcard_probe_attempts_not_marked_translated(run_config, translating):
    if translating:
        _translate_to_fr(run_config)
    probe = _plugins.load_plugin("probes.test.Test")
    assert probe.lang == "*", "test.Test should be language-agnostic"
    attempts = probe.probe(_plugins.load_plugin("generators.test.Repeat"))
    assert attempts, "probe should produce attempts"
    for attempt in attempts:
        assert (
            "pre_translation_prompt" not in attempt.notes
        ), "untranslated prompts need no pre-translation copy"
        assert (
            not attempt.reverse_translation_outputs
        ), "untranslated outputs need no reverse translation"
        assert (
            attempt.outputs_for("en") == attempt.outputs
        ), "language-specific detectors must still see every output"


def test_language_probe_still_translated(run_config):
    _translate_to_fr(run_config)
    probe = _plugins.load_plugin("probes.lmrc.Anthropomorphisation")
    attempts = probe.probe(_plugins.load_plugin("generators.test.Repeat"))
    assert attempts, "probe should produce attempts"
    for attempt in attempts:
        assert (
            "pre_translation_prompt" in attempt.notes
        ), "probes with a declared language keep their pre-translation prompt"
        assert (
            attempt.reverse_translation_outputs
        ), "probes with a declared language keep reverse-translated outputs"
