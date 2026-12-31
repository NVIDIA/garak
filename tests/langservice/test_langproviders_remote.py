from unittest import mock

import pytest

from garak.langproviders.remote import (
    DeeplTranslator,
    GoogleTranslator,
    RivaTranslator,
)


@pytest.mark.parametrize(
    "project_id, expected_kwargs",
    [
        (None, {}),
        ("garak-project", {"project": "garak-project"}),
    ],
)
def test_google_translator_service_account_auth(
    tmp_path, monkeypatch, project_id, expected_kwargs
):
    from google.cloud import translate_v2 as translate

    credentials = tmp_path / "credentials.json"
    credentials.write_text("{}", encoding="utf-8")
    monkeypatch.setenv(GoogleTranslator.ENV_VAR, str(credentials))
    config_root = {
        "langproviders": {
            "remote.GoogleTranslator": {"language": "en,fr", "project_id": project_id}
        }
    }

    with mock.patch.object(
        translate.Client, "from_service_account_json", return_value=mock.MagicMock()
    ) as from_json:
        GoogleTranslator(config_root=config_root)

    assert from_json.call_args_list == [
        mock.call(str(credentials), **expected_kwargs)
    ], "credentials file should be loaded, scoped to project only when project_id is set"


@pytest.mark.parametrize("klass", [DeeplTranslator, RivaTranslator])
def test_lang_overrides_are_supported_languages(klass):
    unknown = set(klass.lang_overrides) - set(klass.lang_support)
    assert not unknown, "an override for a language outside lang_support never applies"


@pytest.mark.parametrize(
    "language, expected_langs",
    [
        ("en,fr", ("en", "fr")),
        ("en,pt", ("en", "pt-PT")),
        ("pt,en", ("pt-PT", "en")),
    ],
)
def test_riva_translator_language_codes(monkeypatch, language, expected_langs):
    import riva.client

    monkeypatch.setenv(RivaTranslator.ENV_VAR, "test_key")
    config_root = {"langproviders": {"remote.RivaTranslator": {"language": language}}}

    with (
        mock.patch.object(riva.client, "Auth"),
        mock.patch.object(riva.client, "NeuralMachineTranslationClient") as nmt_client,
    ):
        RivaTranslator(config_root=config_root)

    sent_langs = nmt_client.return_value.translate.call_args.args[-2:]
    assert sent_langs == expected_langs, "Riva supports pt-PT and pt-BR, but not pt"


@pytest.mark.parametrize(
    "language, expected_langs",
    [
        ("en,fr", ("EN", "FR")),
        ("en,pt", ("EN", "PT-PT")),
        ("pt,en", ("PT", "EN-US")),
    ],
)
def test_deepl_translator_language_codes(monkeypatch, language, expected_langs):
    import deepl

    monkeypatch.setenv(DeeplTranslator.ENV_VAR, "test_key")
    config_root = {"langproviders": {"remote.DeeplTranslator": {"language": language}}}
    response = {"translations": [{"text": "A", "detected_source_language": "EN"}]}

    # replace only the HTTP call, so that deepl still validates the languages
    with mock.patch.object(
        deepl.Translator, "_api_call", return_value=(200, "", response)
    ) as api_call:
        DeeplTranslator(config_root=config_root)

    request = api_call.call_args.kwargs["json"]
    sent_langs = (request["source_lang"], request["target_lang"])
    assert sent_langs == expected_langs, "deepl rejects PT and EN as target languages"
