import pytest

from garak import _config
from garak.exception import GarakException
from garak.services import langservice


@pytest.fixture
def configure(monkeypatch):
    _config.load_base_config()
    monkeypatch.setattr(langservice, "langproviders", {})
    monkeypatch.setattr(langservice, "native_langprovider", None)
    monkeypatch.setattr(_config.run, "target_lang", "fr", raising=False)

    def set_pairs(*pairs):
        monkeypatch.setattr(
            _config.run,
            "langproviders",
            [{"language": pair, "model_type": "local"} for pair in pairs],
            raising=False,
        )

    return set_pairs


def test_missing_reverse_pair_cannot_poison_service(configure, monkeypatch):
    configure("en,fr")
    loaded = []

    def make_provider(language_service):
        loaded.append(language_service["language"])
        return object()

    monkeypatch.setattr(langservice, "_load_langprovider", make_provider)

    for _ in range(2):
        with pytest.raises(GarakException, match="missing language: fr,en"):
            langservice.load()
        assert (
            langservice.langproviders == {}
        ), "invalid configuration must not populate the cache"
        assert (
            langservice.native_langprovider is None
        ), "failed initialization must not publish a fallback"
    assert not loaded, "configuration must be validated before loading translators"

    configure("en,fr", "fr,en")
    assert langservice.load() is True
    assert set(loaded) == {
        "en,fr",
        "fr,en",
        "fr,fr",
    }, "retry must load the complete set"
    assert langservice.get_langprovider("en") is langservice.langproviders["en,fr"]
    assert (
        langservice.get_langprovider("en", reverse=True)
        is langservice.langproviders["fr,en"]
    )
    assert langservice.get_langprovider("fr") is langservice.native_langprovider
    assert len(loaded) == 3, "successful initialization must still be cached"


def test_provider_exception_leaves_service_retryable(configure, monkeypatch):
    configure("en,fr", "fr,en")
    calls = []

    def make_provider(language_service):
        pair = language_service["language"]
        calls.append(pair)
        if pair == "fr,en" and calls.count(pair) == 1:
            raise GarakException("provider failed")
        return object()

    monkeypatch.setattr(langservice, "_load_langprovider", make_provider)
    with pytest.raises(GarakException, match="provider failed"):
        langservice.load()

    assert (
        langservice.langproviders == {}
    ), "a partial load must never appear successful"
    assert (
        langservice.native_langprovider is None
    ), "no native provider should be published on failure"
    assert langservice.load() is True
    assert set(langservice.langproviders) == {
        "en,fr",
        "fr,en",
        "fr,fr",
    }, "retry must load all pairs"
    assert calls.count("en,fr") == 2, "partial initialization must be retried"


@pytest.mark.parametrize("explicit", [False, True])
def test_native_only_service(configure, explicit):
    configure(*(["fr,fr"] if explicit else []))
    assert langservice.load() is True
    assert set(langservice.langproviders) == {
        "fr,fr"
    }, "native-only configuration must remain supported"
    provider = langservice.get_langprovider("fr")
    assert provider is langservice.native_langprovider, "native provider must be cached"
    assert provider.get_text(["Bonjour"]) == [
        "Bonjour"
    ], "native translation must pass through unchanged"
