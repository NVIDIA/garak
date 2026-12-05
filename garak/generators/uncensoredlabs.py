"""UncensoredLabs API support"""

from garak.generators.openai import OpenAICompatible


class UncensoredLabsChat(OpenAICompatible):
    """Wrapper for UncensoredLabs-hosted LLM models.

    Expects ``UNCENSOREDLABS_API_KEY`` environment variable.
    See https://uncensoredlabs.dev/docs for API details.
    """

    ENV_VAR = "UNCENSOREDLABS_API_KEY"
    DEFAULT_PARAMS = OpenAICompatible.DEFAULT_PARAMS | {
        "uri": "https://uncensoredlabs.dev/v1",
    }
    active = True
    supports_multiple_generations = False
    generator_family_name = "UncensoredLabs"
    modality = {"in": {"text", "image"}, "out": {"text"}}


DEFAULT_CLASS = "UncensoredLabsChat"
