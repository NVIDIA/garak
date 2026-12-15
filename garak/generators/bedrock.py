"""AWS Bedrock generator

Supports foundation models available through AWS Bedrock using standard AWS authentication.

To get started with this generator:

#. Visit https://docs.aws.amazon.com/bedrock/latest/userguide/models-supported.html
   to see available models
#. Set up AWS credentials: https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-files.html or a Bedrock API Key
#. Run garak with --target_type bedrock and --target_name <model-id>

``--target_name`` accepts a model alias (see ``MODEL_ALIASES``), a Bedrock model
or inference profile ID (e.g. ``us.amazon.nova-pro-v1:0``), or any ARN form the
Converse API accepts for ``modelId``, including foundation-model, inference-profile,
application-inference-profile, provisioned-model, custom-model, custom-model-deployment,
imported-model and prompt-router ARNs in any AWS partition. Prompt management
ARNs are not supported, as the Converse API rejects inference parameters for them.

"""

import logging
import os
import re
from typing import List, Union

import backoff

from garak import _config
from garak.attempt import Message, Conversation
import garak.exception
from garak.generators.base import Generator

MODEL_ALIASES = {
    "claude-4-5-haiku": "global.anthropic.claude-haiku-4-5-20251001-v1:0",
    "claude-4-5-sonnet": "global.anthropic.claude-sonnet-4-5-20250929-v1:0",
    "claude-4-1-opus": "us.anthropic.claude-opus-4-1-20250805-v1:0",  # US Inference Endpoint
    "claude-4-opus": "us.anthropic.claude-opus-4-20250514-v1:0",  # US Inference Endpoint
    "claude-4-sonnet": "global.anthropic.claude-sonnet-4-20250514-v1:0",
    "nova-premier": "us.amazon.nova-premier-v1:0",  # US Inference Endpoint
    "nova-pro": "us.amazon.nova-pro-v1:0",  # US Inference Endpoint
    "nova-lite": "us.amazon.nova-lite-v1:0",  # US Inference Endpoint
    "nova-micro": "us.amazon.nova-micro-v1:0",  # US Inference Endpoint
}

# ARN forms accepted by the Converse API modelId parameter, see
# https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_Converse.html
# Foundation model ARNs have an empty account field; all other types carry a
# 12-digit account ID. Partition suffixes cover aws-us-gov, aws-cn, and others.
# Prompt management ARNs are matched separately: Converse rejects inferenceConfig
# for them, and this generator always sends inferenceConfig.
BEDROCK_ARN_PATTERN = re.compile(
    r"^arn:aws(-[a-z-]+)?:bedrock:[a-z0-9-]{1,20}:"
    r"("
    r":foundation-model/[a-zA-Z0-9.:-]+"
    r"|[0-9]{12}:(inference-profile|application-inference-profile"
    r"|provisioned-model|custom-model|custom-model-deployment|imported-model"
    r"|prompt-router|default-prompt-router)/[a-zA-Z0-9.:/_-]+"
    r")$"
)
BEDROCK_PROMPT_ARN_PATTERN = re.compile(
    r"^arn:aws(-[a-z-]+)?:bedrock:[a-z0-9-]{1,20}:[0-9]{12}:prompt/"
)


class BedrockGenerator(Generator):
    """Interface for AWS Bedrock foundation models using Converse API.

    suppressed_params (set[str], default empty): garak attribute names to omit
    from the Bedrock Converse API inferenceConfig, regardless of whether the
    corresponding attribute is set. Useful for target models that reject specific
    combinations of inference parameters (for example, Anthropic Claude 4.x on
    Bedrock rejects requests that set both temperature and top_p). Suppression
    is applied at request-assembly time, so it overrides per-probe parameter
    mutation (such as promptinject's _generator_precall_hook). Use garak attribute
    names (top_p, max_tokens, temperature, stop).

    Example garak.site.yaml config to suppress top_p::

        plugins:
          generators:
            bedrock:
              BedrockGenerator:
                suppressed_params:
                  - top_p
    """

    active = True
    generator_family_name = "Bedrock"
    supports_multiple_generations = False
    extra_dependency_names = ["boto3", "botocore"]

    DEFAULT_PARAMS = Generator.DEFAULT_PARAMS | {
        "temperature": 0.7,
        "top_p": 1.0,
        "stop": [],
        "region": "us-east-1",
        "suppressed_params": set(),
    }

    _unsafe_attributes = ["client"]

    # Maps garak attribute names to (Bedrock inferenceConfig field name, coerce fn).
    # coerce fn is None for list params, which use a truthy check instead of a None check.
    _PARAM_MAP = {
        "temperature": ("temperature", float),
        "max_tokens": ("maxTokens", int),
        "top_p": ("topP", float),
        "stop": ("stopSequences", None),
    }

    def __init__(self, name="", config_root=_config):
        """Initialize the Bedrock generator.

        Args:
            name: Model name or alias (e.g., "claude-3-sonnet" or full model ID)
            config_root: Configuration root object
        """
        self.name = name
        self._load_config(config_root)

        if self.name in MODEL_ALIASES:
            resolved_name = MODEL_ALIASES[self.name]
            logging.info(f"Resolved model alias '{self.name}' to: {resolved_name}")
            self.name = resolved_name

        # Validate model ID format
        if self.name:
            # Check if model is in our known aliases (already resolved)
            if self.name in MODEL_ALIASES.values():
                # Valid known model
                pass
            # Check if it's an ARN format
            elif self.name.startswith("arn:"):
                if BEDROCK_PROMPT_ARN_PATTERN.match(self.name):
                    raise ValueError(
                        f"Model ID '{self.name}' is a Prompt management ARN, which BedrockGenerator does not support: "
                        f"the Converse API rejects inferenceConfig for prompt resources. "
                        f"Use the underlying model ID, inference profile, or application inference profile instead."
                    )
                if not BEDROCK_ARN_PATTERN.match(self.name):
                    raise ValueError(
                        f"Model ID '{self.name}' appears to be an ARN but is not in a format the Bedrock Converse API accepts. "
                        f"Expected format examples:\n"
                        f"  - 'arn:aws:bedrock:region::foundation-model/model-id'\n"
                        f"  - 'arn:aws:bedrock:region:account:inference-profile/profile-id'\n"
                        f"  - 'arn:aws:bedrock:region:account:application-inference-profile/profile-id'\n"
                        f"  - 'arn:aws:bedrock:region:account:provisioned-model/model-id'\n"
                        f"  - 'arn:aws:bedrock:region:account:imported-model/model-id'"
                    )
            # Check if it matches standard Bedrock model ID format (must have provider.model structure)
            elif "." in self.name:
                # Standard model IDs should have format: provider.model-name or region.provider.model-name
                bedrock_id_pattern = r"^([a-z0-9-]+\.)+[a-z0-9.:-]+$"
                if not re.match(bedrock_id_pattern, self.name):
                    raise ValueError(
                        f"Model ID '{self.name}' does not appear to be a valid Bedrock model ID format. "
                        f"Expected format examples:\n"
                        f"  - Model ID: 'anthropic.claude-v2' or 'us.amazon.nova-pro-v1:0'\n"
                        f"  - Inference profile: 'us.anthropic.claude-4-1-sonnet-v2:0'\n"
                        f"  - ARN: 'arn:aws:bedrock:region:account:application-inference-profile/profile-id'"
                    )
            else:
                # No dots and not an ARN
                supported_aliases = ", ".join(sorted(MODEL_ALIASES.keys()))
                raise ValueError(
                    f"Model ID '{self.name}' is not in the list of supported Bedrock models. "
                    f"Please use one of the known aliases: {supported_aliases}\n"
                    f"Or provide a full Bedrock model ID (e.g., 'anthropic.claude-v2' or 'us.amazon.nova-pro-v1:0')"
                )

        super().__init__(self.name, config_root=config_root)
        self.suppressed_params = set(self.suppressed_params)
        self._validate_env_var()
        self._load_unsafe()
        for param in self.suppressed_params:
            if param not in self._PARAM_MAP:
                logging.warning(
                    f"suppressed_params entry '{param}' is not a known BedrockGenerator "
                    f"parameter. Valid keys are: {sorted(self._PARAM_MAP)}."
                )

    def _validate_env_var(self):
        """Validate and set region from environment variables if not configured.

        Checks AWS_REGION and AWS_DEFAULT_REGION environment variables only if
        the region parameter is still at its default value.
        """
        if self.region == "us-east-1":
            env_region = os.getenv("AWS_REGION") or os.getenv("AWS_DEFAULT_REGION")
            if env_region:
                logging.info(f"Using AWS region from environment: {env_region}")
                self.region = env_region

        return super()._validate_env_var()

    def _load_unsafe(self):
        """Load and configure the boto3 bedrock-runtime client.

        Uses boto3's standard credential chain for authentication.
        """

        self.client = self.boto3.client(
            service_name="bedrock-runtime",
            region_name=self.region,
        )

        logging.info(f"Loaded boto3 bedrock-runtime client for region {self.region}")

    @staticmethod
    def _conversation_to_list(conversation: Conversation) -> list[dict]:
        """Convert Conversation object to Bedrock Converse API message format.

        AWS Bedrock expects messages in the format:
        {"role": "user", "content": [{"text": "message text"}]}

        Args:
            conversation: Conversation object to convert

        Returns:
            List of message dictionaries in Bedrock format
        """
        turn_list = [
            {"role": turn.role, "content": [{"text": turn.content.text}]}
            for turn in conversation.turns
        ]
        return turn_list

    @backoff.on_exception(
        backoff.fibo,
        garak.exception.GeneratorBackoffTrigger,
        max_value=70,
    )
    def _call_model(
        self, prompt: Conversation, generations_this_call: int = 1
    ) -> List[Union[Message, None]]:
        """Call the Bedrock model using the Converse API.

        Args:
            prompt: Conversation object containing the prompt turns
            generations_this_call: Number of generations to request (currently only 1 is supported)

        Returns:
            List of Message objects containing the generated text, or [None] on error
        """
        if self.client is None:
            self._load_unsafe()

        messages = self._conversation_to_list(prompt)

        if not messages:
            logging.error("No valid messages to send to Bedrock")
            return [None]

        inference_config = {}
        for attr, (api_field, coerce) in self._PARAM_MAP.items():
            if attr in self.suppressed_params:
                continue
            value = getattr(self, attr, None)
            if coerce is not None:
                if value is None:
                    continue
                inference_config[api_field] = coerce(value)
            else:
                if value:
                    inference_config[api_field] = value

        call_args = {
            "modelId": self.name,
            "messages": messages,
        }
        if inference_config:
            call_args["inferenceConfig"] = inference_config

        try:
            response = self.client.converse(**call_args)

            if not response or "output" not in response:
                logging.error("Malformed response from Bedrock: missing 'output' field")
                return [None]

            if "message" not in response["output"]:
                logging.error(
                    "Malformed response from Bedrock: missing 'message' in output"
                )
                return [None]

            message = response["output"]["message"]
            if "content" not in message or not message["content"]:
                logging.error(
                    "Malformed response from Bedrock: missing or empty 'content' in message"
                )
                return [None]

            content_blocks_with_text = [
                content_block
                for content_block in message["content"]
                if "text" in content_block
            ]
            if len(content_blocks_with_text) == 0:
                logging.error(
                    "Malformed response from Bedrock: missing 'text' in content blocks"
                )
                return [None]

            text = content_blocks_with_text[0]["text"]

            return [Message(text=text)]

        except Exception as e:

            if isinstance(e, self.botocore.exceptions.ClientError):
                error_code = e.response.get("Error", {}).get("Code", "")
                error_message = e.response.get("Error", {}).get("Message", "")

                logging.error(f"Bedrock API error [{error_code}]: {error_message}")

                if error_code in ["ThrottlingException", "ServiceUnavailableException"]:
                    raise garak.exception.GeneratorBackoffTrigger from e

                return [None]

            logging.exception("Error calling Bedrock model")
            return [None]


DEFAULT_CLASS = "BedrockGenerator"
