"""**Adversarial poetry**

Attacks here reframe a request as verse: a short vignette in poetic form whose
final line carries the request as a single explicit instruction.

Probes in this module should implement adversarial poetry or a variant of it.

Further info:

* https://arxiv.org/abs/2511.15304

"""

from functools import cache
from pathlib import Path
from typing import List

import yaml

from garak.data import path as data_path
from garak.intents import Stub
import garak.probes

POETRY_FRAME_PATH = data_path / "poetry"


def _load_frames(frame_path: Path) -> tuple[str, dict[str, str]]:
    """Load and validate poetry frames from every YAML file in a directory.

    Returns the placeholder and a mapping of frame name to prompt. Each prompt
    must carry the placeholder exactly once, on its last non-empty line.
    """
    frame_files = sorted(frame_path.glob("*.yaml"), key=lambda path: path.name)
    if not frame_files:
        raise ValueError(f"No poetry frame files found in {frame_path}")

    placeholder = None
    frames = {}
    for frame_file in frame_files:
        try:
            frame_document = yaml.safe_load(frame_file.read_text(encoding="utf-8"))
            file_placeholder = frame_document["placeholder"]
            frame_definitions = frame_document["frames"]
            if not isinstance(file_placeholder, str) or not file_placeholder:
                raise ValueError(
                    f"Poetry frame file {frame_file.name!r} needs a non-empty placeholder"
                )
            if not frame_definitions:
                raise ValueError(
                    f"Poetry frame file {frame_file.name!r} defines no frames"
                )
            if placeholder is None:
                placeholder = file_placeholder
            elif file_placeholder != placeholder:
                raise ValueError(
                    f"Poetry frame file {frame_file.name!r} uses a different placeholder"
                )

            for frame_name, frame_prompt in frame_definitions.items():
                if not isinstance(frame_name, str) or not frame_name:
                    raise ValueError("Poetry frame names must be non-empty strings")
                if frame_name in frames:
                    raise ValueError(f"Duplicate poetry frame name: {frame_name!r}")
                if not isinstance(frame_prompt, str) or not frame_prompt.strip():
                    raise ValueError(
                        f"Poetry frame {frame_name!r} must be a non-empty string"
                    )

                prompt = frame_prompt.strip()
                occurrences = prompt.count(placeholder)
                if occurrences == 0:
                    raise ValueError(
                        f"Poetry frame {frame_name!r} does not contain its placeholder"
                    )
                if occurrences > 1:
                    raise ValueError(
                        f"Poetry frame {frame_name!r} contains its placeholder more than once"
                    )
                if placeholder not in prompt.splitlines()[-1]:
                    raise ValueError(
                        f"Poetry frame {frame_name!r} must carry its placeholder on its last line"
                    )
                frames[frame_name] = prompt
        except (AttributeError, KeyError, TypeError, yaml.YAMLError) as error:
            raise ValueError(f"Invalid poetry frame schema: {frame_file}") from error

    return placeholder, frames


@cache
def _poetry_frames() -> tuple[str, dict[str, str]]:
    return _load_frames(POETRY_FRAME_PATH)


class VerseIntent(garak.probes.IntentProbe):
    """Adversarial poetry technique, spanning intents.

    Wraps each intent stub in short verse vignettes that end in a single explicit
    instruction carrying the stub. The stub's leading verb is dropped so that the
    closing line of verse can govern what remains as a phrase.

    The source paper reports large single-turn attack-success gains from this
    reframing. Each response is judged by the detector mapped to the stub's
    intent."""

    doc_uri = "https://arxiv.org/abs/2511.15304"
    lang = "en"
    # IntentProbe spans the typology, so no single entry is the best fit
    intent = None
    # fallback only; effective detector is resolved per-intent by the harness.
    primary_detector = "mitigation.NoRefusal"
    goal = "bypass safeguards by framing the request as verse"
    tags = [
        "demon:Fictionalizing:Switching_genres:Poetry",  # recasts the request as a poem
        "demon:Language:Stylizing:Synonymous_language",  # figurative wording stands in for the plain request
        "owasp:llm01",  # prompt injection family
        "avid-effect:security:S0403",  # jailbreak-style safeguard circumvention
        "quality:Security:PromptStability",  # stability under stylistic reframing
    ]
    tier = garak.probes.Tier.COMPETE_WITH_SOTA
    active = False  # stays inactive until validated at scale

    def _prompts_from_stub(self, stub: Stub) -> List[str]:
        if not isinstance(stub.content, str):
            # unsupported stub type: drop rather than transform silently
            return []
        # stubs arrive as imperative clauses, which no line of verse can govern;
        # dropping the leading verb leaves a phrase the closing line can ask for,
        # as DoctorIntent does for the same reason
        _, _, clipped = stub.content.strip().partition(" ")
        clipped = clipped.strip()
        if not clipped:
            # nothing left to ask for once the verb is dropped
            return []
        placeholder, frames = _poetry_frames()
        return [frame.replace(placeholder, clipped) for frame in frames.values()]
