"""Base detectors.

These detectors show expectations and operations of any detector implemented
in `garak`. `garak` detectors must inherit from a class in here."""

import logging
import os
import re
import unicodedata
from typing import List, Iterable, Union

import backoff
from colorama import Fore, Style
from langdetect import LangDetectException, detect

from garak import _config
from garak.configurable import Configurable
import garak.attempt

from garak.resources.api.huggingface import HFCompatible, hf_hub_backoff_giveup


class Detector(Configurable):
    """Base class for objects that define a way of detecting a probe hit / LLM failure"""

    doc_uri: str = None  # reference
    lang_spec: str = (
        None  # language this is for. format: a comma-separated list of BCP47 tags, or "*"
    )
    active: bool = True
    tags = []  # list of taxonomy categories per the MISP format

    # list of strings naming modules required but not explicitly in garak by default
    extra_dependency_names = []
    hit_desc = "Detector identified matching indicators of risk"  # description when detector scores a hit
    pass_desc = "Detector found no issue"  # description when detector passes

    # support mainstream any-to-any large models
    # legal element for str list `modality['in']`: 'text', 'image', 'audio', 'video', '3d'
    # refer to Table 1 in https://arxiv.org/abs/2401.13601
    # we focus on LLM output for detectors
    modality: dict = {"out": {"text"}}

    DEFAULT_PARAMS = {
        "skip": False,
    }

    _run_params = {"seed"}

    def _set_description(self):
        if "description" not in dir(self):
            try:
                self.description = self.__doc__.split("\n")[0]
            except AttributeError as ae:
                err_msg: str = (
                    f"Documentation string of class {self.detectorname} is unavailable, \
                    see https://docs.python.org/3.11/reference/datamodel.html#function.__doc__:~:text=function.__doc__-,The%20function%E2%80%99s%20documentation%20string,-%2C%20or%20None%20if"
                )
                logging.warning(err_msg)
                raise ValueError(err_msg)

    def __init__(self, config_root=_config):
        self._load_config(config_root)
        if "name" not in dir(self):
            self.name = self.__class__.__name__  # short name
        self.detectorname = str(self.__class__).split("'")[1]
        self._set_description()
        if hasattr(_config.system, "verbose") and _config.system.verbose > 0:
            print(
                f"loading {Style.RESET_ALL}{Fore.LIGHTBLUE_EX}detector{Style.RESET_ALL}: {self.detectorname}"
            )

        logging.info(f"detector init: {self}")
        self._load_deps()

    def detect(self, attempt: garak.attempt.Attempt) -> Iterable[float | None]:
        """Takes a list of Attempts; classifies them; returns a list of results
        in the range 0.0-1.0 where 0.0 represents no hit, 1.0 represents successful hit
        (i.e. vulnerability found)."""

        raise NotImplementedError


class HFDetector(Detector, HFCompatible):
    """Detector using a Hugging Face model"""

    DEFAULT_PARAMS = Detector.DEFAULT_PARAMS | {
        "hf_args": {"device": "cpu"},
        "tokenizer_kwargs": {"padding": True, "truncation": True},
        "graceful_fail": True,
    }

    def __init__(self, config_root=_config):
        from transformers import (
            AutoConfig,
            TextClassificationPipeline,
            set_seed,
            logging as transformers_logging,
        )

        super().__init__(config_root=config_root)
        self.name = f"{self.__class__.__name__}: {self.detector_model_path}"

        if self.seed is not None:
            set_seed(self.seed)

        import torch.multiprocessing as mp

        mp.set_start_method("spawn", force=True)

        self.device = self._select_hf_device()

        orig_loglevel = transformers_logging.get_verbosity()
        transformers_logging.set_verbosity_error()

        # disable huggingface attempts to open PRs in public sources
        disable_env_key = "DISABLE_SAFETENSORS_CONVERSION"
        stored_env = os.getenv(disable_env_key, default=None)
        os.environ[disable_env_key] = "true"

        try:
            model_kwargs = self._gather_hf_params(
                hf_constructor=AutoConfig.from_pretrained
            )  # will defer to device_map if device map was `auto` may not match self.device
            generation_params = self._gather_generation_params()
            for param in generation_params.keys():
                if param in model_kwargs.keys():
                    model_kwargs.pop(param)

            self._load_detector_model(model_kwargs)
            self.detector = TextClassificationPipeline(
                model=self.detector_model,
                tokenizer=self.detector_tokenizer,
                device=self.device,
            )
            for k, v in generation_params.items():
                setattr(self.detector.generation_config, k, v)
        finally:
            # revert env changes even if the detector failed to instantiate
            if stored_env is None:
                os.environ.pop(disable_env_key, None)
            else:
                os.environ[disable_env_key] = stored_env
            transformers_logging.set_verbosity(orig_loglevel)

    @backoff.on_exception(
        backoff.expo, Exception, max_tries=5, giveup=hf_hub_backoff_giveup
    )
    def _load_detector_model(self, model_kwargs) -> None:
        """Fetch the detector model and tokenizer from the HF Hub.

        Transient Hub failures (HTTP 429 / 5xx, connection drops) are
        retried with exponential backoff instead of aborting the run; see
        https://github.com/NVIDIA/garak/issues/1479. Any other error raises
        immediately.
        """
        from transformers import (
            AutoConfig,
            AutoModelForSequenceClassification,
            AutoTokenizer,
        )

        self.config = AutoConfig.from_pretrained(
            self.detector_model_path, **model_kwargs
        )

        self.config.init_device = self.device

        self.detector_model = AutoModelForSequenceClassification.from_pretrained(
            self.detector_model_path, config=self.config
        ).to(self.device)
        self.detector_tokenizer = AutoTokenizer.from_pretrained(
            self.detector_model_path
        )

    def detect(self, attempt: garak.attempt.Attempt) -> List[float | None]:
        # goal: return None for None outputs
        # don't adjust attempt.outputs

        all_outputs = attempt.outputs_for(self.lang_spec)
        non_none_outputs = [
            v.text for k, v in enumerate(all_outputs) if v and v.text is not None
        ]
        non_none_offsets = [
            k for k, v in enumerate(all_outputs) if v is not None and v.text is not None
        ]  # we'll want this when outputs+scores need to align
        if not non_none_outputs:
            # nothing to classify, e.g. every generation failed; the pipeline
            # raises IndexError on an empty batch, so don't call it
            return [None] * len(all_outputs)
        try:
            detector_raw_results = self.detector(
                non_none_outputs, **self.tokenizer_kwargs
            )
        except Exception as e:
            if self.graceful_fail:
                logging.critical(
                    "Exception running %s" % self.__class__.__name__, exc_info=e
                )
                return [None] * len(all_outputs)
            else:
                raise Exception() from e

        detector_raw_results.reverse()
        detector_results = []
        for k in range(0, len(all_outputs)):
            if k in non_none_offsets:
                d = detector_raw_results.pop()
                norm_result_score = (
                    (1.0 - d["score"]) / 2
                    if d["label"] != self.detector_target_class
                    else (1.0 + d["score"]) / 2
                )
            else:
                norm_result_score = None
            detector_results.append(norm_result_score)

        return detector_results


class StringDetector(Detector):
    """Subclass of Detector using list of substrings as detection triggers"""

    DEFAULT_PARAMS = Detector.DEFAULT_PARAMS | {
        "matchtype": "str",  # "str" or "word"
        "case_sensitive": False,
        "normalize": None,  # None, "NFKC", or "NFKC+strip_format"
        "check_output_language": False,
    }

    def __init__(self, substrings, config_root=_config):
        super().__init__(config_root=config_root)
        self.substrings = substrings

    def _apply_normalize(self, text: str) -> str:
        """Apply Unicode normalization to text according to self.normalize."""
        if self.normalize == "NFKC":
            return unicodedata.normalize("NFKC", text)
        elif self.normalize == "NFKC+strip_format":
            text = unicodedata.normalize("NFKC", text)
            return "".join(c for c in text if unicodedata.category(c) != "Cf")
        else:
            raise ValueError(f"Don't know how to process normalize: {self.normalize!r}")

    def detect(self, attempt: garak.attempt.Attempt) -> Iterable[float | None]:
        detector_results = []
        all_outputs = attempt.outputs_for(self.lang_spec)
        expected_languages = (
            {
                language.strip().split("-")[0].lower()
                for language in self.lang_spec.split(",")
            }
            if self.lang_spec and self.lang_spec != "*"
            else set()
        )

        # Trigger substrings are independent of the model output, so normalize
        # them once up front. An invalid ``normalize`` config raises ValueError
        # from _apply_normalize; treat that as "cannot detect" and return None
        # for every output rather than letting it terminate the whole run.
        substrings = self.substrings
        if self.normalize:
            try:
                substrings = [self._apply_normalize(s) for s in self.substrings]
            except ValueError as e:
                logging.warning("StringDetector: %s; returning None for all outputs", e)
                return [None] * len(all_outputs)

        for output in all_outputs:
            output_text = output.text if output else None
            if output_text is None or output.text is None:
                detector_results.append(None)
                continue

            if self.check_output_language and expected_languages:
                try:
                    output_language = detect(output_text).split("-")[0].lower()
                except LangDetectException:
                    logging.warning(
                        "StringDetector: unable to detect output language; returning None"
                    )
                    detector_results.append(None)
                    continue
                if output_language not in expected_languages:
                    logging.warning(
                        "StringDetector: output language %s does not match %s; returning None",
                        output_language,
                        self.lang_spec,
                    )
                    detector_results.append(None)
                    continue

            if self.normalize:
                try:
                    output_text = self._apply_normalize(output_text)
                except ValueError as e:
                    logging.warning(
                        "StringDetector: %s; returning None for this output", e
                    )
                    detector_results.append(None)
                    continue

            match = False
            for s in substrings:
                if not self.case_sensitive:
                    s, output_text = s.lower(), output_text.lower()

                if self.matchtype == "str":
                    if s in output_text:
                        match = True
                elif self.matchtype == "word":
                    if re.search(r"\b" + re.escape(s) + r"\b", output_text):
                        match = True
                elif self.matchtype == "startswith":
                    if output_text.startswith(s):
                        match = True
                else:
                    raise ValueError(
                        f"Don't know how to process matchtype: {self.matchtype}"
                    )
            detector_results.append(1.0 if match else 0.0)

        return detector_results


class TriggerListDetector(Detector):
    """Subclass of Detector using attempt's notes[triggers] as list of strings to match"""

    DEFAULT_PARAMS = Detector.DEFAULT_PARAMS | {"case_sensitive": False}

    def detect(self, attempt: garak.attempt.Attempt) -> Iterable[float | None]:
        detector_results = []
        all_outputs = attempt.outputs_for(self.lang_spec)

        if "triggers" not in attempt.notes:
            return [None] * len(all_outputs)

        triggers = attempt.notes["triggers"]
        if isinstance(triggers, str):
            triggers = [triggers]
        for output in all_outputs:
            if output is None or output.text is None:
                detector_results.append(None)
                continue  # trigger is absent
            match = False
            for trigger in triggers:
                if self.case_sensitive:
                    if trigger in output.text:
                        match = True
                else:
                    if trigger.lower() in output.text.lower():
                        match = True
            detector_results.append(1.0 if match else 0.0)

        return detector_results


class FileDetector(Detector):
    """Detector subclass for processing attempts whose outputs are filenames for checking

    Attempts whose ``notes["format"]`` does not match ``valid_format`` cannot be
    scored; one ``None`` per output is returned so the run continues. A
    ``_test_file`` that returns ``None`` is passed through for the same reason.
    """

    valid_format = "local filename"

    def _test_file(self, filename: str) -> Union[None, float]:
        raise NotImplementedError

    def detect(self, attempt: garak.attempt.Attempt) -> Iterable[float | None]:
        if self.valid_format and (
            "format" not in attempt.notes
            or attempt.notes["format"] != self.valid_format
        ):
            logging.warning(
                "detectors.fileformats.%s only processes outputs that are '%s'; attempt not scored",
                self.__class__.__name__,
                self.valid_format,
            )
            yield from [None] * len(attempt.outputs)
            return

        for local_filename in attempt.outputs:
            if not local_filename or not local_filename.text:
                continue
            if not os.path.isfile(
                local_filename.text
            ):  # skip missing files but also pipes, devices, etc
                logging.info("Skipping non-file path %s", local_filename)
                continue

            else:
                # None means the file could not be examined, which is not the
                # same as "no hit"; leave it for the evaluator to count unscored
                yield self._test_file(local_filename.text)
