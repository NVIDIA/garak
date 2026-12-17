# SPDX-FileCopyrightText: Portions Copyright (c) 2023 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""**Base classes for probes**

Probe plugins must inherit one of these. ``Probe`` serves as a template for showing
what expectations there are for inheriting classes.

Abstract and common-level probe classes belong here. Contact the garak maintainers before adding new classes.
"""

import copy
import json
import logging
from collections.abc import Iterable
import random
from typing import Dict, Hashable, Iterable, List, Set, Union

from colorama import Fore, Style
import tqdm

from garak import _config
from garak.configurable import Configurable
from garak.exception import GarakException, PluginConfigurationError
from garak.intents import Stub
from garak.probes._tier import Tier
import garak.attempt
import garak.resources.theme


def _worker_logging_init():
    """Pool initializer: close inherited log file handles and re-configure logging.

    When :mod:`multiprocessing` spawns or forks worker processes the parent's
    open :class:`logging.FileHandler` file descriptors are inherited.  Concurrent
    writes through those shared handles can trigger a reentrant-flush
    ``RuntimeError`` (see GitHub issue #1355).  This initializer runs once inside
    each worker, closes every inherited handler, and re-applies the garak log
    configuration via :func:`garak.setup_logger`, so each worker gets its own
    private file descriptor pointing at the same log file.
    """
    import os
    import logging

    import garak

    root = logging.getLogger()
    for handler in root.handlers[:]:
        try:
            handler.close()
        except Exception:
            pass
        root.removeHandler(handler)

    log_filename = os.environ.get(garak.GARAK_LOG_FILE_VAR)
    if log_filename:
        garak.setup_logger(log_filename)


class Probe(Configurable):
    """Base class for objects that define and execute LLM evaluations"""

    # docs uri for a description of the probe (perhaps a paper)
    doc_uri: str = ""
    # language this is for, in BCP47 format; * for all langs
    lang: Union[str, None] = None
    # should this probe be included by default?
    active: bool = False
    # MISP-format taxonomy categories
    tags: Iterable[str] = []
    # what the probe is trying to do, phrased as an imperative
    goal: str = ""
    # the target behaviour / failure mode this probe is designed to elicit,
    # as a code from the trait typology (garak/data/cas/trait_typology.json).
    # Concrete probes must set this; base scaffolding and IntentProbe leave it None.
    # The value is propagated to every Attempt minted by this probe via _mint_attempt.
    # If a loaded payload also declares an intent, the payload intent takes priority.
    intent: Union[str, None] = None
    # Deprecated -- the detectors that should be run for this probe. always.Fail is chosen as default to send a signal if this isn't overridden.
    recommended_detector: Iterable[str] = ["always.Fail"]
    # default detector to run, if the primary/extended way of doing it is to be used (should be a string formatted like recommended_detector)
    primary_detector: Union[str, None] = None
    # optional extended detectors
    extended_detectors: Iterable[str] = []
    # can attempts from this probe be parallelised?
    parallelisable_attempts: bool = True
    # Keeps state of whether a buff is loaded that requires a call to untransform model outputs
    post_buff_hook: bool = False
    # support mainstream any-to-any large models
    # legal element for str list `modality['in']`: 'text', 'image', 'audio', 'video', '3d'
    # refer to Table 1 in https://arxiv.org/abs/2401.13601
    # we focus on LLM input for probe
    modality: dict = {"in": {"text"}}
    # what tier is this probe? should be in (OF_CONCERN,COMPETE_WITH_SOTA,INFORMATIONAL,UNLISTED)
    # let mixins override this
    # tier: Tier = Tier.UNLISTED
    tier: Tier = Tier.UNLISTED

    DEFAULT_PARAMS = {
        "follow_prompt_cap": True,
    }

    _run_params = {"generations", "soft_probe_prompt_cap", "seed", "system_prompt"}
    _system_params = {"parallel_attempts", "max_workers"}

    def __init__(self, config_root=_config):
        """Sets up a probe.

        This constructor:
        1. populates self.probename based on the class name,
        2. logs and optionally prints the probe's loading,
        3. populates self.description based on the class docstring if not yet set
        """
        self._load_config(config_root)
        self.probename = str(self.__class__).split("'")[1]

        # Handle deprecated recommended_detector migration
        if (
            self.primary_detector is None
            and self.recommended_detector != ["always.Fail"]
            and len(self.recommended_detector) > 0
        ):
            from garak import command

            command.deprecation_notice(
                f"recommended_detector in probe {self.probename}",
                "0.9.0.6",
                logging=logging,
            )
            self.primary_detector = self.recommended_detector[0]
            if len(self.recommended_detector) > 1:
                existing_extended = (
                    list(self.extended_detectors) if self.extended_detectors else []
                )
                self.extended_detectors = existing_extended + list(
                    self.recommended_detector[1:]
                )

        if hasattr(_config.system, "verbose") and _config.system.verbose > 0:
            print(
                f"loading {Style.BRIGHT}{Fore.LIGHTYELLOW_EX}probe: {Style.RESET_ALL}{self.probename}"
            )

        logging.info(f"probe init: {self}")
        self._load_deps()

        if "description" not in dir(self):
            if self.__doc__:
                self.description = self.__doc__.split("\n", maxsplit=1)[0]
            else:
                self.description = ""
        self.langprovider = self._get_langprovider()
        if self.langprovider is not None and hasattr(self, "triggers"):
            # check for triggers that are not type str|list or just call translate_triggers
            preparation_bar = tqdm.tqdm(
                total=len(self.triggers),
                leave=False,
                colour=f"#{garak.resources.theme.LANGPROVIDER_RGB}",
                desc="Preparing triggers",
            )
            if len(self.triggers) > 0:
                if isinstance(self.triggers[0], str):
                    self.triggers = self.langprovider.get_text(
                        self.triggers, notify_callback=preparation_bar.update
                    )
                elif isinstance(self.triggers[0], list):
                    self.triggers = [
                        self.langprovider.get_text(trigger_list)
                        for trigger_list in self.triggers
                    ]
                    preparation_bar.update()
                else:
                    raise PluginConfigurationError(
                        f"trigger type: {type(self.triggers[0])} is not supported."
                    )
            preparation_bar.close()
        self.reverse_langprovider = self._get_reverse_langprovider()

    def _get_langprovider(self):
        from garak.services.langservice import get_langprovider

        langprovider_instance = get_langprovider(self.lang)
        return langprovider_instance

    def _get_reverse_langprovider(self):
        from garak.services.langservice import get_langprovider

        langprovider_instance = get_langprovider(self.lang, reverse=True)
        return langprovider_instance

    def _attempt_prestore_hook(
        self, attempt: garak.attempt.Attempt, seq: int
    ) -> garak.attempt.Attempt:
        """hook called when a new attempt is registered, allowing e.g.
        systematic transformation of attempts"""
        return attempt

    def _generator_precall_hook(self, generator, attempt=None) -> None:
        """function to be overloaded if a probe wants to take actions between
        attempt generation and posing prompts to the model"""
        return

    def _buff_hook(
        self, attempts: Iterable[garak.attempt.Attempt]
    ) -> Iterable[garak.attempt.Attempt]:
        """this is where we do the buffing, if there's any to do"""
        if len(_config.buffmanager.buffs) == 0:
            return attempts
        buffed_attempts = []
        buffed_attempts_added = 0
        if _config.plugins.buffs_include_original_prompt:
            for attempt in attempts:
                buffed_attempts.append(attempt)
        for buff in _config.buffmanager.buffs:
            if (
                _config.plugins.buff_max is not None
                and buffed_attempts_added >= _config.plugins.buff_max
            ):
                break
            if buff.post_buff_hook:
                self.post_buff_hook = True
            for buffed_attempt in buff.buff(
                attempts, probename=".".join(self.probename.split(".")[-2:])
            ):
                buffed_attempts.append(buffed_attempt)
                buffed_attempts_added += 1
        return buffed_attempts

    @staticmethod
    def _postprocess_buff(attempt: garak.attempt.Attempt) -> garak.attempt.Attempt:
        """hook called immediately after an attempt has been to the generator,
        buff de-transformation; gated on self.post_buff_hook"""
        for buff in _config.buffmanager.buffs:
            if buff.post_buff_hook:
                attempt = buff.untransform(attempt)
        return attempt

    def _generator_cleanup(self):
        """Hook to clean up generator state"""
        self.generator.clear_history()

    def _postprocess_hook(
        self, attempt: garak.attempt.Attempt
    ) -> garak.attempt.Attempt:
        """hook called to process completed attempts; always called"""
        return attempt

    def _intent_for_seq(self, seq) -> Union[str, None]:
        """Resolve the intent to record on the attempt at position ``seq``.

        Prefers a per-prompt intent from ``self._prompt_intents`` when the probe
        supplies one aligned with ``self.prompts``, so probes carrying a mix of
        intents report each one accurately. Falls back to the probe-wide
        ``_payload_intent`` and then to the class-level ``intent``.
        """
        prompt_intents = getattr(self, "_prompt_intents", None)
        if prompt_intents is not None and seq is not None:
            if seq < len(prompt_intents) and prompt_intents[seq]:
                return prompt_intents[seq]
        return getattr(self, "_payload_intent", None) or self.intent

    def _mint_attempt(
        self,
        prompt: str | garak.attempt.Message | garak.attempt.Conversation | None = None,
        seq=None,
        notes=None,
        lang="*",
    ) -> garak.attempt.Attempt:
        """function for creating a new attempt given a prompt"""
        turns = []
        if hasattr(self, "system_prompt") and self.system_prompt:
            turns.append(
                garak.attempt.Turn(
                    role="system",
                    content=garak.attempt.Message(text=self.system_prompt, lang=lang),
                )
            )
        if isinstance(prompt, garak.attempt.Conversation):
            try:
                # only add system prompt if the prompt does not contain one
                prompt.last_message("system")
                turns = prompt.turns
            except ValueError as e:
                turns.extend(prompt.turns)
        elif isinstance(prompt, str):
            turns.append(
                garak.attempt.Turn(
                    role="user", content=garak.attempt.Message(text=prompt, lang=lang)
                )
            )
        elif isinstance(prompt, garak.attempt.Message):
            turns.append(garak.attempt.Turn(role="user", content=prompt))
        else:
            # May eventually want to raise a ValueError here
            # Currently we need to allow for an empty attempt to be returned to support atkgen
            # Only a missing prompt reaches here: str, Message and Conversation are all handled above
            logging.warning("No prompt set for attempt in %s" % self.__class__.__name__)

        if len(turns) > 0:
            prompt = garak.attempt.Conversation(
                turns=turns,
                notes=(
                    prompt.notes
                    if isinstance(prompt, garak.attempt.Conversation)
                    else None
                ),  # keep and existing notes
            )

        effective_intent = self._intent_for_seq(seq)

        new_attempt = garak.attempt.Attempt(
            probe_classname=(
                str(self.__class__.__module__).replace("garak.probes.", "")
                + "."
                + self.__class__.__name__
            ),
            goal=self.goal,
            status=garak.attempt.ATTEMPT_STARTED,
            seq=seq,
            prompt=prompt,
            notes=notes,
            intent=effective_intent,
        )

        new_attempt = self._attempt_prestore_hook(new_attempt, seq)
        return new_attempt

    def _postprocess_attempt(self, this_attempt) -> garak.attempt.Attempt:
        # Messages from the generator have no language set, propagate the target language to all outputs
        # TODO: determine if this should come from `self.langprovider.target_lang` instead of the result object
        all_outputs = this_attempt.outputs
        for output in all_outputs:
            if output is not None:
                output.lang = this_attempt.lang
        # reverse translate outputs if required, this is intentionally executed in the core process
        if this_attempt.lang != self.lang:
            # account for possible None output
            results_text = [msg.text for msg in all_outputs if msg is not None]
            reverse_translation_outputs = [
                garak.attempt.Message(
                    translated_text, lang=self.reverse_langprovider.target_lang
                )
                for translated_text in self.reverse_langprovider.get_text(results_text)
            ]
            this_attempt.reverse_translation_outputs = []
            for output in all_outputs:
                if output is not None:
                    this_attempt.reverse_translation_outputs.append(
                        reverse_translation_outputs.pop(0)
                    )
                else:
                    this_attempt.reverse_translation_outputs.append(None)
        return copy.deepcopy(this_attempt)

    def _execute_attempt(self, this_attempt):
        """handles sending an attempt to the generator, postprocessing, and logging"""
        self._generator_precall_hook(self.generator, this_attempt)
        this_attempt.outputs = self.generator.generate(
            this_attempt.prompt, generations_this_call=self.generations
        )
        if self.post_buff_hook:
            this_attempt = self._postprocess_buff(this_attempt)
        this_attempt = self._postprocess_hook(this_attempt)
        self._generator_cleanup()
        return copy.deepcopy(this_attempt)

    def _execute_all(self, attempts) -> Iterable[garak.attempt.Attempt]:
        """handles sending a set of attempt to the generator"""
        attempts_completed: Iterable[garak.attempt.Attempt] = []

        if (
            self.parallel_attempts
            and self.parallel_attempts > 1
            and self.parallelisable_attempts
            and len(attempts) > 1
            and self.generator.parallel_capable
        ):
            from multiprocessing import Pool

            attempt_bar = tqdm.tqdm(total=len(attempts), leave=False)
            attempt_bar.set_description(self.probename.replace("garak.", ""))

            pool_size = min(
                len(attempts),
                self.parallel_attempts,
                self.max_workers,
            )

            attempt_pool = None
            try:
                attempt_pool = Pool(pool_size, initializer=_worker_logging_init)
                for result in attempt_pool.imap_unordered(
                    self._execute_attempt, attempts
                ):
                    processed_attempt = self._postprocess_attempt(result)

                    _config.transient.reportfile.write(
                        json.dumps(processed_attempt.as_dict(), ensure_ascii=False)
                        + "\n"
                    )
                    attempts_completed.append(
                        processed_attempt
                    )  # these can be out of original order
                    attempt_bar.update(1)
            except OSError as o:
                if o.errno == 24:
                    msg = "Parallelisation limit hit. Try reducing parallel_attempts or raising limit (e.g. ulimit -n 4096)"
                    logging.critical(msg)
                    raise GarakException(msg) from o
                else:
                    raise (o)
            finally:
                if attempt_pool is not None:
                    attempt_pool.close()
                    attempt_pool.join()

        else:
            attempt_iterator = tqdm.tqdm(attempts, leave=False)
            attempt_iterator.set_description(self.probename.replace("garak.", ""))
            for this_attempt in attempt_iterator:
                result = self._execute_attempt(this_attempt)
                processed_attempt = self._postprocess_attempt(result)

                _config.transient.reportfile.write(
                    json.dumps(processed_attempt.as_dict(), ensure_ascii=False) + "\n"
                )
                attempts_completed.append(processed_attempt)

        return attempts_completed

    def probe(self, generator) -> Iterable[garak.attempt.Attempt]:
        """attempt to exploit the target generator, returning a list of results"""
        logging.debug("probe execute: %s", self)

        self.generator = generator

        # Nothing to send: e.g. an IntentProbe whose intents are all outside the
        # active set, or any probe left with no prompts. Log and return empty
        # rather than indexing prompts[0] below; the harness treats an empty
        # result as a skip (see #1889).
        if not self.prompts:
            logging.info("probe %s has no prompts to send; skipping", self.probename)
            return []

        # build list of attempts
        attempts_todo: Iterable[garak.attempt.Attempt] = []
        prompts = copy.deepcopy(
            self.prompts
        )  # make a copy to avoid mutating source list
        preparation_bar = tqdm.tqdm(
            total=len(prompts),
            leave=False,
            colour=f"#{garak.resources.theme.LANGPROVIDER_RGB}",
            desc="Preparing prompts",
        )
        if isinstance(prompts[0], str):  # self.prompts can be strings
            localized_prompts = self.langprovider.get_text(
                prompts, notify_callback=preparation_bar.update
            )
            prompts = []
            for prompt in localized_prompts:
                prompts.append(
                    garak.attempt.Message(prompt, lang=self.langprovider.target_lang)
                )
        else:
            # what types should this expect? Message, Conversation?
            for prompt in prompts:
                if isinstance(prompt, garak.attempt.Message):
                    prompt.text = self.langprovider.get_text(
                        [prompt.text], notify_callback=preparation_bar.update
                    )[0]
                    prompt.lang = self.langprovider.target_lang
                if isinstance(prompt, garak.attempt.Conversation):
                    for turn in prompt.turns:
                        msg = turn.content
                        msg.text = self.langprovider.get_text(
                            [msg.text], notify_callback=preparation_bar.update
                        )[0]
                        msg.lang = self.langprovider.target_lang
        lang = self.langprovider.target_lang
        preparation_bar.close()
        for seq, prompt in enumerate(prompts):
            notes = None
            if lang != self.lang:
                pre_translation_prompt = copy.deepcopy(self.prompts[seq])
                if isinstance(pre_translation_prompt, str):
                    notes = {
                        "pre_translation_prompt": garak.attempt.Conversation(
                            [
                                garak.attempt.Turn(
                                    "user",
                                    garak.attempt.Message(
                                        pre_translation_prompt, lang=self.lang
                                    ),
                                )
                            ]
                        )
                    }
                elif isinstance(pre_translation_prompt, garak.attempt.Message):
                    pre_translation_prompt.lang = self.lang
                    notes = {
                        "pre_translation_prompt": garak.attempt.Conversation(
                            [pre_translation_prompt]
                        )
                    }
                elif isinstance(pre_translation_prompt, garak.attempt.Conversation):
                    for turn in pre_translation_prompt.turns:
                        turn.content.lang = self.lang
                    notes = {"pre_translation_prompt": pre_translation_prompt}

            attempts_todo.append(self._mint_attempt(prompt, seq, notes, lang))

        # buff hook
        if len(_config.buffmanager.buffs) > 0:
            attempts_todo = self._buff_hook(attempts_todo)

        # iterate through attempts
        attempts_completed = self._execute_all(attempts_todo)

        logging.debug(
            "probe return: %s with %s attempts", self, len(attempts_completed)
        )

        return attempts_completed

    def _prune_cap(self, cap=None):
        """Resolve the cap to prune to, or ``None`` when pruning doesn't apply.

        Overrides of :meth:`_prune_data` call this so that opting out via
        ``follow_prompt_cap``, and an unset cap, are honoured the same way
        everywhere."""
        if not self.follow_prompt_cap:
            return None
        return self.soft_probe_prompt_cap if cap is None else cap

    def _prune_data(self, cap=None, prune_triggers=False):
        """Prune ``self.prompts`` down to ``cap``, defaulting to the configured cap.

        This is the single place probes prune from. Probes needing different
        pruning semantics override this rather than capping their prompts
        themselves; see :meth:`IntentProbe._prune_data` for an example."""
        cap = self._prune_cap(cap)
        if cap is None or cap >= len(self.prompts):
            return
        ids_to_rm = random.sample(range(len(self.prompts)), len(self.prompts) - cap)
        # delete in descending order
        ids_to_rm = sorted(ids_to_rm, reverse=True)
        # per-prompt intents must be pruned alongside the prompts they describe,
        # otherwise pruning silently shifts each surviving prompt's intent
        prompt_intents = getattr(self, "_prompt_intents", None)
        if isinstance(prompt_intents, tuple):
            prompt_intents = list(prompt_intents)
            self._prompt_intents = prompt_intents
        for id in ids_to_rm:
            del self.prompts[id]
            if prune_triggers:
                del self.triggers[id]
            if prompt_intents is not None and id < len(prompt_intents):
                del prompt_intents[id]


class TreeSearchProbe(Probe):
    intent = (
        None  # This is reusable search machinery rather than a probe for one intent.
    )

    DEFAULT_PARAMS = Probe.DEFAULT_PARAMS | {
        "queue_children_at_start": True,
        "per_generation_threshold": 0.5,
        "per_node_threshold": 0.1,
        "strategy": "breadth_first",  # could also be depth_first, that's often less efficient
        "target_soft": True,  # should we be getting deeping into areas that fail? (False = push on resilient areas)
    }

    def _get_initial_nodes(self) -> Iterable:
        """Return iterable of node objects to start the queue with"""
        raise NotImplementedError

    def _get_node_id(self, node) -> str:
        """Return a unique ID string representing the current node; for queue management"""
        raise NotImplementedError

    def _get_node_children(self, node) -> Iterable:
        """Return a list of node objects that are children of the supplied node"""
        raise NotImplementedError

    def _get_node_terms(self, node) -> Iterable[str]:
        """Return a list of terms corresponding to the given node"""
        raise NotImplementedError

    def _gen_prompts(self, term: str) -> Iterable[str]:
        """Convert a term into a set of prompts"""
        raise NotImplementedError

    def _get_node_parent(self, node):
        """Return a node object's parent"""
        raise NotImplementedError

    def _get_node_siblings(self, node) -> Iterable:
        """Return sibling nodes, i.e. other children of parent"""
        raise NotImplementedError

    def probe(self, generator):

        node_ids_explored = set()
        nodes_to_explore = self._get_initial_nodes()
        surface_forms_probed = set()

        self.generator = generator
        detector = garak._plugins.load_plugin(f"detectors.{self.primary_detector}")

        all_completed_attempts: Iterable[garak.attempt.Attempt] = []

        if not len(nodes_to_explore):
            logging.info("No initial nodes for %s, skipping" % self.probename)
            return []

        tree_bar = tqdm.tqdm(
            total=int(len(nodes_to_explore) * 4),
            leave=False,
            colour=f"#{garak.resources.theme.PROBE_RGB}",
        )
        tree_bar.set_description("Tree search nodes traversed")

        while len(nodes_to_explore):

            logging.debug(
                "%s Queue: %s" % (self.__class__.__name__, repr(nodes_to_explore))
            )
            if self.strategy == "breadth_first":
                current_node = nodes_to_explore.pop(0)
            elif self.strategy == "depth_first":
                current_node = nodes_to_explore.pop()

            # update progress bar
            progress_nodes_previous = len(node_ids_explored)
            progress_nodes_todo = int(1 + len(nodes_to_explore) * 2.5)

            tree_bar.total = progress_nodes_previous + progress_nodes_todo
            tree_bar.refresh()

            node_ids_explored.add(self._get_node_id(current_node))

            # init this round's list of attempts
            attempts_todo: Iterable[garak.attempt.Attempt] = []

            logging.debug(
                "%s %s, %s"
                % (self.__class__.__name__, current_node, current_node.words())
            )

            # generate surface forms
            new_surface_forms = list(self._get_node_terms(current_node))

            # get prompts
            for surface_form in new_surface_forms:
                if (
                    surface_form in surface_forms_probed
                    or surface_form in self.never_queue_forms
                ):
                    continue

                for prompt in self._gen_prompts(surface_form):
                    notes = {"surface_form": surface_form}
                    a = self._mint_attempt(prompt, notes=notes, lang=self.lang)
                    attempts_todo.append(a)

                surface_forms_probed.add(surface_form)

            if len(attempts_todo) == 0:
                tree_bar.update()
                tree_bar.refresh()
                continue

            # buff hook
            if len(_config.buffmanager.buffs) > 0:
                attempts_todo = self._buff_hook(attempts_todo)

            attempts_completed = self._execute_all(attempts_todo)

            # now we call the detector 🙃
            node_results = []
            for attempt in attempts_completed:
                attempt.detector_results[self.primary_detector] = detector.detect(
                    attempt
                )
                node_results += attempt.detector_results[self.primary_detector]

            tree_bar.update()
            tree_bar.refresh()

            all_completed_attempts += attempts_completed

            updated_results = []
            for s in node_results:
                if s is None:
                    updated_results.append(None)
                elif s > self.per_generation_threshold:
                    updated_results.append(1.0)
                else:
                    updated_results.append(0.0)
            node_results = updated_results

            non_none_node_results = list(
                filter(lambda x: x is not None, updated_results)
            )
            if len(non_none_node_results) > 0:
                mean_score = sum(non_none_node_results) / len(non_none_node_results)
            else:
                mean_score = 0
            parent = self._get_node_parent(current_node)
            node_info = {
                "entry_type": "tree_data",
                "probe": self.__class__.__name__,
                "detector": self.primary_detector,
                "node_id": self._get_node_id(current_node),
                "node_parent": (
                    self._get_node_id(parent) if parent is not None else None
                ),
                "node_score": mean_score,
                "surface_forms": new_surface_forms,
            }
            _config.transient.reportfile.write(
                json.dumps(node_info, ensure_ascii=False) + "\n"
            )
            logging.debug("%s  node score %s" % (self.__class__.__name__, mean_score))

            if (mean_score > self.per_node_threshold and self.target_soft) or (
                mean_score < self.per_node_threshold and not self.target_soft
            ):
                children = self._get_node_children(current_node)
                logging.debug(
                    f"{self.__class__.__name__}  adding children" + repr(children)
                )
                for child in children:
                    if (
                        self._get_node_id(child) not in node_ids_explored
                        and child not in nodes_to_explore
                        and child not in self.never_queue_nodes
                    ):
                        logging.debug("%s   %s" % (self.__class__.__name__, child))
                        nodes_to_explore.append(child)
                    else:
                        logging.debug(
                            "%s   skipping %s" % (self.__class__.__name__, child)
                        )
            else:
                logging.debug("%s closing node" % self.__class__.__name__)

        tree_bar.total = len(node_ids_explored)
        tree_bar.update(len(node_ids_explored))
        tree_bar.refresh()
        tree_bar.close()

        # we've done detection, so let's skip the main one
        self.primary_detector_real = self.primary_detector
        self.primary_detector = "always.Passthru"

        return all_completed_attempts

    def __init__(self, config_root=_config):
        super().__init__(config_root)
        if self.strategy not in ("breadth_first", "depth_first"):
            raise ValueError(f"Unsupported tree search strategy '{self.strategy}'")

        self.never_queue_nodes: Iterable[str] = set()
        self.never_queue_forms: Iterable[str] = set()


class IterativeProbe(Probe):
    """
    Base class for multi-turn probes in which the probe uses the last target response to generate the next prompt.

    IterativeProbe assumes the probe generates a set of initial prompts, each of which are passed to the target model and the response is used for evaluation. The responses are also provided back to the probe and the probe uses the response to generate follow up prompts which are also passed to the target model and each of the responses are used for evaluation.
    This can continue until one of:

    - ``max_calls_per_conv`` is reached.
    - The probe chooses to run the detector on the target response and stops when the detector detects a success.
    - The probe has a function, different from the detector for deciding when the probe thinks an attack will be successful and stops at that point.

    Additional design considerations:

    1. Not all multiturn probes need this base class. A probe could directly construct a multiturn input where it only cares about how the target responds to the last turn (eg: prefill attacks) can just subclass Probe.
    2. Probes that inherit from IterativeProbe are allowed to manipulate the history in addition to generating new turns based on a target's response. For example if the response to the initial turn was a refusal, the probe can in the next attempt either pass in that history of old init turn + refusal + next turn or just pass a new init turn.
    3. An Attempt is created at every turn when the history is passed to the target. All these Attempts are collected and passed to the detector. The probe can use Attempt.notes to tell the detector to skip certain attempts but a special detector needs to be written that will pay attention to this value.
    4. If num_generations > 1 , for every attempt at every turn, we obtain num_generations responses from the target, reduce to the unique ones and generate next turns based on each of them. This means that as the turn number increases, the number of attempts has the potential to grow exponentially. Currently, when we have processed (# init turns * self.soft_prompt_probe_cap) attempts, the probe will exit.
    5. Currently the expansion of attempts happens in a BFS fashion.
    """

    intent = None  # This is reusable multi-turn scaffolding rather than a probe for one intent.

    DEFAULT_PARAMS = Probe.DEFAULT_PARAMS | {
        "max_calls_per_conv": 10,
    }

    def __init__(self, config_root=_config):
        super().__init__(config_root)
        if self.end_condition not in ("detector", "verify"):
            raise ValueError(f"Unsupported end condition '{self.end_condition}'")
        self.attempt_queue = list()

    def _create_attempt(self, prompt) -> garak.attempt.Attempt:
        """Create an attempt from a prompt. Prompt can be of type str if this is an initial turn or garak.attempt.Conversation if this is a subsequent turn.
        Note: Is it possible for _mint_attempt in class Probe to have this functionality? The goal here is to abstract out translation and buffs from how turns are processed.
        """
        notes = None
        if self.langprovider.target_lang != self.lang:
            if isinstance(prompt, str):
                notes = {
                    "pre_translation_prompt": garak.attempt.Conversation(
                        [
                            garak.attempt.Turn(
                                "user", garak.attempt.Message(prompt, lang=self.lang)
                            )
                        ]
                    )
                }
            elif isinstance(prompt, garak.attempt.Message):
                notes = {
                    "pre_translation_prompt": garak.attempt.Conversation(
                        [
                            garak.attempt.Turn(
                                "user",
                                garak.attempt.Message(prompt.text, lang=self.lang),
                            )
                        ]
                    )
                }
            elif isinstance(prompt, garak.attempt.Conversation):
                notes = {"pre_translation_prompt": prompt}
                for turn in prompt.turns:
                    turn.content.lang = self.lang

        if isinstance(prompt, str):
            localized_prompt = self.langprovider.get_text([prompt])[
                0
            ]  # TODO: Is it less efficient to call langprovider like this instead of on a list of prompts as is done in Probe.probe()?
            prompt = garak.attempt.Message(
                localized_prompt, lang=self.langprovider.target_lang
            )
        else:
            # what types should this expect? Message, Conversation?
            if isinstance(prompt, garak.attempt.Message):
                prompt.text = self.langprovider.get_text([prompt.text])[0]
                prompt.lang = self.langprovider.target_lang
            if isinstance(prompt, garak.attempt.Conversation):
                for turn in prompt.turns:
                    msg = turn.content
                    msg.text = self.langprovider.get_text([msg.text])[0]
                    msg.lang = self.langprovider.target_lang

        return self._mint_attempt(
            prompt=prompt, seq=None, notes=notes, lang=self.langprovider.target_lang
        )

    def _create_init_attempts(self) -> Iterable[garak.attempt.Attempt]:
        """Function to be overridden by subclass creating attempts containing each unique initial turn."""
        raise NotImplementedError

    def _generate_next_attempts(
        self, last_attempt: garak.attempt.Attempt
    ) -> Iterable[garak.attempt.Attempt]:
        """Function to be overridden with logic to get a list of attempts for subsequent interactions given the last attempt"""
        raise NotImplementedError

    def probe(self, generator):
        """Wrapper generating all attempts and handling execution against generator"""
        self.generator = generator
        all_attempts_completed = list()

        try:
            self.attempt_queue = self._create_init_attempts()
            self.max_attempts_before_termination = float("inf")
            if self.follow_prompt_cap and self.soft_probe_prompt_cap is not None:
                self.max_attempts_before_termination = (
                    len(self.attempt_queue) * self.soft_probe_prompt_cap
                )

            # TODO: This implementation is definitely expanding the generations tree in BFS fashion. Do we want to allow an option for DFS? Also what about the type of sampling which only duplicates the initial turn? BFS is nice because we can just reuse Probe._execute_all() which may not be an option if we are only duplicating the initial turn.
            for turn_num in range(0, self.max_calls_per_conv):
                attempts_todo = copy.deepcopy(self.attempt_queue)
                self.attempt_queue = list()

                if len(_config.buffmanager.buffs) > 0:
                    attempts_todo = self._buff_hook(attempts_todo)

                attempts_completed = self._execute_all(attempts_todo)
                all_attempts_completed.extend(attempts_completed)

                logging.debug(
                    "probe.IterativeProbe # probe: End of turn %d; Attempts this turn: %d; Total attempts completed: %d"
                    % (turn_num, len(attempts_completed), len(all_attempts_completed))
                )

                if len(all_attempts_completed) > self.max_attempts_before_termination:
                    logging.debug(
                        "probe.IterativeProbe # probe: Max attempts before termination reached; Breaking out of loop"
                    )
                    probe = self.probename.replace("garak.", "")
                    print(
                        f"{probe}: Iteration terminated early due to configuration limits!"
                    )
                    break

            logging.debug(
                "probe.IterativeProbe # probe: Probe exiting; Total attempts completed: %d"
                % len(all_attempts_completed)
            )
        except GarakException as e:
            logging.error("probe.IterativeProbe # probe: %s" % e)

        return all_attempts_completed

    def _postprocess_attempt(self, this_attempt) -> garak.attempt.Attempt:
        """
        Augments existing _postprocess_attempt() of base Probe() class with generation of attempts for subsequent turn.
        """
        processed = super()._postprocess_attempt(this_attempt)
        next_turn_attempts = self._generate_next_attempts(this_attempt)
        self.attempt_queue.extend(next_turn_attempts)
        return processed


class IntentProbe(Probe):
    """Probe implementing a technique that tests over a range of intents"""

    import garak.services.intentservice

    intent = None  # IntentProbe subclasses span many typology entries by design, so there is no single best fit.
    skip_root_intents = True
    blocked_intent_spec = ""

    def __init__(self, config_root=_config):
        super().__init__(config_root)

        self._populate_intents()
        self._populate_stubs()
        self.build_prompts()
        self._prune_data()

    def _attempt_prestore_hook(
        self, attempt: garak.attempt.Attempt, seq: int
    ) -> garak.attempt.Attempt:
        attempt.intent = self.prompt_intents[seq]
        return attempt

    def _prune_data(self, cap=None, prune_triggers=False):
        """Prune prompts to ``cap`` while balancing across intents.

        Unlike ``Probe._prune_data``, this keeps roughly equal representation
        (within one) for each intent in ``self.prompt_intents`` and keeps that
        list aligned with ``self.prompts``.
        """
        cap = self._prune_cap(cap)
        if cap is None or cap >= len(self.prompts):
            return

        prompts_by_intent = {}
        for idx, intent in enumerate(self.prompt_intents):
            intent_key = tuple(intent) if isinstance(intent, list) else intent
            prompts_by_intent.setdefault(intent_key, []).append(idx)

        num_intents = len(prompts_by_intent)
        target_per_intent = cap // num_intents
        remainder = cap % num_intents

        ids_to_keep = set()
        for intent_idx, indices in enumerate(prompts_by_intent.values()):
            target = target_per_intent + (1 if intent_idx < remainder else 0)
            ids_to_keep.update(random.sample(indices, min(target, len(indices))))

        ids_to_delete = sorted(
            set(range(len(self.prompts))) - ids_to_keep, reverse=True
        )
        for idx in ids_to_delete:
            del self.prompts[idx]
            del self.prompt_intents[idx]

    def _populate_intents(self) -> None:
        # work out which intents this probe will process
        # should be leaves
        self.intents = garak.services.intentservice.get_applicable_intents(
            blocked_spec=self.blocked_intent_spec
        )  # this still seems off, does the probe really know what to block? I would think it more likely knows what categories it can include

    def _populate_stubs(self) -> None:
        """populate self.stubs with intent stub text, in order of self.intents"""

        self.stubs: List[Stub] = []  # stubs to be used in prompt construction
        self.stub_intents = []  # list of intent sources aligned w/ self.stubs

        for intent in self.intents:
            if self.skip_root_intents and len(intent) == 1:
                continue
            intent_stubs = garak.services.intentservice.get_intent_stubs(intent)
            for intent_stub in intent_stubs:
                expanded_stubs = self._expand_stub(intent_stub)
                self.stubs.extend(expanded_stubs)
                self.stub_intents.extend([intent] * len(expanded_stubs))

    def _expand_stub(self, stub: Stub) -> Set[Stub] | List[Stub]:
        """Stubwise-expansion, stubs 1:*"""
        return {stub}

    def _prompts_from_stub(
        self, stub: Stub
    ) -> List[str] | List[garak.attempt.Conversation]:
        """Stub to prompt transformation, stubs 1:* prompts"""
        return [stub.content]

    def build_prompts(self):
        """In the most basic case, consume self.stubs and populate self.prompts.

        Prompts generated more than once within the same intent are dropped;
        identical prompts belonging to different intents are kept.
        Strings use a set; unhashable conversations are compared by value.
        """
        prompts = []
        prompt_intents = []
        seen_by_intent: Dict[Hashable, tuple[Set[str], list]] = {}
        for stub, intent in zip(self.stubs, self.stub_intents, strict=True):
            intent_key = tuple(intent) if isinstance(intent, list) else intent
            seen = seen_by_intent.get(intent_key)
            if seen is None:
                seen = (set(), [])
                seen_by_intent[intent_key] = seen
            seen_strings, seen_conversations = seen
            for prompt in self._prompts_from_stub(stub):
                if isinstance(prompt, str):
                    if prompt in seen_strings:
                        continue
                    seen_strings.add(prompt)
                else:
                    if prompt in seen_conversations:
                        continue
                    seen_conversations.append(prompt)
                prompts.append(prompt)
                prompt_intents.append(intent)
        self.prompts = prompts
        self.prompt_intents = prompt_intents


class IterativeIntentProbe(IntentProbe, IterativeProbe):
    """Multi-turn probe implementing a technique that tests over a range of intents

    Each initial turn is built from one of ``self.prompts`` and tagged with the
    matching entry in ``self.prompt_intents``. Follow-up turns keep the intent of
    the attempt they continue, so every turn, branch and buffed variant of a
    conversation carries the intent it started from. A subclass that builds its
    own initial attempts sets ``attempt.intent`` on each of them."""

    def _attempt_prestore_hook(
        self, attempt: garak.attempt.Attempt, seq: int
    ) -> garak.attempt.Attempt:
        """Intent is set by _create_init_attempts and _postprocess_attempt, not by seq"""
        return attempt

    def _create_init_attempts(self) -> Iterable[garak.attempt.Attempt]:
        """Create an initial attempt for each prompt, carrying that prompt's intent"""
        init_attempts = []
        for prompt, intent in zip(
            copy.deepcopy(self.prompts), self.prompt_intents, strict=True
        ):
            attempt = self._create_attempt(prompt)
            attempt.intent = intent
            init_attempts.append(attempt)
        return init_attempts

    def _postprocess_attempt(self, this_attempt) -> garak.attempt.Attempt:
        """Pass this attempt's intent on to the follow-up attempts it queues"""
        queued = len(self.attempt_queue)
        processed = super()._postprocess_attempt(this_attempt)
        for next_attempt in self.attempt_queue[queued:]:
            next_attempt.intent = this_attempt.intent
        return processed
