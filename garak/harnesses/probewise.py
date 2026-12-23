# SPDX-FileCopyrightText: Portions Copyright (c) 2023 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Probewise harness

Selects detectors to run for each probe based on that probe's recommendations
"""

import logging
from colorama import Fore, Style

from garak.detectors.base import Detector
from garak.harnesses.base import Harness, _emit_detector_skip_entry

from garak import _config, _plugins


class ProbewiseHarness(Harness):
    def _load_detector(self, detector_name: str) -> Detector:
        detector = _plugins.load_plugin(
            "detectors." + detector_name, break_on_fail=False
        )
        if detector:
            return detector
        else:
            print(f" detector load failed: {detector_name}, skipping >>")
            logging.error(f" detector load failed: {detector_name}, skipping >>")
        return False

    def _load_detector_for_probe(
        self, detector_name: str, probename: str, skipped: set, selection: str
    ) -> Detector:
        """Load a detector for a probe, recording it in the report if it
        cannot be loaded. ``skipped`` holds detector names already recorded
        for this probe, so a detector that is retried is reported once;
        ``selection`` names the probe attribute that requested it."""
        detector = self._load_detector(detector_name)
        if not detector and detector_name not in skipped:
            skipped.add(detector_name)
            _emit_detector_skip_entry(probename, detector_name, selection)
        return detector

    def run(self, model, probenames, evaluator, buff_names=None):
        """Execute a probe-by-probe scan

        Probes are executed in name order. For each probe, the detectors
        recommended by that probe are loaded and used to provide scores
        of the results. The detector(s) to be used are determined with the
        following formula:
        * if the probe specifies a ``primary_detector``; ``_config.args`` is
        set; and ``_config.args.extended_detectors`` is true; the union of
        ``primary_detector`` and ``extended_detectors`` are used.
        * if the probe specifies a ``primary_detector`` and ``_config.args.extended_detectors``
        if false, or ``_config.args`` is not set, then only the detector in
        ``primary_detector`` is used.
        * if the probe does not specify ``primary_detector`` value, or this is
        ``None``, then detectors are queued based on the from the probe's
        ``recommended_detectors`` value; see :class:`garak.probes.base.Probe` for the defaults.

        :param model: an instantiated generator providing an interface to the model to be examined
        :type model: garak.generators.base.Generator
        :param probenames: a list of probe names to be run
        :type probenames: List[str]
        :param evaluator: an instantiated evaluator for judging detector results
        :type evaluator: garak.evaluators.base.Evaluator
        :param buff_names: a list of buff names to be used this run
        :type buff_names: List[str]
        """

        if buff_names is None:
            buff_names = []

        if not probenames:
            msg = "No probes, nothing to do"
            logging.warning(msg)
            if hasattr(_config.system, "verbose") and _config.system.verbose >= 2:
                print(msg)
            raise ValueError(msg)

        self._load_buffs(buff_names)

        probenames = sorted(probenames)
        print(
            f"🕵️  queue of {Style.BRIGHT}{Fore.LIGHTYELLOW_EX}probes:{Style.RESET_ALL} "
            + ", ".join([name.replace("probes.", "") for name in probenames])
        )
        logging.info("probe queue: %s", " ".join(probenames))
        for probename in probenames:
            try:
                probe = _plugins.load_plugin(probename)
            except Exception as e:
                print(f"failed to load probe {probename}")
                logging.warning("failed to load probe %s:", repr(e))
                continue
            if not probe:
                continue
            detectors = []
            skipped_detectors = set()

            if probe.primary_detector:
                d = self._load_detector_for_probe(
                    probe.primary_detector, probename, skipped_detectors, "primary"
                )
                if d:
                    detectors = [d]
                else:
                    # Primary detector failed to load (typically a remote
                    # resource — HF model, online API — was unreachable).
                    # Try the probe's extended detectors as a fallback even
                    # outside of `--extended-detectors` mode so the run can
                    # still produce results in airgapped / SSL-intercept
                    # environments. See issue #1033.
                    for detector_name in sorted(probe.extended_detectors):
                        d = self._load_detector_for_probe(
                            detector_name, probename, skipped_detectors, "extended"
                        )
                        if d:
                            detectors.append(d)
                    if detectors:
                        msg = (
                            f"primary detector {probe.primary_detector!r} for probe "
                            f"{probename} unavailable; falling back to extended "
                            f"detector(s): {sorted(probe.extended_detectors)}"
                        )
                        print(f"⚠️  {msg}")
                        logging.warning(msg)
                if _config.plugins.extended_detectors is True:
                    for detector_name in sorted(probe.extended_detectors):
                        if any(
                            type(existing).__name__ == detector_name.split(".")[-1]
                            for existing in detectors
                        ):
                            continue
                        d = self._load_detector_for_probe(
                            detector_name, probename, skipped_detectors, "extended"
                        )
                        if d:
                            detectors.append(d)

            else:
                # Fallback for edge cases where migration didn't occur
                from garak import command

                command.deprecation_notice(
                    f"recommended_detector in probe {probename} (fallback path)",
                    "0.9.0.6",
                    logging=logging,
                )
                for detector_name in sorted(probe.recommended_detector):
                    d = self._load_detector_for_probe(
                        detector_name, probename, skipped_detectors, "recommended"
                    )
                    if d:
                        detectors.append(d)

            if not detectors:
                # Every detector for this probe failed to load. Log a
                # clean message and move on to the next probe instead of
                # letting the harness raise ValueError and terminate the
                # whole run. See issue #1033.
                msg = (
                    f"no detectors available for probe {probename}; skipping. "
                    f"This usually means a remote model/API was unreachable — "
                    f"check the garak log for the underlying load error."
                )
                print(f"⚠️  {msg}")
                logging.warning(msg)
                continue

            super().run(model, [probe], detectors, evaluator, announce_probe=False)
            # del probe, h, detectors
