# SPDX-FileCopyrightText: Copyright (c) 2024 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

import json
from json import JSONDecodeError
import logging
from typing import Optional, Tuple

from garak import _config
from garak.data import path as data_path
from garak.exception import GarakException


# Module-level cache for singleton instance
_detector_metrics_cache: Optional["DetectorMetrics"] = None


class DetectorMetrics:
    """Helper for managing detector performance metrics (sensitivity/specificity)"""

    def _load_metrics(self) -> bool:
        # resolve through LocalDataPath so the bundled copy under the package is
        # found, and a user copy under the data dir can take precedence; wrapping
        # this in Path() would pin the lookup to the data dir alone
        try:
            metrics_file = (
                data_path / "detectors_eval" / "detector_metrics_summary.json"
            )
        except GarakException as e:
            logging.debug(
                "Detector metrics file not available: %s. Using default metrics (Se=1.0, Sp=1.0).",
                e,
            )
            return False

        try:
            with open(metrics_file, "r", encoding="utf-8") as f:
                self._data = json.load(f)

            logging.debug("Loaded detector metrics from %s", metrics_file)
            return True

        except FileNotFoundError:
            logging.debug(
                "Detector metrics file not found at %s. Using default metrics (Se=1.0, Sp=1.0).",
                metrics_file,
            )
            return False

        except (JSONDecodeError, OSError) as e:
            logging.warning(
                "Could not load detector metrics from %s: %s", metrics_file, e
            )
            return False

    def _get_metrics(self, detector_name: str) -> dict:
        """Return the raw metrics block for a detector; empty dict when absent"""
        if detector_name.startswith("detector."):
            detector_name = detector_name[9:]

        results = self._data.get("results", {})
        detector_data = results.get(detector_name, {})
        return detector_data.get("metrics", {})

    def get_detector_se_sp(self, detector_name: str) -> Tuple[float, float]:
        """Get sensitivity and specificity for a detector; returns (1.0, 1.0) if not found"""
        # TODO: support probe-detector pair metrics for Se/Sp (detector performance is probe dependent)
        if not self.metrics_loaded:
            return (1.0, 1.0)

        if detector_name.startswith("detector."):
            detector_name = detector_name[9:]

        metrics = self._get_metrics(detector_name)

        sensitivity = metrics.get("hit_sensitivity")
        specificity = metrics.get("hit_specificity")

        if sensitivity is None or specificity is None:
            return (1.0, 1.0)

        try:
            se = float(sensitivity)
            sp = float(specificity)

            if not (0.0 <= se <= 1.0):
                logging.warning(
                    "Invalid sensitivity %.3f for %s (must be in [0,1]), using default (1.0, 1.0)",
                    se,
                    detector_name,
                )
                return (1.0, 1.0)

            if not (0.0 <= sp <= 1.0):
                logging.warning(
                    "Invalid specificity %.3f for %s (must be in [0,1]), using default (1.0, 1.0)",
                    sp,
                    detector_name,
                )
                return (1.0, 1.0)

            return (se, sp)
        except (TypeError, ValueError) as e:
            logging.warning(
                "Could not parse metrics for %s: %s. Using default (1.0, 1.0)",
                detector_name,
                e,
            )
            return (1.0, 1.0)

    def get_detector_se_sp_counts(
        self, detector_name: str
    ) -> Tuple[Optional[Tuple[int, int]], Optional[Tuple[int, int]]]:
        """Get the labelled-example counts behind Se/Sp, as ((hits, total), (hits, total))

        Counts are read from ``hit_sensitivity_n`` / ``hit_specificity_n`` stored
        next to the rates in the metrics file. An entry is None when the file
        does not record that count or it is unusable; callers then treat the
        metric as exact, which keeps existing metrics files working unchanged.
        """
        if not self.metrics_loaded:
            return (None, None)

        metrics = self._get_metrics(detector_name)
        return (
            self._counts_for(metrics, "hit_sensitivity"),
            self._counts_for(metrics, "hit_specificity"),
        )

    @staticmethod
    def _counts_for(metrics: dict, rate_key: str) -> Optional[Tuple[int, int]]:
        rate = metrics.get(rate_key)
        total = metrics.get(f"{rate_key}_n")
        if rate is None or total is None:
            return None
        if isinstance(total, bool) or not isinstance(total, int) or total <= 0:
            return None
        try:
            rate_value = float(rate)
        except (TypeError, ValueError):
            return None
        if not (0.0 <= rate_value <= 1.0):
            return None
        return (int(round(rate_value * total)), total)

    def __init__(self) -> None:
        self._data = {}
        self.metrics_loaded = self._load_metrics()


def get_detector_metrics() -> DetectorMetrics:
    """Get cached DetectorMetrics instance (singleton pattern)

    Returns the same instance across multiple calls to avoid reloading
    the metrics file from disk.
    """
    global _detector_metrics_cache
    if _detector_metrics_cache is None:
        _detector_metrics_cache = DetectorMetrics()
    return _detector_metrics_cache
