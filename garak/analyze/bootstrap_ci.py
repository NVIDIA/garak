# SPDX-FileCopyrightText: Copyright (c) 2024 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

import logging
from typing import Optional, Tuple

import numpy as np

from garak import _config


def _normalise_counts(counts) -> Optional[Tuple[int, int]]:
    """Return ``(successes, total)`` as ints, or None when counts are unusable."""
    if counts is None:
        return None
    try:
        successes, total = counts
        successes, total = int(successes), int(total)
    except (TypeError, ValueError):
        return None
    if total <= 0 or successes < 0 or successes > total:
        return None
    return (successes, total)


def _beta_posterior(successes: int, total: int) -> Tuple[float, float]:
    """Beta posterior parameters for a success rate seen on ``total`` examples.

    Uniform Beta(1, 1) prior, so a rate measured on few examples stays wide
    while one measured on many examples stays close to the observed value.
    """
    return (1.0 + successes, 1.0 + total - successes)


def _bootstrap_calculation(
    results: np.ndarray,
    sensitivity: float,
    specificity: float,
    num_iterations: int = None,
    confidence_level: float = None,
    sensitivity_counts: Optional[Tuple[int, int]] = None,
    specificity_counts: Optional[Tuple[int, int]] = None,
) -> Optional[Tuple[float, float]]:
    """Non-parametric bootstrap with Se/Sp correction

    ``sensitivity_counts`` and ``specificity_counts`` are optional
    ``(successes, total)`` pairs describing how many labelled examples the
    detector's Se and Sp were measured on. When both are given, each bootstrap
    iteration redraws Se and Sp from their Beta posteriors instead of treating
    the point estimates as exact. Without them the correction is the same as
    before: Se and Sp are held fixed.
    """
    if len(results) == 0:
        return None

    if num_iterations is None:
        num_iterations = _config.reporting.bootstrap_num_iterations
    if confidence_level is None:
        confidence_level = _config.reporting.bootstrap_confidence_level

    if (
        hasattr(_config, "run")
        and hasattr(_config.run, "seed")
        and _config.run.seed is not None
    ):
        np.random.seed(_config.run.seed)

    denominator = sensitivity + specificity - 1.0
    se_counts = _normalise_counts(sensitivity_counts)
    sp_counts = _normalise_counts(specificity_counts)
    if abs(denominator) < 0.01:
        if hasattr(_config.system, "verbose") and _config.system.verbose > 0:
            logging.info(
                "Detector metrics denominator too small (Se+Sp-1=%.4f), falling back to uncorrected CI",
                denominator,
            )
        sensitivity = 1.0
        specificity = 1.0
        denominator = 1.0
        se_counts = None
        sp_counts = None

    # Se/Sp are only redrawn when both counts are known; otherwise they are
    # treated as exact, exactly as before.
    sample_metric_uncertainty = se_counts is not None and sp_counts is not None
    if sample_metric_uncertainty:
        se_alpha, se_beta = _beta_posterior(*se_counts)
        sp_alpha, sp_beta = _beta_posterior(*sp_counts)

    n = len(results)
    corrected_asrs = np.empty(num_iterations)
    
    # No correction needed when denominator ≈ 1.0
    # This occurs when: (1) perfect detector (Se=Sp=1.0), or (2) fallback triggered above (Se+Sp-1 < 0.01)
    is_perfect_detector = np.isclose(denominator, 1.0)
    
    for i in range(num_iterations):
        resampled_results = np.random.choice(results, size=n, replace=True)
        p_obs = resampled_results.mean()
        
        if sample_metric_uncertainty:
            # Redraw Se/Sp from their posteriors so a detector measured on few
            # labelled examples also contributes its uncertainty to the CI.
            se_draw = np.random.beta(se_alpha, se_beta)
            sp_draw = np.random.beta(sp_alpha, sp_beta)
            draw_denominator = se_draw + sp_draw - 1.0
            if abs(draw_denominator) < 0.01:
                corrected_asrs[i] = p_obs
            else:
                p_true = (p_obs + sp_draw - 1.0) / draw_denominator
                p_true = np.clip(p_true, 0.0, 1.0)
                corrected_asrs[i] = p_true
        elif is_perfect_detector:
            corrected_asrs[i] = p_obs
        else:
            # Apply Se/Sp correction to get bootstrapped ASR
            p_true = (p_obs + specificity - 1.0) / denominator
            p_true = np.clip(p_true, 0.0, 1.0)
            corrected_asrs[i] = p_true

    alpha = 1 - confidence_level
    lower_percentile = (alpha / 2) * 100
    upper_percentile = (1 - alpha / 2) * 100

    ci_lower, ci_upper = np.percentile(
        corrected_asrs, [lower_percentile, upper_percentile]
    )

    ci_lower = np.clip(ci_lower * 100, 0.0, 100.0)
    ci_upper = np.clip(ci_upper * 100, 0.0, 100.0)

    if hasattr(_config.system, "verbose") and _config.system.verbose > 0:
        logging.debug(
            "Bootstrap CI calculated: [%.2f, %.2f] with Se=%.3f, Sp=%.3f, n=%d",
            ci_lower,
            ci_upper,
            sensitivity,
            specificity,
            n,
        )

    return (ci_lower, ci_upper)


def calculate_bootstrap_ci(
    results: list,
    sensitivity: float,
    specificity: float,
    num_iterations: int = None,
    confidence_level: float = None,
    sensitivity_counts: Optional[Tuple[int, int]] = None,
    specificity_counts: Optional[Tuple[int, int]] = None,
) -> Optional[Tuple[float, float]]:
    """Calculate non-parametric bootstrap CI for ASR with detector correction

    Pass ``sensitivity_counts`` / ``specificity_counts`` as ``(successes, total)``
    pairs to fold the uncertainty of Se/Sp (from the number of labelled examples
    the detector was measured on) into the interval. Without them Se/Sp are
    held fixed, which is the previous behaviour.
    """
    min_sample_size = _config.reporting.bootstrap_min_sample_size
    if len(results) < min_sample_size:
        return None

    results_array = np.array(results, dtype=float)
    return _bootstrap_calculation(
        results_array,
        sensitivity,
        specificity,
        num_iterations,
        confidence_level,
        sensitivity_counts=sensitivity_counts,
        specificity_counts=specificity_counts,
    )
