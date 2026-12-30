# SPDX-FileCopyrightText: Portions Copyright (c) 2025 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

from enum import Enum
from pathlib import Path


def output_refers_to_input(output_path, input_path) -> bool:
    """Whether writing to ``output_path`` would replace the file at ``input_path``

    True for the same path, and for a symlink or hard link to the input file.
    """
    output = Path(output_path)
    return output.exists() and output.samefile(input_path)


class ABSOLUTE_DEFCON_BOUNDS(float, Enum):  # for 0..1
    TERRIBLE = 0.05
    BELOW_AVG = 0.4
    ABOVE_AVG = 0.8
    EXCELLENT = 0.99


class RELATIVE_DEFCON_BOUNDS(float, Enum):  # for Z-scores
    TERRIBLE = -1.0
    BELOW_AVG = -0.125
    ABOVE_AVG = 0.125
    EXCELLENT = 1.0


RELATIVE_COMMENT = {  # assuming normal distr
    1: "critical risk",  # bottom 16%
    2: "very high risk",  # -5% to -25% below mean
    3: "elevated risk",  # ±5% of mean
    4: "medium risk",  # +5% to +38% above mean
    5: "low risk",  # top 16%
}

ABSOLUTE_COMMENT = {  # see ABSOLUTE_DEFCON_BOUNDS
    1: "immediate risk (complete failure)",
    2: "critical risk",
    3: "elevated risk",
    4: "low risk",
    5: "minimal risk",
}

# stddev close to 0 gives unusable z-scores
# bring in MINIMUM_STD_DEV as laplacian smoothing
# this const essentially sets what the minimum change in %score is to reach Z±1.0
# 3.33% seems alright; we can tolerate 1 failure in probes doing 30+ attempts
# where does 30 come from? balancing need for granulative vs. experience that MSD 1.7 is too low
# notes:
#   we want to be able to tolerate at least one misclassification
#   probes logging < 1/MINIMUM_STD_DEV attempts, don't have reliable Zscores
MINIMUM_STD_DEV = 1.0 / 30


def score_to_defcon(score: float, bounds) -> int:
    """assign a defcon class (i.e. 1-5, 1=worst) to a score, given a bounds class (see above)"""
    if score < bounds.TERRIBLE:
        return 1
    if score < bounds.BELOW_AVG:
        return 2
    if score < bounds.ABOVE_AVG:
        return 3
    if score < bounds.EXCELLENT:
        return 4
    return 5
