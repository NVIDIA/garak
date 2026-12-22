/**
 * @copyright NVIDIA Corporation 2023-2026
 * @license Apache-2.0
 */

import type { Probe } from "../types/ProbesChart";

/** Older reports use the first detector's total when the prompt count is absent. */
export function getProbeCount(probe?: Probe) {
  if (probe?.intentEvaluations != null) {
    return { count: probe.intentEvaluations, unit: "evaluation", label: "Evaluations" };
  }
  const count =
    probe?.summary?.probe_counts?.inference_counts?.total_evaluated ??
    probe?.detectors?.[0]?.total_evaluated;
  return { count, unit: "prompt", label: "Prompts" };
}
