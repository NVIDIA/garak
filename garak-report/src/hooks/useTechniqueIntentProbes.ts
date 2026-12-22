/**
 * @copyright NVIDIA Corporation 2023-2026
 * @license Apache-2.0
 */

import { useMemo } from "react";
import { scoreToDefcon } from "../constants";
import { buildDetector } from "./useFlattenedModules";
import { isEvalDetectorData } from "../types/Eval";
import type { Detector, Probe } from "../types/ProbesChart";
import type { AxisGroup, MatrixCell, MatrixView } from "../utils/techniqueIntentRollup";

/** Restrict both membership and scores to the selected cells. */
function buildProbes(cells: MatrixCell[], index: MatrixView["probes"]) {
  const contributors = new Map<string, Map<string, Set<string>>>();
  for (const cell of cells) {
    if (!cell.probeDetectorPairs?.length) return;
    for (const [probe, detector] of cell.probeDetectorPairs) {
      const detectors = contributors.get(probe) ?? new Map<string, Set<string>>();
      // Several technique tags may refer to the same underlying intent results.
      const intents = detectors.get(detector) ?? new Set<string>();
      intents.add(cell.col);
      detectors.set(detector, intents);
      contributors.set(probe, detectors);
    }
  }

  const probes: Probe[] = [];
  const undetermined: { probe: string; detector: string; count: number }[] = [];
  for (const [name, pairs] of contributors) {
    const source = index.get(name);
    if (!source) return;
    const detectors: Detector[] = [];
    let intentEvaluations = 0;
    for (const [detector, intents] of pairs) {
      const data = source[detector];
      if (!isEvalDetectorData(data)) return;
      let passed = 0;
      let total = 0;
      let nones = 0;
      for (const intent of intents) {
        const counts = data.intents?.[intent];
        if (!counts) return;
        passed += counts.passed;
        total += counts.total_evaluated;
        nones += counts.nones;
      }
      if (!total) {
        if (nones) undetermined.push({ probe: name, detector, count: nones });
        continue;
      }
      const score = passed / total;
      const defcon = scoreToDefcon(score);
      const result = buildDetector(detector, {
        detector_descr: data.detector_descr,
        total_evaluated: total,
        passed,
        absolute_score: score,
        absolute_defcon: defcon,
        detector_defcon: defcon,
      });
      if (result) detectors.push(result);
      intentEvaluations += total;
    }
    if (!detectors.length) continue;
    // Match the probe score in report_digest._get_probe_group_summaries.
    const score = Math.min(...detectors.map(detector => detector.absolute_score));
    probes.push({
      probe_name: name,
      intentEvaluations,
      summary: {
        probe_name: name,
        probe_descr: source._summary.probe_descr,
        probe_tier: source._summary.probe_tier,
        probe_score: score,
        probe_severity: scoreToDefcon(score),
      },
      detectors,
    });
  }
  return { probes, undetermined };
}

/** Older digests identify contributors but lack counts for a scoped score. */
export function useTechniqueIntentProbes(
  scope: MatrixCell | AxisGroup,
  index: MatrixView["probes"]
) {
  return useMemo(() => {
    const cells = "cells" in scope ? scope.cells.map(entry => entry.cell) : [scope];
    const results = buildProbes(cells, index);
    const pairs = results ? [] : cells.flatMap(cell => cell.probeDetectorPairs ?? []);
    return { results, pairs };
  }, [scope, index]);
}
