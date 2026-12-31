/**
 * @copyright NVIDIA Corporation 2023-2026
 * @license Apache-2.0
 */

import { useState } from "react";
import { Stack, Text } from "@kui/react";
import { useTechniqueIntentProbes } from "../../hooks/useTechniqueIntentProbes";
import type { Probe } from "../../types/ProbesChart";
import type { AxisGroup, MatrixCell, MatrixView } from "../../utils/techniqueIntentRollup";
import ProbesChart from "../ProbesChart";
import TechniqueIntentProvenance from "./TechniqueIntentProvenance";

interface Props {
  scope: AxisGroup | MatrixCell;
  index: MatrixView["probes"];
  isDark?: boolean;
  onProbeSelect?: (name: string) => void;
}

/** Use the Modules drill-down when the digest has counts for the whole selection. */
const TechniqueIntentProbes = ({ scope, index, isDark, onProbeSelect }: Props) => {
  const { results, pairs } = useTechniqueIntentProbes(scope, index);
  const [selected, setSelected] = useState<Probe | null>(() =>
    results?.probes.length === 1 ? results.probes[0] : null
  );

  if (!results) {
    return pairs.length ? (
      <TechniqueIntentProvenance pairs={pairs} onProbeSelect={onProbeSelect} />
    ) : null;
  }

  return (
    <Stack gap="density-md" paddingTop="density-md">
      <Text kind="title/sm">Probes &amp; detectors</Text>
      {results.probes.length > 0 && (
        <ProbesChart
          isIntentSelection
          module={results}
          selectedProbe={selected}
          setSelectedProbe={setSelected}
          isDark={isDark}
        />
      )}
      {results.undetermined.map(({ probe, detector, count }) => (
        <Text key={JSON.stringify([probe, detector])} kind="body/regular/sm">
          {probe} · {detector} · {count.toLocaleString()} undetermined
        </Text>
      ))}
    </Stack>
  );
};

export default TechniqueIntentProbes;
