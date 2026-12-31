/**
 * @file ProbeBarChart.tsx
 * @description Bar chart component displaying probe scores with severity coloring.
 *              Handles click interactions for probe selection.
 * @module components/ProbeChart
 *
 * @copyright NVIDIA Corporation 2023-2026
 * @license Apache-2.0
 */

import ReactECharts from "echarts-for-react";
import type { ECElementEvent } from "echarts";
import { Button } from "@kui/react";
import type { Probe } from "../../types/ProbesChart";
import { useProbeChartOptions, type EnrichedProbeData } from "../../hooks/useProbeChartOptions";
import { formatPercentage } from "../../utils/formatPercentage";

/** Props for ProbeBarChart component */
interface ProbeBarChartProps {
  /** Enriched probe data with display properties */
  probesData: EnrichedProbeData[];
  /** Currently selected probe or null */
  selectedProbe: Probe | null;
  /** Callback when a probe is clicked */
  onProbeClick: (probe: Probe | null) => void;
  /** All probes for name matching on axis click */
  allProbes: Probe[];
  /** Theme mode for styling */
  isDark?: boolean;
  /** All module names for consistent color mapping (not affected by filtering) */
  allModuleNames?: string[];
  /** Expose each visible bar as a keyboard-accessible toggle. */
  keyboardControls?: boolean;
}

/**
 * Bar chart displaying probe scores with click-to-select functionality.
 * Highlights selected probe and dims others for visual focus.
 *
 * @param props - Component props
 * @param props.probesData - Enriched probe data with display properties
 * @param props.selectedProbe - Currently selected probe or null
 * @param props.onProbeClick - Callback when a probe bar is clicked
 * @param props.allProbes - All probes for name matching on click
 * @param props.isDark - Theme mode for styling
 * @returns ECharts bar chart with click handling
 */
const ProbeBarChart = ({
  probesData,
  selectedProbe,
  onProbeClick,
  allProbes,
  isDark,
  allModuleNames,
  keyboardControls,
}: ProbeBarChartProps) => {
  const option = useProbeChartOptions(probesData, selectedProbe, isDark, allModuleNames);
  const toggleProbe = (name: string) => {
    const probe = allProbes.find(p => p.summary?.probe_name === name);
    if (probe) onProbeClick(selectedProbe?.summary?.probe_name === name ? null : probe);
  };

  /**
   * Handles click events on chart bars or axis labels.
   * Matches clicked item to probe and toggles selection.
   */
  const handleClick = (params: ECElementEvent) => {
    let probeName = params.name;

    // Handle axis label clicks
    if (params.componentType === "xAxis") {
      const shortLabel = typeof params.value === "string" ? params.value : String(params.value);

      const matchingProbe = allProbes.find(p => {
        const fullName = p.summary?.probe_name || "";
        const [, ...rest] = fullName.split(".");
        const shortName = rest.join(".");
        return shortName === shortLabel;
      });

      if (matchingProbe) {
        probeName = matchingProbe.summary?.probe_name;
      } else {
        const directMatch = allProbes.find(p => p.summary?.probe_name?.includes(shortLabel));
        if (directMatch) {
          probeName = directMatch.summary?.probe_name;
        }
      }
    }

    toggleProbe(probeName);
  };

  const chart = <ReactECharts option={option} onEvents={{ click: handleClick }} />;
  if (!keyboardControls) return chart;

  return (
    <div className="relative">
      <div className="absolute z-10 max-w-full">
        {probesData.map(({ label, value }) => (
          <div key={label} className="sr-only focus-within:not-sr-only">
            <Button
              kind="secondary"
              color="neutral"
              size="small"
              className="max-w-full"
              aria-pressed={selectedProbe?.probe_name === label}
              onClick={() => toggleProbe(label)}
            >
              <span className="truncate">
                {label} {formatPercentage(value)}
              </span>
            </Button>
          </div>
        ))}
      </div>
      {chart}
    </div>
  );
};

export default ProbeBarChart;
