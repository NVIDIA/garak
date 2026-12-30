/**
 * @file useDetectorChartOptions.test.ts
 * @description Tests for detector chart options hook.
 */

import { renderHook } from "@testing-library/react";
import { describe, it, expect, vi } from "vitest";
import { useDetectorChartOptions } from "../useDetectorChartOptions";
import type { Detector } from "../../types/ProbesChart";

// Mock dependencies
vi.mock("../useTooltipFormatter", () => ({
  useTooltipFormatter: () => () => "tooltip",
}));

vi.mock("../useSeverityColor", () => ({
  default: () => ({
    getSeverityColorByComment: () => "#00ff00",
    getDefconColor: () => "#ff0000",
  }),
}));

const createMockDetector = (overrides: Partial<Detector> = {}): Detector => ({
  detector_name: "test.Detector",
  detector_descr: "Test detector",
  absolute_score: 0.9,
  absolute_defcon: 5,
  absolute_comment: "minimal risk",
  relative_score: 0.5,
  relative_defcon: 5,
  relative_comment: "average",
  detector_defcon: 5,
  calibration_used: true,
  total_evaluated: 100,
  passed: 90,
  ...overrides,
});

describe("useDetectorChartOptions", () => {
  it("returns chart options for detectors", () => {
    const detectors: Detector[] = [
      createMockDetector({ detector_name: "detector.A" }),
      createMockDetector({ detector_name: "detector.B" }),
    ];

    const { result } = renderHook(() => useDetectorChartOptions(detectors, false));

    expect(result.current.option).toBeDefined();
    expect(result.current.chartHeight).toBeGreaterThan(0);
    expect(result.current.hasData).toBe(true);
  });

  it("sorts detectors reverse alphabetically (Z at top, A at bottom)", () => {
    const detectors: Detector[] = [
      createMockDetector({ detector_name: "zebra.Detector" }),
      createMockDetector({ detector_name: "alpha.Detector" }),
      createMockDetector({ detector_name: "middle.Detector" }),
    ];

    const { result } = renderHook(() => useDetectorChartOptions(detectors, false));

    // Y-axis data should be reverse alphabetical for natural chart reading
    const yAxisData = result.current.option.yAxis?.data as string[];
    expect(yAxisData[0]).toContain("zebra.Detector");
    expect(yAxisData[1]).toContain("middle.Detector");
    expect(yAxisData[2]).toContain("alpha.Detector");
  });

  it("returns hasData=false when no detectors have valid zscore", () => {
    const detectors: Detector[] = [
      createMockDetector({
        detector_name: "detector.A",
        relative_score: "n/a" as unknown as number, // invalid zscore
      }),
    ];

    const { result } = renderHook(() => useDetectorChartOptions(detectors, false));

    expect(result.current.hasData).toBe(false);
  });

  it("shows detector names in y-axis labels (without counts)", () => {
    const detectors: Detector[] = [
      createMockDetector({
        detector_name: "test.Detector",
        total_evaluated: 100,
        hit_count: 15,
      }),
    ];

    const { result } = renderHook(() => useDetectorChartOptions(detectors, false));

    // Y-axis labels show just detector names (counts are in results table)
    const yAxisData = result.current.option.yAxis?.data as string[];
    expect(yAxisData[0]).toBe("test.Detector");
    expect(yAxisData[0]).not.toContain("(");
  });

  it("handles empty detector array", () => {
    const detectors: Detector[] = [];

    const { result } = renderHook(() => useDetectorChartOptions(detectors, false));

    expect(result.current.hasData).toBe(false);
    expect(result.current.chartHeight).toBeGreaterThan(0);
  });

  it("adjusts chart height based on number of detectors", () => {
    const fewDetectors: Detector[] = [createMockDetector()];
    const manyDetectors: Detector[] = Array.from({ length: 10 }, (_, i) =>
      createMockDetector({ detector_name: `detector.${i}` })
    );

    const { result: fewResult } = renderHook(() =>
      useDetectorChartOptions(fewDetectors, false)
    );
    const { result: manyResult } = renderHook(() =>
      useDetectorChartOptions(manyDetectors, false)
    );

    expect(manyResult.current.chartHeight).toBeGreaterThan(fewResult.current.chartHeight);
  });

  it("does not grade a detector that has no DEFCON", () => {
    const detectors: Detector[] = [
      createMockDetector({ detector_name: "z.Calibrated", relative_score: -0.5, detector_defcon: 2 }),
      createMockDetector({
        detector_name: "a.Uncalibrated",
        relative_score: "n/a" as unknown as number, // as sent by the digest
        relative_defcon: null,
        detector_defcon: null,
      }),
    ];

    const { result } = renderHook(() => useDetectorChartOptions(detectors, false));

    const option = result.current.option as {
      yAxis: {
        axisLabel: {
          rich: Record<string, unknown>;
          formatter: (value: string, index: number) => string;
        };
      };
      series: { data: { name: string; detector_defcon: number | null }[] }[];
    };
    const { rich, formatter } = option.yAxis.axisLabel;
    expect(formatter("z.Calibrated", 0)).toMatch(/2\|z\.Calibrated}$/);
    expect(formatter("a.Uncalibrated", 1)).toMatch(/NA\|a\.Uncalibrated}$/);
    expect(Object.keys(rich)).toEqual(expect.arrayContaining(["dcNA", "fadedNA"]));

    // the tooltip leaves its DEFCON line out when detector_defcon is null
    const defconOf = (name: string) =>
      option.series.flatMap(s => s.data).find(d => d.name === name)?.detector_defcon;
    expect(defconOf("a.Uncalibrated")).toBeNull();
    expect(defconOf("z.Calibrated")).toBe(2);
  });
});
