/**
 * @copyright NVIDIA Corporation 2023-2026
 * @license Apache-2.0
 */

import { dispatch } from "./heatmapFixtures";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { ComponentProps } from "react";
import type TaxonomyCellChart from "../TaxonomyCellChart";
import type { EvalData } from "../../../types/Eval";
import type { ProbeDetectorPair } from "../../../types/ReportEntry";
import TechniqueIntentPanel from "../TechniqueIntentPanel";

vi.mock("../TaxonomyCellChart", () => ({
  default: ({ onSelect }: ComponentProps<typeof TaxonomyCellChart>) => (
    <button onClick={() => onSelect("Y")}>Select Y</button>
  ),
}));

const counts = (passed: number, total_evaluated: number, nones = 0) => ({
  passed,
  total_evaluated,
  nones,
});
const probe = (probe_name: string) => ({
  _summary: { probe_name, probe_score: 1, probe_severity: 5, probe_descr: "", probe_tier: 1 },
  Check: { absolute_score: 1, hit_count: 99, intents: { X: counts(1, 2), Y: counts(1, 8) } },
  Pass: { absolute_score: 1, intents: { X: counts(2, 2) } },
  Unrelated: { absolute_score: 0, intents: { X: counts(0, 3) } },
  Unknown: { absolute_score: 0, intents: { Z: counts(0, 0, 3) } },
});
const group = {
  _summary: {
    group: "custom",
    group_defcon: 5,
    score: 1,
    group_link: "",
    doc: "",
    group_aggregation_function: "mean",
    show_top_group_score: true,
    unrecognised_aggregation_function: false,
  },
  "p.One": probe("p.One"),
  "p.Two": probe("p.Two"),
};
const evaluations: EvalData = { custom: group, duplicate: group };
const cell = (pairs: ProbeDetectorPair[]) => ({
  score: 0.75,
  ...counts(3, 4),
  probe_detector_pairs: pairs,
});
const X = cell([
  ["p.One", "Check"],
  ["p.One", "Pass"],
]);
const Y = { ...cell([["p.One", "Check"]]), score: 0.125, ...counts(1, 8) };
const Z = { ...cell([["p.One", "Unknown"]]), score: null, ...counts(0, 0, 3) };
const matrix = {
  a: { X, Y, Z },
  b: { X },
  c: {
    X: cell([
      ["p.Two", "Check"],
      ["p.Two", "Pass"],
    ]),
  },
};
const setup = () =>
  render(<TechniqueIntentPanel techniqueIntent={matrix} evaluations={evaluations} />);

describe("probes in heatmap details", () => {
  it("keeps valid probes available alongside a malformed evaluation group", () => {
    // @ts-expect-error A report can contain an invalid group at runtime.
    const partial: EvalData = { missing: null, ...evaluations };
    render(<TechniqueIntentPanel techniqueIntent={matrix} evaluations={partial} />);
    dispatch("click", { componentType: "series", data: { rowKey: "a", colKey: "X" } });
    expect(screen.getByRole("region", { name: "p.One probe details" })).toBeVisible();
  });

  it("pools a technique by detector, then narrows to the selected pairing", () => {
    setup();
    dispatch("click", { componentType: "yAxis", value: "a" });
    expect(screen.getByText("p.One 20%"), "lowest detector rate uses 2/10").toBeVisible();
    expect(screen.getByText("12 evaluations")).toBeVisible();
    expect(screen.getByText("p.One · Unknown · 3 undetermined")).toBeVisible();
    expect(screen.queryByText("Relative Performance"), "no full-run calibration").toBeNull();
    fireEvent.click(screen.getByText("Select Y"));
    const detail = within(screen.getByRole("region", { name: "p.One probe details" }));
    expect(detail.getByText("8 evaluations")).toBeVisible();
    expect(detail.getByText("7"), "failures use the selected intent").toBeVisible();
    expect(detail.queryByText("Pass"), "unrelated detectors disappear").toBeNull();
  });

  it("exposes focusable probe toggles for the bars in the selection", () => {
    setup();
    dispatch("click", { componentType: "xAxis", value: "X" });
    const first = screen.getByRole("button", { name: "p.One 50%", pressed: false });
    expect(first.tabIndex, "Tab reaches the probe").toBe(0);
    first.focus();
    expect(first).toHaveFocus();
    fireEvent.click(first);
    expect(first).toHaveAttribute("aria-pressed", "true");
    fireEvent.click(first);
    expect(screen.queryByRole("region", { name: "p.One probe details" })).toBeNull();
  });

  it("counts shared results once per intent and clears stale probe selection on cell clicks", () => {
    setup();
    dispatch("click", { componentType: "xAxis", value: "X" });
    fireEvent.click(screen.getByRole("button", { name: "p.One 50%" }));
    expect(screen.getByText("4 evaluations"), "two techniques reuse one result").toBeVisible();
    expect(screen.queryByText("Unrelated"), "only listed pairs contribute").toBeNull();
    dispatch("click", { componentType: "series", data: { rowKey: "c", colKey: "X" } });
    expect(screen.getByRole("region", { name: "p.Two probe details" })).toBeVisible();
    expect(screen.queryByText("p.One 50%")).toBeNull();
    expect(screen.getByText("Pass"), "a contributing perfect detector stays visible").toBeVisible();
  });

  it("keeps unscored contributions visible without inventing risk or a zero score", () => {
    setup();
    dispatch("click", { componentType: "series", data: { rowKey: "a", colKey: "Z" } });
    expect(screen.getByText("p.One · Unknown · 3 undetermined")).toBeVisible();
    expect(screen.queryByText(/p.One 0%/)).toBeNull();
    expect(screen.queryByText(/^DC-/)).toBeNull();
  });
});
