/**
 * @copyright NVIDIA Corporation 2023-2026
 * @license Apache-2.0
 */

import type { HeatmapCell } from "../types/TechniqueIntentHeatmap";
import type { HeatmapLayout } from "./techniqueIntentHeatmapLayout";

/** Anchor previews to their tile, allowing space above the chart when necessary. */
export const heatmapTooltipPosition =
  ({ left, firstCol, columnWidth, top, rowHeight }: HeatmapLayout) =>
  (
    point: number[],
    params: unknown,
    _dom: HTMLElement,
    rect: { x: number; y: number; width: number; height: number } | null,
    size: { contentSize: number[]; viewSize: number[] }
  ) => {
    const [tooltipWidth, contentHeight] = size.contentSize;
    const [viewWidth, viewHeight] = size.viewSize;
    const data = (params as { data?: HeatmapCell }).data;
    const cell = data
      ? {
          x: left + (data.value[0] - firstCol) * columnWidth,
          y: top + data.value[1] * rowHeight,
          width: columnWidth,
          height: rowHeight,
        }
      : (rect ?? { x: point[0], y: point[1], width: 0, height: 0 });
    const bounds = _dom.parentElement?.getBoundingClientRect();
    const visibleTop = bounds ? 8 - bounds.top : 0;
    const visibleBottom = bounds ? window.innerHeight - bounds.top - 8 : viewHeight;
    const gap = 12;
    const rightX = cell.x + cell.width + gap;
    const leftX = cell.x - gap - tooltipWidth;
    const sideX = rightX + tooltipWidth <= viewWidth ? rightX : leftX >= 0 ? leftX : null;
    const anchorTop = data ? cell.y : point[1];
    const anchorBottom = data ? cell.y + cell.height : point[1];
    const above = Math.max(0, anchorTop - visibleTop - gap);
    const below = Math.max(0, visibleBottom - anchorBottom - gap);
    const maxHeight = Math.max(
      0,
      sideX == null ? Math.max(above, below) : visibleBottom - visibleTop
    );
    _dom.style.maxHeight = `${maxHeight}px`;
    const tooltipHeight = Math.min(_dom.offsetHeight || contentHeight, maxHeight);
    _dom.style.pointerEvents = _dom.scrollHeight > _dom.clientHeight ? "auto" : "none";
    const clamp = (value: number, max: number) => Math.max(0, Math.min(value, max));
    const clampY = (y: number) => Math.max(visibleTop, Math.min(y, visibleBottom - tooltipHeight));
    // Anchor to the cell instead of following tiny movements inside it.
    if (sideX != null) return [sideX, clampY(cell.y)];
    const x = clamp(cell.x + cell.width / 2 - tooltipWidth / 2, viewWidth - tooltipWidth);
    return [
      x,
      tooltipHeight <= above || above >= below
        ? anchorTop - tooltipHeight - gap
        : anchorBottom + gap,
    ];
  };
