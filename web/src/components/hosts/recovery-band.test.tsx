import { render } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import {
	bandLayout,
	defaultScale,
	RecoveryBand,
} from "@/components/hosts/recovery-band";
import { formatMoment, formatMonthDay } from "@/lib/format";
import {
	at,
	gap,
	interval,
	PG_NOW,
	recoveryWindow,
	recoveryWindowBaseAfterGap,
} from "@/test/pg";

const DAY = 86_400_000;

describe("bandLayout", () => {
	it("lays ranges, gap, bases and the timeline switch over a 7-day domain", () => {
		const layout = bandLayout(recoveryWindow(), "week", PG_NOW);
		const start = PG_NOW - 7 * DAY;
		const pct = (ms: number) => ((ms - start) / (7 * DAY)) * 100;

		expect(layout.domain).toEqual([start, PG_NOW]);
		expect(layout.ranges.map((r) => r.kind)).toEqual([
			"restorable",
			"gap",
			"restorable",
		]);
		expect(layout.ranges[0].left).toBe(0);
		expect(layout.ranges[0].width).toBeCloseTo(pct(at(14, 9, 12)));
		expect(layout.ranges[1].left).toBeCloseTo(pct(at(14, 9, 12)));
		expect(layout.ranges[1].width).toBeCloseTo(
			pct(at(15, 1)) - pct(at(14, 9, 12)),
		);
		expect(layout.ranges[2].left).toBeCloseTo(pct(at(15, 1)));
		expect(layout.bases).toHaveLength(7);
		expect(layout.switches).toHaveLength(1);
		expect(layout.switches[0]).toBeCloseTo(pct(at(16, 10, 5)));
	});

	it("draws every restorable base on the All scale and skips waiting_wal", () => {
		expect(bandLayout(recoveryWindow(), "all", PG_NOW).bases).toHaveLength(8);
	});

	it("has no switch mark when the switch has no WAL time mark", () => {
		const layout = bandLayout(recoveryWindowBaseAfterGap(), "week", PG_NOW);
		expect(layout.switches).toEqual([]);
	});

	it("drops ranges that lie outside the domain", () => {
		const layout = bandLayout(recoveryWindow(), "day", PG_NOW);
		expect(layout.ranges.map((r) => r.kind)).toEqual(["restorable"]);
		expect(layout.ranges[0].left).toBe(0);
		expect(layout.switches).toEqual([]);
	});

	it("describes the ranges in the label, ending in now for a live range", () => {
		expect(bandLayout(recoveryWindow(), "week", PG_NOW).label).toBe(
			`Recovery window: restorable ${formatMoment(PG_NOW - 7 * DAY)} to ${formatMoment(at(14, 9, 12))}, gap ${formatMoment(at(14, 9, 12))} to ${formatMoment(at(15, 1))}, restorable ${formatMoment(at(15, 1))} to now`,
		);
	});

	it("draws a gap up to the next interval, not up to the first segment after the hole", () => {
		const layout = bandLayout(
			recoveryWindow({
				gaps: [gap({ from: at(14, 9, 12), to: at(14, 10) })],
			}),
			"week",
			PG_NOW,
		);
		const [, hole, after] = layout.ranges;
		expect(hole.left + hole.width).toBeCloseTo(after.left);
		expect(layout.label).toContain(
			`gap ${formatMoment(at(14, 9, 12))} to ${formatMoment(at(15, 1))}`,
		);
	});

	it("draws an open gap to the right edge and reads it as up to now", () => {
		const layout = bandLayout(
			recoveryWindow({
				intervals: recoveryWindow().intervals.slice(0, 1),
			}),
			"week",
			PG_NOW,
		);
		const hole = layout.ranges[1];
		expect(hole.left + hole.width).toBeCloseTo(100);
		expect(layout.label).toMatch(
			new RegExp(`gap ${formatMoment(at(14, 9, 12))} to now$`),
		);
	});

	it("keys two gaps clipped by the left edge apart", () => {
		const error = vi.spyOn(console, "error");
		const layout = bandLayout(
			recoveryWindow({
				gaps: [
					gap({ from: at(14, 9, 12), to: at(14, 10) }),
					gap({ from: at(14, 11), to: at(14, 12) }),
				],
				intervals: recoveryWindow().intervals.slice(1),
			}),
			"day",
			at(15, 12),
		);
		expect(layout.ranges.filter((r) => r.kind === "gap")).toHaveLength(2);
		render(<RecoveryBand layout={layout} />);
		expect(error).not.toHaveBeenCalled();
		error.mockRestore();
	});

	it("says nothing is restorable without intervals", () => {
		const layout = bandLayout(
			recoveryWindow({ intervals: [], gaps: [], bases: [] }),
			"week",
			PG_NOW,
		);
		expect(layout.ranges).toEqual([]);
		expect(layout.label).toBe("Recovery window: nothing restorable yet");
	});
});

const windowOf = (days: number) =>
	recoveryWindow({
		intervals: [interval({ from: PG_NOW - days * DAY, to: PG_NOW - 40_000 })],
		gaps: [],
		timelines: [{ tli: 1, parent: null, switch_lsn: null, usable: true }],
		timeline: 1,
	});

describe("defaultScale", () => {
	it.each([
		[3, "all"],
		[4, "all"],
		[5, "all"],
		[6.96, "all"],
		[7, "week"],
		[30, "week"],
	] as const)("a window of %s days opens on %s", (days, scale) => {
		expect(defaultScale(windowOf(days), PG_NOW)).toBe(scale);
	});

	it("opens an empty window on All", () => {
		expect(
			defaultScale(recoveryWindow({ intervals: [], gaps: [] }), PG_NOW),
		).toBe("all");
	});
});

describe("axis ticks", () => {
	const labels = (scale: "day" | "week" | "all", days = 3) =>
		bandLayout(windowOf(days), scale, PG_NOW).ticks.map((t) => t.label);

	it("marks the week by days, the first with its month, ending in now", () => {
		const ticks = bandLayout(recoveryWindow(), "week", PG_NOW).ticks;
		expect(ticks[0]).toMatchObject({ left: 0, edge: true });
		expect(ticks[0].label).toBe(formatMonthDay(PG_NOW - 7 * DAY));
		const days = ticks.slice(1, -1).map((t) => Number(t.label));
		expect(days.length).toBeGreaterThanOrEqual(5);
		expect(days).toEqual([...days].sort((x, y) => x - y));
		expect(days.every((d) => d >= 11 && d <= 18)).toBe(true);
		expect(ticks.at(-1)).toMatchObject({ left: 100, label: "now", edge: true });
	});

	it("marks 24 h every six hours by the clock", () => {
		const ticks = bandLayout(recoveryWindow(), "day", PG_NOW).ticks;
		expect(ticks.slice(1, -1).every((t) => /^\d{1,2}:00$/.test(t.label))).toBe(
			true,
		);
		expect(ticks.length).toBeGreaterThanOrEqual(4);
		expect(ticks.length).toBeLessThanOrEqual(6);
	});

	it("keeps at most eight labels on All, however long the window", () => {
		expect(labels("all", 3).length).toBeLessThanOrEqual(8);
		expect(labels("all", 60).length).toBeLessThanOrEqual(8);
		expect(labels("all", 60).at(-1)).toBe("now");
	});
});
