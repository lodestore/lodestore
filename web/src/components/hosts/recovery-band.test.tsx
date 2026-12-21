import { describe, expect, it } from "vitest";
import { bandLayout } from "@/components/hosts/recovery-band";
import { formatMoment } from "@/lib/format";
import {
	at,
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
