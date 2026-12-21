import { describe, expect, it } from "vitest";
import {
	isLive,
	lsnValue,
	mergedIntervals,
	onPath,
	timelineSwitches,
} from "@/lib/pitr";
import {
	at,
	interval,
	PG_NOW,
	recoveryWindow,
	recoveryWindowBaseAfterGap,
	recoveryWindowForked,
	recoveryWindowSwitchInGap,
	SWITCH_LSN,
} from "@/test/pg";

describe("lsnValue", () => {
	it("reads the two hexadecimal halves of a position", () => {
		expect(lsnValue("3/A7000028")).toBe((3n << 32n) + 0xa7000028n);
		expect(lsnValue("0/0")).toBe(0n);
	});
});

describe("timelineSwitches", () => {
	it("takes the close time of the last parent segment before the switch", () => {
		expect(timelineSwitches(recoveryWindow())).toEqual([
			{ tli: 2, parent: 1, lsn: SWITCH_LSN, time: at(16, 10, 5) },
		]);
	});

	it("takes the first segment of the new timeline when the parent stops short", () => {
		expect(timelineSwitches(recoveryWindowSwitchInGap())[0].time).toBe(
			at(16, 10, 5),
		);
	});

	it("has no time when the new timeline starts from a later base backup", () => {
		const [found] = timelineSwitches(recoveryWindowBaseAfterGap());
		expect(found.time).toBeUndefined();
		expect(found.lsn).toBe(SWITCH_LSN);
	});

	it("ignores a parent interval that ends after the switch", () => {
		const window = recoveryWindow({
			intervals: [
				interval({ from: at(11, 1), to: at(16, 11), end_lsn: "5/20000B00" }),
				interval({
					tli: 2,
					from: at(17, 1),
					to: PG_NOW - 40_000,
					start_lsn: "5/30000028",
					end_lsn: "6/30000000",
				}),
			],
			gaps: [],
		});
		expect(timelineSwitches(window)[0].time).toBeUndefined();
	});

	it("has no time before a segment size is known", () => {
		expect(
			timelineSwitches(recoveryWindow({ seg_size: 0 }))[0].time,
		).toBeUndefined();
	});
});

describe("onPath", () => {
	it("keeps what the server sent when no timelines fork", () => {
		const window = recoveryWindow();
		expect(onPath(window)).toEqual({
			intervals: window.intervals,
			gaps: window.gaps,
		});
	});

	it("drops the intervals and gaps of the other leaf of a fork", () => {
		const path = onPath(recoveryWindowForked());
		expect(new Set(path.intervals.map((i) => i.tli))).toEqual(new Set([1, 2]));
		expect(path.gaps.map((g) => g.tli)).toEqual([1]);
	});

	it("has nothing without a timeline when the window is ambiguous", () => {
		const path = onPath({ ...recoveryWindowForked(), timeline: null });
		expect(path).toEqual({ intervals: [], gaps: [] });
	});
});

describe("mergedIntervals", () => {
	it("joins the adjacent intervals of two timelines into one range", () => {
		expect(mergedIntervals(recoveryWindow())).toEqual([
			{ from: at(11, 1), to: at(14, 9, 12), switches: [] },
			{
				from: at(15, 1),
				to: PG_NOW - 40_000,
				switches: [at(16, 10, 5)],
			},
		]);
	});

	it("leaves the other leaf of a fork out", () => {
		const ranges = mergedIntervals(recoveryWindowForked());
		expect(ranges).toHaveLength(2);
		expect(ranges[1].to).toBe(PG_NOW - 40_000);
	});
});

describe("isLive", () => {
	it("calls a range that ends within five minutes of now live", () => {
		expect(isLive(PG_NOW - 40_000, PG_NOW)).toBe(true);
		expect(isLive(PG_NOW - 6 * 60_000, PG_NOW)).toBe(false);
	});
});
