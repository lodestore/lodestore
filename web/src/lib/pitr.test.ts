import { describe, expect, it } from "vitest";
import {
	baseFor,
	browserOffset,
	gapRanges,
	isLive,
	isLsn,
	latestGap,
	locate,
	locateLsn,
	lsnValue,
	mergedIntervals,
	OFFSETS,
	onPath,
	ranges,
	timelineSwitches,
	toRfc3339,
} from "@/lib/pitr";
import {
	at,
	gap,
	interval,
	MISSING_SEGMENT,
	PG_NOW,
	recoveryWindow,
	recoveryWindowAbandonedParent,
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
		expect(path.intervals.map((i) => i.tli)).toEqual([2, 2]);
		expect(path.gaps.map((g) => g.tli)).toEqual([2]);
	});

	it("drops a parent that is the other leaf", () => {
		const path = onPath(recoveryWindowAbandonedParent());
		expect(path.intervals.map((i) => i.tli)).toEqual([2, 2]);
		expect(path.gaps.map((g) => g.tli)).toEqual([2]);
	});

	it("has nothing without a timeline when the window is ambiguous", () => {
		const path = onPath({ ...recoveryWindowForked(), timeline: null });
		expect(path).toEqual({ intervals: [], gaps: [] });
	});
});

describe("gapRanges", () => {
	const ends = (window: Parameters<typeof gapRanges>[0]) =>
		gapRanges(window).map((r) => r.to);

	it("ends each gap of the stand window at the next restorable interval", () => {
		const stand = (time: string) => Date.parse(`2026-12-21T${time}Z`);
		const range = (from: string, to: string, start: string, end: string) =>
			interval({
				from: stand(from),
				to: stand(to),
				start_lsn: start,
				end_lsn: end,
			});
		const window = recoveryWindow({
			timeline: 1,
			timelines: [{ tli: 1, parent: null, switch_lsn: null, usable: true }],
			intervals: [
				range("20:17:38", "20:18:56.837", "0/4000100", "0/A000000"),
				range("20:19:35", "20:27:39.039", "0/11000100", "0/6B000000"),
				range("20:31:15", "20:48:19.265", "0/7E000100", "1/1F000000"),
			],
			gaps: [
				gap({
					from: stand("20:18:56.837"),
					to: stand("20:19:01.267"),
					after_lsn: "0/A000000",
					before_lsn: "0/D000000",
				}),
				gap({
					from: stand("20:27:39.039"),
					to: stand("20:29:11.868"),
					after_lsn: "0/6B000000",
					before_lsn: "0/73000000",
				}),
			],
		});
		expect(ends(window)).toEqual([stand("20:19:35"), stand("20:31:15")]);
	});

	it("crosses a timeline switch to the interval of the child", () => {
		expect(ends(recoveryWindowSwitchInGap())).toEqual([
			at(15, 1),
			at(16, 10, 5),
		]);
	});

	it("leaves the other leaf of a fork out", () => {
		const forked = recoveryWindowForked();
		expect(ends(forked)).toEqual([at(15, 1)]);
		const [first, , ...others] = forked.intervals;
		expect(ends({ ...forked, intervals: [first, ...others] })).toEqual([
			undefined,
		]);
	});

	it("does not end a gap at an interval of the abandoned parent", () => {
		expect(ends(recoveryWindowAbandonedParent())).toEqual([at(17, 1)]);
	});

	it("stays open without an interval after the gap", () => {
		const window = recoveryWindow({
			intervals: recoveryWindow().intervals.slice(0, 1),
		});
		expect(gapRanges(window)).toEqual([
			{ gap: window.gaps[0], from: at(14, 9, 12), to: undefined },
		]);
	});

	it("gives two gaps before one interval the same end", () => {
		const window = recoveryWindow({
			gaps: [
				gap({ from: at(12, 1), to: at(12, 2) }),
				gap({ from: at(13, 1), to: at(13, 2) }),
			],
		});
		expect(ends(window)).toEqual([at(15, 1), at(15, 1)]);
	});

	it("never ends before it starts", () => {
		const window = recoveryWindow({
			gaps: [gap({ from: at(15, 2), to: at(15, 3) })],
		});
		expect(ends(window)).toEqual([at(15, 2)]);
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

describe("toRfc3339", () => {
	it("joins the three fields with an explicit offset", () => {
		expect(toRfc3339("2026-12-18", "11:39:00", "+02:00")).toBe(
			"2026-12-18T11:39:00+02:00",
		);
		// A browser leaves out seconds that are zero.
		expect(toRfc3339("2026-12-18", "11:39", "-03:30")).toBe(
			"2026-12-18T11:39:00-03:30",
		);
	});

	it("is undefined for an incomplete or impossible moment", () => {
		expect(toRfc3339("", "11:39:00", "+02:00")).toBeUndefined();
		expect(toRfc3339("2026-12-18", "", "+02:00")).toBeUndefined();
		expect(toRfc3339("2026-02-30", "11:39:00", "+02:00")).toBeUndefined();
		expect(toRfc3339("2026-12-18", "25:00:00", "+02:00")).toBeUndefined();
	});
});

describe("zone offsets", () => {
	it.each([new Date(2026, 0, 15, 12), new Date(2026, 6, 15, 12)])(
		"writes the offset of the browser at %s",
		(date) => {
			const minutes = -date.getTimezoneOffset();
			const offset = browserOffset(date);
			expect(offset).toMatch(/^[+-]\d\d:\d\d$/);
			const sign = offset.startsWith("-") ? -1 : 1;
			const [hours, rest] = offset.slice(1).split(":").map(Number);
			expect(sign * (hours * 60 + rest) + 0).toBe(minutes + 0);
		},
	);

	it("lists the offsets in use, west to east", () => {
		expect(OFFSETS).toEqual(
			expect.arrayContaining(["+00:00", "+05:45", "-09:30", "+14:00"]),
		);
		const value = (o: string) =>
			Number(`${o[0]}1`) * (Number(o.slice(1, 3)) * 60 + Number(o.slice(4)));
		expect([...OFFSETS].sort((a, b) => value(a) - value(b))).toEqual(OFFSETS);
	});
});

describe("ranges", () => {
	it("lists restorable ranges and gaps, newest first", () => {
		expect(ranges(recoveryWindow(), PG_NOW)).toMatchObject([
			{ kind: "ok", from: at(15, 1), to: PG_NOW - 40_000, live: true },
			{ kind: "gap", from: at(14, 9, 12), to: at(15, 1) },
			{ kind: "ok", from: at(11, 1), to: at(14, 9, 12), live: false },
		]);
	});
});

describe("locate", () => {
	const place = (ms: number, window = recoveryWindow()) =>
		locate(window, ms, PG_NOW);

	it("names the range a moment is in", () => {
		expect(place(at(18, 9, 39))).toMatchObject({
			kind: "inside",
			range: { from: at(15, 1) },
		});
	});

	it("names both sides of a gap", () => {
		expect(place(at(14, 15, 30))).toMatchObject({
			kind: "gap",
			before: at(14, 9, 12),
			after: at(15, 1),
		});
	});

	it("starts a range one second in", () => {
		expect(place(at(11, 1))).toMatchObject({ kind: "outside" });
		expect(place(at(11, 1) + 1000)).toMatchObject({ kind: "inside" });
		// The first moment after a gap still belongs to the gap.
		expect(place(at(15, 1))).toMatchObject({ kind: "gap" });
		expect(place(at(15, 1) + 1000)).toMatchObject({ kind: "inside" });
	});

	it("is outside before the window and after it", () => {
		const bounds = { from: at(11, 1), to: PG_NOW - 40_000 };
		expect(place(at(10))).toEqual({ kind: "outside", ...bounds });
		expect(place(PG_NOW)).toEqual({ kind: "outside", ...bounds });
	});

	it("has no far side in a gap nothing closes", () => {
		const open = recoveryWindow({
			intervals: recoveryWindow().intervals.slice(0, 1),
		});
		expect(place(at(18), open)).toMatchObject({
			kind: "gap",
			before: at(14, 9, 12),
			after: undefined,
		});
	});

	it("reads two holes without a base backup between them as one", () => {
		const twice = recoveryWindow({
			gaps: [
				gap({ from: at(14, 9, 12), to: at(14, 10) }),
				gap({
					from: at(14, 20),
					to: at(14, 21),
					name: "0000000100000003000000A9",
					before_lsn: "3/AA000000",
				}),
			],
		});
		expect(place(at(14, 22), twice)).toMatchObject({
			before: at(14, 9, 12),
			after: at(15, 1),
		});
	});

	it("is empty without intervals", () => {
		expect(place(at(18), recoveryWindow({ intervals: [] }))).toEqual({
			kind: "empty",
		});
	});
});

describe("baseFor", () => {
	it("takes the newest restorable base backup before the moment", () => {
		expect(baseFor(recoveryWindow(), at(18, 9, 39))).toMatchObject({
			time: new Date(at(18, 1)).toISOString(),
			state: "restorable",
		});
		expect(baseFor(recoveryWindow(), at(10))).toBeUndefined();
	});

	it("skips a base backup the parent took after the fork", () => {
		const base = (day: number, timeline: number, start_lsn: string) => ({
			snapshot_id: String(day).repeat(32),
			start_lsn,
			state: "restorable",
			time: new Date(at(day)).toISOString(),
			timeline,
		});
		const window = recoveryWindow({
			bases: [base(12, 1, "2/10000028"), base(17, 1, "5/70000028")],
		});
		expect(baseFor(window, at(18))?.start_lsn).toBe("2/10000028");
	});
});

describe("latestGap", () => {
	it("is the first hole no base backup closes", () => {
		expect(latestGap(recoveryWindow())).toBeUndefined();
		const open = recoveryWindow({
			intervals: recoveryWindow().intervals.slice(0, 1),
		});
		expect(latestGap(open)?.gap.name).toBe(MISSING_SEGMENT);
	});
});

describe("a chosen timeline of a fork", () => {
	it("is read by the same helpers", () => {
		const third = { ...recoveryWindowForked(), timeline: 3 };
		expect(ranges(third, PG_NOW).map((r) => r.kind)).toEqual([
			"ok",
			"gap",
			"ok",
			"gap",
			"ok",
		]);
		expect(locate(third, PG_NOW - 60_000, PG_NOW)).toMatchObject({
			kind: "outside",
			to: at(17, 8),
		});
	});
});

describe("isLsn", () => {
	it("takes a position as PostgreSQL writes it", () => {
		expect(["3/A7000028", "0/0", "ffffffff/ffffffff"].filter(isLsn)).toEqual([
			"3/A7000028",
			"0/0",
			"ffffffff/ffffffff",
		]);
		expect(
			["", "zz", "3/", "/3", "3/A7000028 ", "123456789/0", "3/g"].filter(isLsn),
		).toEqual([]);
	});
});

describe("locateLsn", () => {
	const place = (lsn: string) => locateLsn(recoveryWindow(), lsn);

	it("takes a position up to the highest the server promises", () => {
		expect(place("1/10000028")).toBe("inside");
		expect(place("3/A6FFFFA8")).toBe("inside");
		expect(place("3/A6FFFFA9")).toBe("outside");
		expect(place("1/10000027")).toBe("outside");
	});

	it("names a position in a hole until the next interval", () => {
		expect(place("3/A7000000")).toBe("gap");
		expect(place("3/B0000027")).toBe("gap");
		// This interval promises no position: its limit is below its start.
		expect(place("3/B0000028")).toBe("outside");
		expect(place("4/0")).toBe("outside");
	});

	it("has no end to a hole nothing closes", () => {
		const open = recoveryWindow({
			intervals: recoveryWindow().intervals.slice(0, 1),
		});
		expect(locateLsn(open, "9/0")).toBe("gap");
	});
});
