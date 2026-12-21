import type { GapDto, IntervalDto, RecoveryWindowDto } from "@/api/gen/model";

export const lsnValue = (lsn: string): bigint => {
	const [high, low] = lsn.split("/");
	return (BigInt(`0x${high}`) << 32n) + BigInt(`0x${low}`);
};

export type TimelineSwitch = {
	tli: number;
	parent: number;
	lsn: string;
	time?: number;
};

/**
 * The time is the close time of a WAL segment next to the switch point, never
 * the time of a base backup: the last segment of the parent before the switch,
 * else the first segment of the new timeline. Absent when the switch is in a gap.
 */
export function timelineSwitches(window: RecoveryWindowDto): TimelineSwitch[] {
	const size = BigInt(window.seg_size);
	return window.timelines.flatMap((t) => {
		if (t.parent == null || t.switch_lsn == null) return [];
		const parent = t.parent;
		const lsn = t.switch_lsn;
		const switchAt = lsnValue(lsn);
		const segmentStart = size > 0n ? switchAt - (switchAt % size) : undefined;
		const reaches = (value: string) =>
			segmentStart !== undefined &&
			lsnValue(value) >= segmentStart &&
			lsnValue(value) <= switchAt;
		const before = window.intervals.find(
			(i) => i.tli === parent && reaches(i.end_lsn),
		);
		const after = window.intervals.find(
			(i) => i.tli === t.tli && reaches(i.start_lsn),
		);
		const time = before
			? Date.parse(before.end_time)
			: after
				? Date.parse(after.start_time)
				: undefined;
		return [{ tli: t.tli, parent, lsn, time }];
	});
}

function pathOf(window: RecoveryWindowDto): Set<number> {
	const path = new Set<number>();
	let tli = window.timeline;
	while (tli != null && !path.has(tli)) {
		path.add(tli);
		tli = window.timelines.find((t) => t.tli === tli)?.parent;
	}
	return path;
}

/** The timeline the window is on and its ancestors; a fork's other leaf is dropped. */
export function onPath(window: RecoveryWindowDto): {
	intervals: IntervalDto[];
	gaps: GapDto[];
} {
	if (!window.ambiguous_timeline) {
		return { intervals: window.intervals, gaps: window.gaps };
	}
	const path = pathOf(window);
	return {
		intervals: window.intervals.filter((i) => path.has(i.tli)),
		gaps: window.gaps.filter((g) => path.has(g.tli)),
	};
}

export type MergedInterval = { from: number; to: number; switches: number[] };

/** Adjacent intervals of different timelines read as one range; oldest first. */
export function mergedIntervals(window: RecoveryWindowDto): MergedInterval[] {
	const path = pathOf(window);
	const switches = timelineSwitches(window).flatMap((s) =>
		s.time == null || (window.ambiguous_timeline && !path.has(s.tli))
			? []
			: [s.time],
	);
	const sorted = onPath(window)
		.intervals.map((i) => ({
			from: Date.parse(i.start_time),
			to: Date.parse(i.end_time),
		}))
		.sort((a, b) => a.from - b.from);
	const merged: { from: number; to: number }[] = [];
	for (const range of sorted) {
		const last = merged[merged.length - 1];
		if (last && range.from <= last.to) last.to = Math.max(last.to, range.to);
		else merged.push({ ...range });
	}
	return merged.map((range) => ({
		...range,
		switches: switches.filter((t) => t >= range.from && t <= range.to),
	}));
}

/** The end of a range is labelled "now" when it is this close to it. */
export const isLive = (to: number, now: number) => to >= now - 5 * 60_000;
