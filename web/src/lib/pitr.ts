import type {
	BaseDto,
	GapDto,
	IntervalDto,
	RecoveryWindowDto,
} from "@/api/gen/model";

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

/**
 * What belongs to the timeline the window is on. The server gives each leaf of a
 * fork its whole path under the number of the leaf, so an ancestor that is a
 * leaf too repeats what the window's own timeline already has.
 */
export function onPath(window: RecoveryWindowDto): {
	intervals: IntervalDto[];
	gaps: GapDto[];
} {
	if (!window.ambiguous_timeline) {
		return { intervals: window.intervals, gaps: window.gaps };
	}
	return {
		intervals: window.intervals.filter((i) => i.tli === window.timeline),
		gaps: window.gaps.filter((g) => g.tli === window.timeline),
	};
}

export type GapRange = { gap: GapDto; from: number; to?: number };

/**
 * The server's `to_time` is the first segment after the hole, but restoring
 * works again only from the next base backup: a gap ends where the next
 * interval on the path starts, by LSN, and is open while there is none.
 */
export function gapRanges(window: RecoveryWindowDto): GapRange[] {
	const { intervals, gaps } = onPath(window);
	return gaps.map((gap) => {
		const from = Date.parse(gap.from_time);
		const before = lsnValue(gap.before_lsn);
		const starts = intervals
			.filter((i) => lsnValue(i.start_lsn) >= before)
			.map((i) => Date.parse(i.start_time));
		const to =
			starts.length > 0 ? Math.max(from, Math.min(...starts)) : undefined;
		return { gap, from, to };
	});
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

/** The offsets in use somewhere on Earth, summer time included, west to east. */
export const OFFSETS = [
	"-12:00",
	"-11:00",
	"-10:00",
	"-09:30",
	"-09:00",
	"-08:00",
	"-07:00",
	"-06:00",
	"-05:00",
	"-04:00",
	"-03:30",
	"-03:00",
	"-02:30",
	"-02:00",
	"-01:00",
	"+00:00",
	"+01:00",
	"+02:00",
	"+03:00",
	"+03:30",
	"+04:00",
	"+04:30",
	"+05:00",
	"+05:30",
	"+05:45",
	"+06:00",
	"+06:30",
	"+07:00",
	"+08:00",
	"+08:45",
	"+09:00",
	"+09:30",
	"+10:00",
	"+10:30",
	"+11:00",
	"+12:00",
	"+12:45",
	"+13:00",
	"+13:45",
	"+14:00",
];

/** `+02:00`, the offset of the browser's zone at that instant. */
export function browserOffset(at: Date): string {
	const east = -at.getTimezoneOffset();
	const two = (n: number) => String(n).padStart(2, "0");
	const size = Math.abs(east);
	return `${east < 0 ? "-" : "+"}${two(Math.floor(size / 60))}:${two(size % 60)}`;
}

/** The values of a date and a time input with an offset, as the API takes a moment. */
export function toRfc3339(
	date: string,
	time: string,
	offset: string,
): string | undefined {
	const wall = `${date}T${time.length === 5 ? `${time}:00` : time}`;
	if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d$/.test(wall)) return undefined;
	const read = new Date(`${wall}Z`);
	// A day or an hour out of range fails to parse or rolls over.
	if (Number.isNaN(read.getTime()) || !read.toISOString().startsWith(wall)) {
		return undefined;
	}
	return `${wall}${offset}`;
}

/** The interval of the window's timeline that reaches furthest. */
export function lastInterval(
	window: RecoveryWindowDto,
): IntervalDto | undefined {
	return onPath(window)
		.intervals.slice()
		.sort((a, b) => Date.parse(b.end_time) - Date.parse(a.end_time))[0];
}

export type Range =
	| { kind: "ok"; from: number; to: number; live: boolean }
	| { kind: "gap"; from: number; to?: number; gap: GapDto };

/** The ranges and gaps of the window's timeline, newest first. */
export function ranges(window: RecoveryWindowDto, now: number): Range[] {
	const ok: Range[] = mergedIntervals(window).map(({ from, to }) => ({
		kind: "ok",
		from,
		to,
		live: isLive(to, now),
	}));
	const holes: Range[] = gapRanges(window).map((r) => ({ kind: "gap", ...r }));
	return [...ok, ...holes].sort((a, b) => b.from - a.from);
}

export type Place =
	| { kind: "inside"; range: Range }
	| { kind: "gap"; range: Range; before: number; after?: number }
	| { kind: "outside"; from: number; to: number }
	| { kind: "empty" };

/** A stop time is cut to the second: a range is reachable from one second in. */
const FIRST_SECOND = 1000;

export function locate(
	window: RecoveryWindowDto,
	ms: number,
	now: number,
): Place {
	const all = ranges(window, now);
	const ok = all.filter((r) => r.kind === "ok");
	if (ok.length === 0) return { kind: "empty" };
	// The oldest first: WAL between two holes has no base backup of its own.
	const hole = all
		.filter((r) => r.kind === "gap")
		.reverse()
		.find(
			(r) =>
				ms > r.from && ms < (r.to ?? Number.POSITIVE_INFINITY) + FIRST_SECOND,
		);
	if (hole) {
		return { kind: "gap", range: hole, before: hole.from, after: hole.to };
	}
	const range = ok.find((r) => ms >= r.from + FIRST_SECOND && ms <= r.to);
	return range
		? { kind: "inside", range }
		: { kind: "outside", from: ok[ok.length - 1].from, to: ok[0].to };
}

/** The base backup a restore to `ms` starts from, as far as the window tells. */
export function baseFor(
	window: RecoveryWindowDto,
	ms: number,
): BaseDto | undefined {
	const path = pathOf(window);
	// Where the path leaves each parent: a later base of the parent is off it.
	const left = new Map(
		window.timelines.flatMap((t) =>
			path.has(t.tli) && t.parent != null && t.switch_lsn != null
				? [[t.parent, lsnValue(t.switch_lsn)] as const]
				: [],
		),
	);
	return window.bases
		.filter((b) => {
			if (b.state !== "restorable" || Date.parse(b.time) > ms) return false;
			if (b.timeline == null) return true;
			const fork = left.get(b.timeline);
			return (
				path.has(b.timeline) &&
				(fork === undefined || lsnValue(b.start_lsn) < fork)
			);
		})
		.sort((a, b) => Date.parse(b.time) - Date.parse(a.time))[0];
}

/** The hole a restore to the latest position stops before, with WAL behind it. */
export function latestGap(window: RecoveryWindowDto): GapRange | undefined {
	return gapRanges(window)
		.filter((r) => r.to === undefined)
		.sort((a, b) => a.from - b.from)[0];
}

/** A position as PostgreSQL writes it. */
export const isLsn = (value: string) =>
	/^[0-9A-Fa-f]{1,8}\/[0-9A-Fa-f]{1,8}$/.test(value);

/** Whether the window's timeline promises to reach the position. */
export function locateLsn(
	window: RecoveryWindowDto,
	lsn: string,
): "inside" | "gap" | "outside" {
	const at = lsnValue(lsn);
	const { intervals, gaps } = onPath(window);
	if (
		intervals.some(
			(i) => lsnValue(i.start_lsn) <= at && at <= lsnValue(i.max_target_lsn),
		)
	) {
		return "inside";
	}
	// A hole lasts until the next interval starts, as in `gapRanges`.
	const held = gaps.some(
		(gap) =>
			at >= lsnValue(gap.after_lsn) &&
			!intervals.some((i) => {
				const start = lsnValue(i.start_lsn);
				return start >= lsnValue(gap.before_lsn) && start <= at;
			}),
	);
	return held ? "gap" : "outside";
}
