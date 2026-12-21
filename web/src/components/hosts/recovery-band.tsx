import type { RecoveryWindowDto } from "@/api/gen/model";
import { copy } from "@/copy";
import { formatClock, formatMoment, formatMonthDay } from "@/lib/format";
import { gapRanges, isLive, mergedIntervals } from "@/lib/pitr";
import { cn } from "@/lib/utils";

const text = copy.sources.host.pg;

const DAY_MS = 86_400_000;
const HOURS_STEP = 6;
const MAX_INTERIOR = 6;

export type Scale = "day" | "week" | "all";

export type Tick = { left: number; label: string; edge: boolean };

export type BandLayout = {
	domain: [number, number];
	ranges: {
		kind: "restorable" | "gap";
		from: number;
		left: number;
		width: number;
	}[];
	bases: number[];
	switches: number[];
	ticks: Tick[];
	label: string;
};

type Span = {
	kind: "restorable" | "gap";
	from: number;
	to: number;
	open?: boolean;
};

function domainOf(window: RecoveryWindowDto, scale: Scale, now: number) {
	if (scale === "day") return [now - DAY_MS, now] as [number, number];
	if (scale === "week") return [now - 7 * DAY_MS, now] as [number, number];
	const first = mergedIntervals(window)[0]?.from;
	return [first ?? now - 7 * DAY_MS, now] as [number, number];
}

/** Below a week of history the whole window is shown, not the last seven days. */
export function defaultScale(window: RecoveryWindowDto, now: number): Scale {
	const first = mergedIntervals(window)[0]?.from;
	return first != null && now - first >= 7 * DAY_MS ? "week" : "all";
}

const nextHours = (ms: number) => {
	const d = new Date(ms);
	d.setMinutes(0, 0, 0);
	d.setHours(d.getHours() + HOURS_STEP - (d.getHours() % HOURS_STEP));
	return d.getTime();
};

const nextDays = (ms: number, step: number, first: boolean) => {
	const d = new Date(ms);
	if (first) d.setHours(0, 0, 0, 0);
	d.setDate(d.getDate() + (first ? 1 : step));
	return d.getTime();
};

function ticksOf(start: number, end: number, scale: Scale): Tick[] {
	const span = end - start;
	const hourly = scale === "day" || (scale === "all" && span < 2 * DAY_MS);
	const step = scale === "all" ? Math.ceil(span / DAY_MS / MAX_INTERIOR) : 1;
	const left = (ms: number) => ((ms - start) / span) * 100;
	const ticks: Tick[] = [
		{
			left: 0,
			label: hourly ? formatClock(start) : formatMonthDay(start),
			edge: true,
		},
	];
	let previous = start;
	for (
		let ms = hourly ? nextHours(start) : nextDays(start, step, true);
		ms < end;
		ms = hourly ? nextHours(ms) : nextDays(ms, step, false)
	) {
		if (left(ms) < 8 || left(ms) > 92) continue;
		const sameMonth = new Date(ms).getMonth() === new Date(previous).getMonth();
		ticks.push({
			left: left(ms),
			label: hourly
				? formatClock(ms)
				: sameMonth
					? String(new Date(ms).getDate())
					: formatMonthDay(ms),
			edge: false,
		});
		previous = ms;
	}
	ticks.push({ left: 100, label: text.axisNow, edge: true });
	return ticks;
}

/**
 * Ranges, bases and switch marks all come from the shared lib/pitr helpers:
 * `mergedIntervals` carries the timeline switches (`timelineSwitches`) of each
 * range, so the band never places a switch where the Timeline fact would not.
 */
export function bandLayout(
	window: RecoveryWindowDto,
	scale: Scale,
	now: number,
): BandLayout {
	const [start, end] = domainOf(window, scale, now);
	const span = end - start;
	const percent = (ms: number) =>
		(Math.min(Math.max(ms, start), end) - start) / span;
	const merged = mergedIntervals(window);
	const spans: Span[] = [
		...merged.map((m) => ({ kind: "restorable" as const, ...m })),
		...gapRanges(window).map(({ from, to }) => ({
			kind: "gap" as const,
			from,
			to: to ?? now,
			open: to === undefined,
		})),
	]
		.filter((s) => s.to > start && s.from < end)
		.sort((a, b) => a.from - b.from);
	const inside = (ms: number) => ms >= start && ms <= end;
	const parts = spans.map((s) => {
		const from = formatMoment(Math.max(s.from, start));
		return s.kind === "gap"
			? text.bandGap(
					from,
					s.open ? text.axisNow : formatMoment(Math.min(s.to, end)),
				)
			: text.bandRestorable(
					from,
					isLive(Math.min(s.to, end), now)
						? text.axisNow
						: formatMoment(Math.min(s.to, end)),
				);
	});
	return {
		domain: [start, end],
		ranges: spans.map((s) => ({
			kind: s.kind,
			from: s.from,
			left: percent(s.from) * 100,
			width: (percent(s.to) - percent(s.from)) * 100,
		})),
		bases: window.bases
			.filter((b) => b.state === "restorable")
			.map((b) => Date.parse(b.time))
			.filter(inside)
			.map((ms) => percent(ms) * 100),
		switches: merged
			.flatMap((m) => m.switches)
			.filter(inside)
			.map((ms) => percent(ms) * 100),
		ticks: ticksOf(start, end, scale),
		label: parts.length > 0 ? text.bandLabel(parts) : text.bandEmpty,
	};
}

const hatch =
	"bg-[repeating-linear-gradient(135deg,color-mix(in_srgb,var(--destructive)_55%,transparent)_0_2px,transparent_2px_6px)]";

export function RecoveryBand({ layout }: { layout: BandLayout }) {
	return (
		<div className="flex flex-col gap-1">
			<div
				role="img"
				aria-label={layout.label}
				className="relative h-8 overflow-hidden rounded-lg bg-muted"
			>
				{layout.ranges.map((r) => (
					<div
						key={`${r.kind}-${r.from}`}
						className={
							r.kind === "gap"
								? `absolute inset-y-0 border-x-2 border-destructive ${hatch}`
								: "absolute inset-y-0 bg-[color-mix(in_srgb,var(--success)_28%,var(--card))]"
						}
						style={{ left: `${r.left}%`, width: `${r.width}%` }}
					/>
				))}
				{layout.bases.map((left) => (
					<div
						key={`base-${left}`}
						className="absolute inset-y-1.5 -ml-px w-0.5 rounded-xs bg-foreground/55"
						style={{ left: `${left}%` }}
					/>
				))}
				{layout.switches.map((left) => (
					<div
						key={`switch-${left}`}
						className="absolute inset-y-0 w-0 border-l-2 border-dashed border-primary-strong"
						style={{ left: `${left}%` }}
					/>
				))}
			</div>
			<div className="relative h-5 text-sm text-muted-foreground tabular-nums">
				{layout.ticks.map((tick) => (
					<span
						key={tick.left}
						className={cn(
							"absolute whitespace-nowrap",
							tick.left === 100 && "-translate-x-full",
							tick.left > 0 && tick.left < 100 && "-translate-x-1/2",
							!tick.edge && "hidden @min-[680px]:block",
						)}
						style={{ left: `${tick.left}%` }}
					>
						{tick.label}
					</span>
				))}
			</div>
		</div>
	);
}

export function BandLegend() {
	const item = "flex items-center gap-2";
	return (
		<ul className="flex flex-wrap gap-4 text-sm text-muted-foreground">
			<li className={item}>
				<span
					aria-hidden
					className="h-3 w-4 rounded-sm bg-[color-mix(in_srgb,var(--success)_28%,var(--card))]"
				/>
				{text.legend.restorable}
			</li>
			<li className={item}>
				<span
					aria-hidden
					className={`h-3 w-4 rounded-sm border border-destructive ${hatch}`}
				/>
				{text.legend.gap}
			</li>
			<li className={item}>
				<span aria-hidden className="h-3 w-0.5 bg-foreground/55" />
				{text.legend.base}
			</li>
			<li className={item}>
				<span
					aria-hidden
					className="h-3 w-0 border-l-2 border-dashed border-primary-strong"
				/>
				{text.legend.timeline}
			</li>
		</ul>
	);
}
