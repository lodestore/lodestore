import type { RecoveryWindowDto } from "@/api/gen/model";
import { copy } from "@/copy";
import { formatMoment } from "@/lib/format";
import { isLive, mergedIntervals, onPath } from "@/lib/pitr";

const text = copy.sources.host.pg;

const DAY_MS = 86_400_000;

export type Scale = "day" | "week" | "all";

export type Tick = { left: number; label: string; edge: boolean };

export type BandLayout = {
	domain: [number, number];
	ranges: { kind: "restorable" | "gap"; left: number; width: number }[];
	bases: number[];
	switches: number[];
	ticks: Tick[];
	label: string;
};

type Span = { kind: "restorable" | "gap"; from: number; to: number };

function domainOf(window: RecoveryWindowDto, scale: Scale, now: number) {
	if (scale === "day") return [now - DAY_MS, now] as [number, number];
	if (scale === "week") return [now - 7 * DAY_MS, now] as [number, number];
	const first = mergedIntervals(window)[0]?.from;
	return [first ?? now - 7 * DAY_MS, now] as [number, number];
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
		...onPath(window).gaps.map((g) => ({
			kind: "gap" as const,
			from: Date.parse(g.from_time),
			to: Date.parse(g.to_time),
		})),
	]
		.filter((s) => s.to > start && s.from < end)
		.sort((a, b) => a.from - b.from);
	const inside = (ms: number) => ms >= start && ms <= end;
	const parts = spans.map((s) => {
		const from = formatMoment(Math.max(s.from, start));
		return s.kind === "gap"
			? text.bandGap(from, formatMoment(Math.min(s.to, end)))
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
		ticks: [],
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
						key={`${r.kind}-${r.left}`}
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
		</div>
	);
}
