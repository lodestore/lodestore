import { CircleX, Database, History, TriangleAlert } from "lucide-react";
import { useId, useState } from "react";
import { useRecoveryWindow } from "@/api/gen/endpoints";
import type {
	HostDetail,
	RecoveryWindowDto,
	SourceGroup,
} from "@/api/gen/model";
import { Fact } from "@/components/fact";
import { RelativeTime } from "@/components/relative-time";
import { Rich } from "@/components/rich-text";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { copy } from "@/copy";
import { formatMoment } from "@/lib/format";
import { onPath, timelineSwitches } from "@/lib/pitr";
import { cn } from "@/lib/utils";

const text = copy.sources.host.pg;
const REFRESH_MS = 60_000;

const MAX_GAPS = 3;

export function clusterFacts(window: RecoveryWindowDto) {
	const { intervals, gaps } = onPath(window);
	const starts = intervals.map((i) => Date.parse(i.start_time));
	const ends = intervals.map((i) => Date.parse(i.end_time));
	const found =
		window.timelines.length > 1
			? timelineSwitches(window).find((s) => s.tli === window.timeline)
			: undefined;
	return {
		from: starts.length > 0 ? Math.min(...starts) : undefined,
		to: ends.length > 0 ? Math.max(...ends) : undefined,
		gaps: gaps.length,
		timeline: found && { tli: found.tli, since: found.time },
		bases: window.bases.filter((b) => b.state === "restorable").length,
	};
}

function Facts({ window }: { window: RecoveryWindowDto }) {
	const facts = clusterFacts(window);
	return (
		<dl className="flex flex-col gap-4 @min-[680px]:flex-row @min-[680px]:flex-wrap @min-[680px]:gap-6">
			<Fact label={text.from}>
				{facts.from == null ? copy.common.dash : formatMoment(facts.from)}
			</Fact>
			<Fact label={text.to}>
				{facts.to == null ? (
					copy.common.dash
				) : (
					<RelativeTime value={new Date(facts.to)} />
				)}
			</Fact>
			<Fact label={text.gaps}>
				<span className={cn(facts.gaps > 0 && "text-destructive")}>
					{facts.gaps}
				</span>
			</Fact>
			{facts.timeline && (
				<Fact label={text.timeline}>
					{text.timelineValue(
						facts.timeline.tli,
						facts.timeline.since == null
							? undefined
							: formatMoment(facts.timeline.since),
					)}
				</Fact>
			)}
			<Fact label={text.bases}>{facts.bases}</Fact>
		</dl>
	);
}

function Forked({ window }: { window: RecoveryWindowDto }) {
	return (
		<Alert role="status">
			<TriangleAlert aria-hidden className="text-warning" />
			<AlertTitle>{text.forked.title}</AlertTitle>
			<AlertDescription>
				{text.forked.body(window.leaves, window.timeline)}
			</AlertDescription>
		</Alert>
	);
}

function Gaps({ window }: { window: RecoveryWindowDto }) {
	const [all, setAll] = useState(false);
	const gaps = [...onPath(window).gaps].sort(
		(a, b) => Date.parse(b.from_time) - Date.parse(a.from_time),
	);
	const shown = all ? gaps : gaps.slice(0, MAX_GAPS);
	const reason = {
		missing_segment: text.gap.missing,
		conflict: text.gap.conflict,
		timeline_mismatch: text.gap.mismatch,
	} as const;
	return (
		<>
			{shown.map((gap) => (
				<Alert
					key={`${gap.tli}-${gap.name}-${gap.from_time}`}
					variant="destructive"
				>
					<CircleX aria-hidden />
					<AlertTitle>
						{text.gap.title(
							formatMoment(Date.parse(gap.from_time)),
							formatMoment(Date.parse(gap.to_time)),
						)}
					</AlertTitle>
					<AlertDescription>
						<Rich
							parts={(
								reason[gap.reason as keyof typeof reason] ?? text.gap.missing
							)(gap.name)}
						/>
					</AlertDescription>
				</Alert>
			))}
			{!all && gaps.length > MAX_GAPS && (
				<Button
					type="button"
					variant="outline"
					size="sm"
					className="self-start"
					onClick={() => setAll(true)}
				>
					{text.gap.more(gaps.length - MAX_GAPS)}
				</Button>
			)}
		</>
	);
}

function Loading() {
	return (
		<div aria-hidden className="flex flex-col gap-4">
			<div className="flex flex-wrap gap-6">
				{Array.from({ length: 4 }, (_, i) => (
					<Skeleton key={i} className="h-10 w-28" />
				))}
			</div>
			<Skeleton className="h-8 w-full" />
		</div>
	);
}

export function PgClusterSection({
	host,
	group,
	onRestoreToMoment,
}: {
	host: HostDetail;
	group: SourceGroup;
	onRestoreToMoment?: () => void;
}) {
	const titleId = useId();
	const query = useRecoveryWindow(host.id, group.server_id ?? "", {
		query: {
			enabled: Boolean(group.server_id),
			refetchInterval: REFRESH_MS,
			refetchIntervalInBackground: false,
		},
	});
	const window = query.data;
	const version = group.version?.replace(/\s*\(.*$/, "") || undefined;

	return (
		<section
			aria-labelledby={titleId}
			className="@container flex flex-col gap-4 rounded-lg border bg-card p-4"
		>
			<div className="flex flex-wrap items-center justify-between gap-4">
				<div className="flex flex-col">
					<h2
						id={titleId}
						className="flex items-center gap-2 text-base font-semibold"
					>
						<Database aria-hidden className="size-4 text-muted-foreground" />
						{text.section(group.port, version)}
					</h2>
					<p className="text-sm text-muted-foreground">
						{text.wholeCluster(group.physical_policies.join(", "))}
					</p>
				</div>
				{onRestoreToMoment && (
					<Button
						size="lg"
						disabled={window == null || window.intervals.length === 0}
						onClick={onRestoreToMoment}
					>
						<History aria-hidden />
						{text.restoreToMoment}
					</Button>
				)}
			</div>
			{window !== undefined ? (
				<>
					<Facts window={window} />
					{window.ambiguous_timeline && <Forked window={window} />}
					<Gaps window={window} />
				</>
			) : query.isError ? (
				<Alert variant="destructive" role="alert">
					<AlertDescription className="flex items-center justify-between gap-4">
						{text.loadFailed}
						<Button
							type="button"
							variant="outline"
							size="sm"
							onClick={() => query.refetch()}
						>
							{text.retry}
						</Button>
					</AlertDescription>
				</Alert>
			) : (
				<Loading />
			)}
		</section>
	);
}
