import { Check, CircleX, Database, History, TriangleAlert } from "lucide-react";
import { useId, useState } from "react";
import { useRecoveryWindow } from "@/api/gen/endpoints";
import type {
	ArchiveDto,
	HostDetail,
	RecoveryWindowDto,
	SourceGroup,
} from "@/api/gen/model";
import { CodeBlock } from "@/components/code-block";
import { Fact } from "@/components/fact";
import {
	BandLegend,
	bandLayout,
	defaultScale,
	RecoveryBand,
	type Scale,
} from "@/components/hosts/recovery-band";
import { RunBackupButton } from "@/components/hosts/run-backup-button";
import { formatRelative, RelativeTime } from "@/components/relative-time";
import { Rich } from "@/components/rich-text";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { copy } from "@/copy";
import { formatBytes, formatDuration, formatMoment } from "@/lib/format";
import { gapRanges, onPath, timelineSwitches } from "@/lib/pitr";
import { useCan } from "@/lib/session";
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

function Band({ window, now }: { window: RecoveryWindowDto; now: number }) {
	const [chosen, setChosen] = useState<Scale>();
	const scale = chosen ?? defaultScale(window, now);
	return (
		<div className="flex flex-col gap-2">
			<div className="flex flex-wrap items-center justify-between gap-2">
				<span className="text-sm font-semibold">{text.window}</span>
				<ToggleGroup
					type="single"
					variant="outline"
					size="sm"
					spacing={0}
					aria-label={text.scaleLabel}
					value={scale}
					onValueChange={(next) => next && setChosen(next as Scale)}
				>
					{(["day", "week", "all"] as const).map((value) => (
						<ToggleGroupItem
							key={value}
							value={value}
							className="px-4 font-normal data-[state=on]:bg-primary-subtle data-[state=on]:font-semibold data-[state=on]:text-primary-strong"
						>
							{text.scale[value]}
						</ToggleGroupItem>
					))}
				</ToggleGroup>
			</div>
			<RecoveryBand layout={bandLayout(window, scale, now)} />
			<BandLegend />
		</div>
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
	const gaps = gapRanges(window).sort((a, b) => b.from - a.from);
	const shown = all ? gaps : gaps.slice(0, MAX_GAPS);
	const reason = {
		missing_segment: text.gap.missing,
		conflict: text.gap.conflict,
		timeline_mismatch: text.gap.mismatch,
	} as const;
	return (
		<>
			{shown.map(({ gap, from, to }) => (
				<Alert key={`${gap.tli}-${gap.name}-${gap.from_time}`}>
					<CircleX aria-hidden className="text-destructive" />
					<AlertTitle className="text-destructive">
						{text.gap.title(
							formatMoment(from),
							to === undefined ? text.axisNow : formatMoment(to),
						)}
					</AlertTitle>
					<AlertDescription className="text-foreground">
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

const ageOf = (seconds: number, now: Date) =>
	formatRelative(new Date(now.getTime() - seconds * 1000), now);

const archiveBroken = (archive?: ArchiveDto | null) =>
	archive != null &&
	[archive.mode_ok, archive.command_ok, archive.library_ok].includes(false);

function ArchiveRows({ archive, now }: { archive: ArchiveDto; now: Date }) {
	const a = text.archive;
	const waiting = archive.ready_count > 0;
	return (
		<dl className="grid grid-cols-1 gap-x-4 gap-y-1 text-sm @min-[680px]:grid-cols-[8rem_1fr]">
			<dt className="text-muted-foreground">{a.label}</dt>
			<dd className="mb-2 flex items-start gap-1 @min-[680px]:mb-0">
				<Check aria-hidden className="mt-1 size-4 shrink-0 text-success" />
				<span>
					{archive.last_archived
						? a.ok(formatRelative(new Date(archive.last_archived.time), now))
						: a.noneYet}
					{archive.last_archived && !waiting && ` · ${a.nothingWaiting}`}
					{waiting && (
						<span className="text-warning">
							{" · "}
							{a.waiting(
								archive.ready_count,
								formatDuration((archive.oldest_ready_age_s ?? 0) * 1000),
							)}
						</span>
					)}
				</span>
			</dd>
			<dt className="text-muted-foreground">{a.pgWalLabel}</dt>
			<dd className="mb-2 @min-[680px]:mb-0">
				{a.pgWal(
					formatBytes(archive.pg_wal_bytes),
					archive.pg_wal_free_pct == null
						? null
						: Math.round(archive.pg_wal_free_pct),
				)}
			</dd>
			<dt className="text-muted-foreground">{a.spoolLabel}</dt>
			<dd>
				{a.spool(
					formatBytes(archive.spool_bytes),
					formatBytes(archive.spool_limit_bytes),
				)}
			</dd>
		</dl>
	);
}

function ArchiveBlock({
	archive,
	now,
}: {
	archive?: ArchiveDto | null;
	now: Date;
}) {
	if (archive == null) {
		return (
			<p className="text-sm text-muted-foreground">{text.archive.noReport}</p>
		);
	}
	return (
		<div className="flex flex-col gap-2">
			{archive.unavailable_reason ? (
				<p className="text-sm text-muted-foreground">
					{archive.unavailable_reason}
				</p>
			) : (
				<ArchiveRows archive={archive} now={now} />
			)}
			{archive.facts_age_s > 600 && (
				<p className="text-sm text-warning">
					{text.archive.stale(ageOf(archive.facts_age_s, now))}
				</p>
			)}
			{archive.spool_same_fs && (
				<Alert role="status">
					<TriangleAlert aria-hidden className="text-warning" />
					<AlertTitle>{text.spoolSameFs.title}</AlertTitle>
					<AlertDescription>
						<Rich parts={text.spoolSameFs.body} />
					</AlertDescription>
				</Alert>
			)}
		</div>
	);
}

function NotSetUp({ archive, now }: { archive: ArchiveDto; now: Date }) {
	const n = text.notSetUp;
	return (
		<Alert>
			<CircleX aria-hidden className="text-destructive" />
			<AlertTitle className="text-destructive">{n.title}</AlertTitle>
			<AlertDescription className="flex min-w-0 flex-col gap-2 text-foreground [&_p:not(:last-child)]:mb-0">
				<p>
					<Rich
						parts={n.body(
							archive.restart_needed === true || archive.mode_ok === false,
						)}
					/>
				</p>
				<CodeBlock
					text={archive.alter_system_lines.join("\n")}
					object={n.codeObject}
					wrap={false}
				/>
				<p className="text-muted-foreground">
					{n.reported(ageOf(archive.facts_age_s, now))} {n.neverChanges}
				</p>
			</AlertDescription>
		</Alert>
	);
}

function WindowBody({
	host,
	window,
	now,
}: {
	host: HostDetail;
	window: RecoveryWindowDto;
	now: Date;
}) {
	const can = useCan();
	if (archiveBroken(window.archive) && window.archive) {
		return <NotSetUp archive={window.archive} now={now} />;
	}
	const since = window.last_segment
		? Date.parse(window.last_segment.time)
		: clusterFacts(window).to;
	return (
		<>
			<Facts window={window} />
			<Band window={window} now={now.getTime()} />
			{window.ambiguous_timeline && <Forked window={window} />}
			<Gaps window={window} />
			{onPath(window).intervals.length === 0 && (
				<div className="flex flex-wrap items-center gap-4 text-sm">
					<p>{text.noBase}</p>
					{can("jobs:run") && <RunBackupButton host={host} />}
				</div>
			)}
			<ArchiveBlock archive={window.archive} now={now} />
			{window.pending_verification > 0 && since != null && (
				<p className="text-sm text-muted-foreground">
					{text.pending(window.pending_verification, formatMoment(since))}
				</p>
			)}
			<p className="text-sm text-muted-foreground">{text.timesHint}</p>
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
	onRestoreToMoment?: (button: HTMLButtonElement) => void;
}) {
	const titleId = useId();
	const can = useCan();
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
				{onRestoreToMoment && can("restore:db") && (
					<Button
						size="lg"
						disabled={window == null || onPath(window).intervals.length === 0}
						onClick={(event) => onRestoreToMoment(event.currentTarget)}
					>
						<History aria-hidden />
						{text.restoreToMoment}
					</Button>
				)}
			</div>
			{window !== undefined ? (
				<WindowBody host={host} window={window} now={new Date()} />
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
