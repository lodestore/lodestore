import { Link } from "@tanstack/react-router";
import { ChevronDown, ChevronRight, Layers, TriangleAlert } from "lucide-react";
import { useEffect, useState } from "react";
import { useRetentionPreview } from "@/api/gen/endpoints";
import type {
	Retention,
	RetentionPreview as RetentionPreviewData,
	WalRetentionPreview,
} from "@/api/gen/model";
import { Truncated } from "@/components/hosts/hosts-table";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
	Collapsible,
	CollapsibleContent,
	CollapsibleTrigger,
} from "@/components/ui/collapsible";
import {
	Select,
	SelectContent,
	SelectItem,
	SelectTrigger,
	SelectValue,
} from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import {
	Table,
	TableBody,
	TableCell,
	TableHead,
	TableHeader,
	TableRow,
} from "@/components/ui/table";
import { copy } from "@/copy";
import { formatCount, formatDateTime } from "@/lib/format";
import { hostCount, snapshotCount, sourceCount } from "@/lib/plural";
import {
	type SourceType,
	sourceTypeIcon,
	sourceTypeLabel,
} from "@/lib/source-type";
import { cn } from "@/lib/utils";

const DEBOUNCE_MS = 400;
const HOSTS_SHOWN = 10;
const HEAVY_SHARE = 0.5;
const SOURCES_PER_PAGE = 25;
const CLUSTERS_SHOWN = 10;
/** Reasons that come from the repository, so every cluster of a policy has them. */
const SHARED_UNKNOWN = ["catalog_sync", "manifest_unread", "hidden_snapshots"];
const ALL_HOSTS = "__all__";

export type PreviewState = {
	active: boolean;
	data?: RetentionPreviewData;
	fresh: boolean;
	loading: boolean;
	failed: boolean;
	retry: () => void;
};

export function useRetentionPreviewState({
	name,
	retention,
	timezone,
	enabled,
}: {
	name?: string;
	retention?: Retention;
	timezone: string;
	enabled: boolean;
}): PreviewState {
	const preview = useRetentionPreview();
	const active = enabled && name !== undefined && retention !== undefined;
	const key = JSON.stringify([retention, timezone]);
	const [result, setResult] = useState<{
		key: string;
		data: RetentionPreviewData;
	}>();
	const [failure, setFailure] = useState<{ key: string }>();
	const [attempt, setAttempt] = useState(0);

	useEffect(() => {
		if (!active || name === undefined || retention === undefined) return;
		const timer = setTimeout(() => {
			preview.mutate(
				{ name, data: { retention, timezone } },
				{
					onSuccess: (data) => {
						setFailure(undefined);
						setResult({ key, data });
					},
					onError: () => setFailure({ key }),
				},
			);
		}, DEBOUNCE_MS);
		return () => clearTimeout(timer);
	}, [active, key, name, attempt]);

	const fresh = active && result?.key === key;
	const failed = active && !fresh && failure?.key === key;
	return {
		active,
		data: result?.data,
		fresh,
		loading: active && !fresh && !failed,
		failed,
		retry: () => {
			setFailure(undefined);
			setAttempt((n) => n + 1);
		},
	};
}

const leavingWal = (data: RetentionPreviewData) =>
	data.wal.filter((cluster) => cluster.forget > 0);

export function forgetTotals(data: RetentionPreviewData) {
	const wal = leavingWal(data);
	return {
		forget: data.forget,
		batches: wal.reduce((sum, cluster) => sum + cluster.forget, 0),
		hosts: new Set(
			[...data.hosts.filter((host) => host.forget > 0), ...wal].map(
				(entry) => entry.host_id,
			),
		).size,
	};
}

export const batchCount = (n: number) =>
	copy.policies.retention.wal.batches(formatCount(n), n === 1);

/** Sources and hosts that lose a snapshot or a WAL batch, each counted once. */
function leavingSources(data: RetentionPreviewData) {
	const wal = leavingWal(data);
	// `instances` has no `source_ref`, so a cluster is matched by host and label
	const unmatched = new Map<string, number>();
	for (const i of data.instances) {
		if (i.source_type !== "postgres-cluster") continue;
		const key = JSON.stringify([i.host_id, i.source_label]);
		unmatched.set(key, (unmatched.get(key) ?? 0) + 1);
	}
	let sources = data.instances.length;
	for (const w of wal) {
		const key = JSON.stringify([w.host_id, w.source_label]);
		const left = unmatched.get(key) ?? 0;
		if (left > 0) unmatched.set(key, left - 1);
		else sources += 1;
	}
	return {
		sources,
		hosts: new Set([...data.instances, ...wal].map((entry) => entry.host_id))
			.size,
	};
}

function summaryText(data: RetentionPreviewData, bySource: boolean) {
	const text = copy.policies.retention.preview;
	const walText = copy.policies.retention.wal;
	const { forget, batches, hosts } = forgetTotals(data);
	if (forget === 0 && batches === 0) return text.nothing;
	const from = bySource ? leavingSources(data) : { sources: 0, hosts };
	if (forget === 0) {
		return bySource
			? walText.sourcesSummary(
					batchCount(batches),
					sourceCount(from.sources),
					hostCount(from.hosts),
				)
			: walText.summary(batchCount(batches), hostCount(hosts));
	}
	const total =
		batches > 0
			? `${snapshotCount(data.total)} and ${batchCount(batches)}`
			: snapshotCount(data.total);
	return bySource
		? text.sourcesSummary(
				formatCount(forget),
				total,
				sourceCount(from.sources),
				hostCount(from.hosts),
			)
		: text.summary(formatCount(forget), total, hostCount(hosts));
}

function SnapshotSentence({ phrase, id }: { phrase: string; id?: string }) {
	const [before, after] = phrase.split("{id}");
	if (after === undefined) return before;
	return (
		<>
			{before}
			<span className="font-mono">{id?.slice(0, 8)}</span>
			{after}
		</>
	);
}

function UnknownReason({ cluster }: { cluster: WalRetentionPreview }) {
	const text = copy.policies.retention.wal;
	const why = cluster.unknown as keyof typeof text.unknown;
	const id = cluster.unknown_snapshot ?? undefined;
	const known: string | undefined = text.unknown[why];
	const named = known?.includes("{id}");
	const phrase =
		(named && !id ? text.unnamed[why as keyof typeof text.unnamed] : known) ??
		text.unknownOther;
	// the other repository-wide or per-batch reasons name their snapshot last
	const note =
		id &&
		!named &&
		why !== "catalog_sync" &&
		why !== "base_running" &&
		why !== "segment_sizes";
	return (
		<>
			{text.unsure} <SnapshotSentence phrase={phrase} id={id} />
			{note && (
				<>
					{" "}
					<SnapshotSentence phrase={text.snapshotNote} id={id} />
				</>
			)}
			.
		</>
	);
}

function WalReason({ cluster }: { cluster: WalRetentionPreview }) {
	const text = copy.policies.retention.wal;
	const holder = cluster.held_by;
	if (cluster.unknown) return <UnknownReason cluster={cluster} />;
	if (!holder) return text.noBase;
	const short = holder.id.slice(0, 8);
	return (
		<>
			{text.base}{" "}
			{holder.reason === "storage_refused" ? (
				<span className="font-mono">{short}</span>
			) : (
				<Link
					to="/restore"
					search={{ host: cluster.host_id, snapshot: holder.id }}
					className="rounded-sm font-mono text-primary-strong underline underline-offset-4"
				>
					{short}
				</Link>
			)}{" "}
			{text.holds(
				formatDateTime(holder.time),
				text.held[holder.reason] ?? text.heldOther,
			)}
		</>
	);
}

const clusterLabel = (cluster: WalRetentionPreview) =>
	cluster.source_label ?? copy.policies.retention.wal.cluster;

function WalArchive({
	wal,
	host,
	card,
}: {
	wal: WalRetentionPreview[];
	/** Show the clusters of one host only. */
	host?: string;
	/** The card under the summary in the form, not the list on the preview tab. */
	card?: boolean;
}) {
	const text = copy.policies.retention.wal;
	const [all, setAll] = useState(false);
	const clusters = host ? wal.filter((w) => w.host_id === host) : wal;
	if (clusters.length === 0) return null;
	const shown = all ? clusters : clusters.slice(0, CLUSTERS_SHOWN);
	const [first] = wal;
	// said once above the rows; a lone cluster in the form keeps it in its row
	const shared =
		(!card || wal.length > 1) &&
		SHARED_UNKNOWN.includes(first.unknown ?? "") &&
		wal.every(
			(w) =>
				w.unknown === first.unknown &&
				w.unknown_snapshot === first.unknown_snapshot,
		);
	const Heading = card ? "h3" : "h2";
	return (
		<section
			className={cn(
				"flex flex-col",
				card ? "gap-4 rounded-lg bg-muted p-4" : "gap-2",
			)}
		>
			<div className="flex items-center gap-2">
				<Layers aria-hidden className="size-4 shrink-0 text-muted-foreground" />
				<Heading className={cn("font-semibold", card && "text-sm")}>
					{text.title}
				</Heading>
				<span className="text-sm text-muted-foreground">{text.unit}</span>
			</div>
			{shared && (
				<p className="text-sm text-muted-foreground">
					<UnknownReason cluster={first} />
				</p>
			)}
			<ul className={cn("flex flex-col", !card && "rounded-lg border bg-card")}>
				{shown.map((cluster) => {
					const label = clusterLabel(cluster);
					const twin = wal.some(
						(other) =>
							other !== cluster &&
							other.host_id === cluster.host_id &&
							clusterLabel(other) === label,
					);
					return (
						<li
							key={`${cluster.host_id}/${cluster.source_ref}`}
							className={cn(
								"flex flex-col gap-1 border-t text-sm first:border-t-0",
								card ? "py-4 first:pt-0 last:pb-0" : "p-4",
							)}
						>
							<div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
								<span className="flex min-w-0 flex-wrap items-baseline gap-x-2">
									<span className="font-semibold">{label}</span>
									{twin && (
										<span className="text-muted-foreground wrap-anywhere">
											{cluster.source_ref.split("/")[1]}
										</span>
									)}
									<Link
										to="/hosts/$id"
										params={{ id: cluster.host_id }}
										className="min-w-0 font-semibold text-primary-strong wrap-anywhere underline-offset-4 hover:underline"
									>
										{cluster.hostname}
									</Link>
								</span>
								<span className="text-muted-foreground tabular-nums">
									{cluster.forget > 0 && (
										<>
											<span className="font-semibold text-foreground">
												{text.forget(formatCount(cluster.forget))}
											</span>
											,{" "}
										</>
									)}
									{text.keep(formatCount(cluster.keep))}
								</span>
							</div>
							{!shared && (
								<p className="text-muted-foreground">
									<WalReason cluster={cluster} />
								</p>
							)}
							{cluster.next_pass < cluster.forget && (
								<p>{text.nextPass(formatCount(cluster.next_pass))}</p>
							)}
						</li>
					);
				})}
			</ul>
			{shown.length < clusters.length && (
				<Button
					type="button"
					variant="outline"
					size="sm"
					className="self-start"
					onClick={() => setAll(true)}
				>
					{text.showAll(clusters.length)}
				</Button>
			)}
		</section>
	);
}

function ForgetList({ data }: { data: RetentionPreviewData }) {
	const text = copy.policies.retention.preview;
	const [all, setAll] = useState(false);
	const [open, setOpen] = useState(false);
	const hosts = data.hosts.filter((host) => host.forget > 0);
	const shown = all ? hosts : hosts.slice(0, HOSTS_SHOWN);
	return (
		<Collapsible
			open={open}
			onOpenChange={setOpen}
			className="flex flex-col gap-2"
		>
			<CollapsibleTrigger asChild>
				<Button
					type="button"
					variant="outline"
					size="sm"
					className="group/forget self-start"
				>
					<ChevronDown
						aria-hidden
						className="transition-transform group-data-[state=closed]/forget:-rotate-90"
					/>
					{open ? text.hide : text.show}
				</Button>
			</CollapsibleTrigger>
			<CollapsibleContent className="flex flex-col gap-2">
				<ul className="flex flex-col">
					{shown.map((host) => (
						<li key={host.host_id} className="border-t first:border-t-0">
							<div className="flex min-h-12 items-center justify-between gap-4">
								<Link
									to="/hosts/$id"
									params={{ id: host.host_id }}
									className="min-w-0 font-semibold text-primary-strong wrap-anywhere underline-offset-4 hover:underline"
								>
									{host.hostname}
								</Link>
								<span className="shrink-0 text-sm text-muted-foreground">
									{text.forgetOf(host.forget, host.total)}
								</span>
							</div>
							<ul className="flex flex-col gap-1 pb-4">
								{host.snapshots.map((snapshot) => (
									<li
										key={snapshot.id}
										className="flex flex-wrap items-baseline gap-x-4 text-sm"
									>
										<time dateTime={new Date(snapshot.time).toISOString()}>
											{formatDateTime(snapshot.time)}
										</time>
										<span className="font-mono">{snapshot.id.slice(0, 8)}</span>
										<span className="text-muted-foreground">
											{text.notKept}
										</span>
									</li>
								))}
							</ul>
						</li>
					))}
				</ul>
				{!all && hosts.length > HOSTS_SHOWN && (
					<Button
						type="button"
						variant="outline"
						size="sm"
						className="self-start"
						onClick={() => setAll(true)}
					>
						{text.showAll(hosts.length)}
					</Button>
				)}
				{data.truncated > 0 && (
					<p className="text-sm text-muted-foreground">
						{text.more(data.truncated)}
					</p>
				)}
			</CollapsibleContent>
		</Collapsible>
	);
}

export function RetentionPreview({
	state,
	isNew,
	hasRules,
	changed,
	onOpen,
}: {
	state: PreviewState;
	isNew: boolean;
	hasRules: boolean;
	changed: boolean;
	onOpen?: () => void;
}) {
	const text = copy.policies.retention.preview;
	if (!hasRules) return null;
	if (isNew) {
		return <p className="text-sm text-muted-foreground">{text.newPolicy}</p>;
	}
	if (!state.active) return null;
	if (state.failed) {
		return (
			<Alert variant="destructive" role="alert">
				<AlertDescription className="flex flex-wrap items-center justify-between gap-2">
					{text.error}
					<Button
						type="button"
						variant="outline"
						size="sm"
						onClick={state.retry}
					>
						{text.retry}
					</Button>
				</AlertDescription>
			</Alert>
		);
	}
	const { data } = state;
	if (!data) {
		return (
			<div
				aria-live="polite"
				aria-busy
				className="flex items-center gap-2 rounded-lg bg-muted p-4 text-sm text-muted-foreground"
			>
				<Spinner />
				{text.working}
			</div>
		);
	}
	const { forget, batches } = forgetTotals(data);
	const leaving = forget > 0 || batches > 0;
	const heavy = data.total > 0 && forget / data.total >= HEAVY_SHARE;
	const bySource = data.multi_instance && onOpen !== undefined;
	return (
		<div className="flex flex-col gap-4">
			<div
				aria-live="polite"
				aria-busy={state.loading}
				className="flex flex-col gap-2 rounded-lg bg-muted p-4"
			>
				{state.loading && (
					<p className="flex items-center gap-2 text-sm text-muted-foreground">
						<Spinner />
						{text.working}
					</p>
				)}
				<div
					className={cn("flex flex-col gap-2", state.loading && "opacity-60")}
				>
					{heavy && (
						<Alert role="status" className="border-warning/60">
							<TriangleAlert aria-hidden className="text-warning" />
							<AlertDescription className="text-foreground">
								{text.heavy(Math.round((forget / data.total) * 100))}
							</AlertDescription>
						</Alert>
					)}
					{bySource ? (
						<div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
							<p className="text-sm font-semibold">{summaryText(data, true)}</p>
							{leaving && (
								<Button
									type="button"
									variant="outline"
									size="sm"
									onClick={onOpen}
								>
									{text.open}
								</Button>
							)}
						</div>
					) : (
						<>
							<p className="text-sm font-semibold">
								{summaryText(data, false)}
							</p>
							{data.floor > 0 && (
								<p className="text-sm text-muted-foreground">
									{text.floor(data.floor)}
								</p>
							)}
							{data.suspicious > 0 && (
								<p className="text-sm text-muted-foreground">
									{text.suspicious(data.suspicious)}
								</p>
							)}
							{forget > 0 && <ForgetList data={data} />}
						</>
					)}
					{leaving && changed && (
						<p className="text-sm text-muted-foreground">{text.savingNote}</p>
					)}
				</div>
			</div>
			{!bySource && (
				<div className={cn(state.loading && "opacity-60")}>
					<WalArchive wal={data.wal} card />
				</div>
			)}
		</div>
	);
}

function describeRules(rules: Retention | undefined) {
	const text = copy.policies.retention.preview.rules;
	if (!rules) return "";
	return [
		rules.keepLast != null && text.last(rules.keepLast),
		rules.keepWithin != null && text.within(rules.keepWithin),
		rules.keepDaily != null && text.daily(rules.keepDaily),
		rules.keepWeekly != null && text.weekly(rules.keepWeekly),
		rules.keepMonthly != null && text.monthly(rules.keepMonthly),
	]
		.filter(Boolean)
		.join(", ");
}

function InstanceRow({
	instance,
}: {
	instance: RetentionPreviewData["instances"][number];
}) {
	const text = copy.policies.retention.preview;
	const Icon =
		sourceTypeIcon[instance.source_type as SourceType] ?? sourceTypeIcon.files;
	const label = instance.source_label ?? sourceTypeLabel(instance.source_type);
	return (
		<Collapsible asChild>
			<TableBody>
				<TableRow className="h-12">
					<TableCell className="max-w-0 min-w-40">
						<CollapsibleTrigger asChild>
							<button
								type="button"
								aria-label={text.expand(label)}
								className="group/row flex w-full min-w-0 items-center gap-2 rounded-sm text-left outline-none focus-visible:ring-2 focus-visible:ring-ring"
							>
								<ChevronRight
									aria-hidden
									className="size-4 shrink-0 text-muted-foreground transition-transform group-data-[state=open]/row:rotate-90"
								/>
								<Icon
									aria-hidden
									className="size-4 shrink-0 text-muted-foreground"
								/>
								<Truncated text={label} className="font-semibold" />
							</button>
						</CollapsibleTrigger>
					</TableCell>
					<TableCell className="hidden @min-[680px]:table-cell">
						<Link
							to="/hosts/$id"
							params={{ id: instance.host_id }}
							className="font-semibold text-primary-strong wrap-anywhere underline-offset-4 hover:underline"
						>
							{instance.hostname}
						</Link>
					</TableCell>
					<TableCell className="text-right tabular-nums">
						{instance.forget}
					</TableCell>
					<TableCell className="text-right tabular-nums">
						{instance.keep}
					</TableCell>
				</TableRow>
				<CollapsibleContent asChild>
					<TableRow>
						<TableCell colSpan={4} className="pt-0 pb-4 pl-10">
							<ul className="flex flex-col gap-1">
								{instance.snapshots.map((snapshot) => (
									<li
										key={snapshot.id}
										className="flex flex-wrap items-baseline gap-x-4 text-sm"
									>
										<time dateTime={new Date(snapshot.time).toISOString()}>
											{formatDateTime(snapshot.time)}
										</time>
										<span className="font-mono">{snapshot.id.slice(0, 8)}</span>
										<span className="text-muted-foreground">
											{text.notKept}
										</span>
									</li>
								))}
							</ul>
						</TableCell>
					</TableRow>
				</CollapsibleContent>
			</TableBody>
		</Collapsible>
	);
}

export function InstancePreview({
	state,
	rules,
	changed,
}: {
	state: PreviewState;
	rules?: Retention;
	changed: boolean;
}) {
	const text = copy.policies.retention.preview;
	const columns = text.columns;
	const [host, setHost] = useState(ALL_HOSTS);
	const [page, setPage] = useState(1);
	const { data } = state;
	if (state.failed || !data) {
		return state.failed ? (
			<Alert variant="destructive" role="alert">
				<AlertDescription className="flex flex-wrap items-center justify-between gap-2">
					{text.error}
					<Button
						type="button"
						variant="outline"
						size="sm"
						onClick={state.retry}
					>
						{text.retry}
					</Button>
				</AlertDescription>
			</Alert>
		) : null;
	}

	const hosts = [
		...new Map(
			[...data.instances, ...data.wal].map((entry) => [
				entry.host_id,
				entry.hostname,
			]),
		),
	];
	// a new calculation can drop the chosen host
	const chosen = hosts.some(([id]) => id === host) ? host : ALL_HOSTS;
	const filtered =
		chosen === ALL_HOSTS
			? data.instances
			: data.instances.filter((instance) => instance.host_id === chosen);
	const hasTable = data.forget > 0 && data.instances.length > 0;
	const lastPage = Math.max(1, Math.ceil(filtered.length / SOURCES_PER_PAGE));
	const current = Math.min(page, lastPage);
	const first = (current - 1) * SOURCES_PER_PAGE;
	const shown = filtered.slice(first, first + SOURCES_PER_PAGE);
	const hostLabel = hosts.find(([id]) => id === chosen)?.[1] ?? text.allHosts;
	const filterSummary = `${text.hostFilter}: ${hostLabel}`;

	return (
		<div
			aria-live="polite"
			aria-busy={state.loading}
			className="@container flex flex-col gap-4"
		>
			{state.loading && (
				<p className="flex items-center gap-2 text-sm text-muted-foreground">
					<Spinner />
					{text.working}
				</p>
			)}
			<div className={cn("flex flex-col gap-4", state.loading && "opacity-60")}>
				<div className="flex flex-col gap-1">
					<p className="text-base font-semibold">{summaryText(data, true)}</p>
					{changed && (
						<p className="text-sm text-muted-foreground">
							{text.unsavedRules(describeRules(rules))}
						</p>
					)}
					{data.floor > 0 && (
						<p className="text-sm text-muted-foreground">
							{text.floor(data.floor, "source")}
						</p>
					)}
					{data.suspicious > 0 && (
						<p className="text-sm text-muted-foreground">
							{text.suspicious(data.suspicious)}
						</p>
					)}
				</div>
				{(hasTable || new Set(data.wal.map((w) => w.host_id)).size > 1) && (
					<div className="flex flex-col gap-2 @min-[680px]:flex-row @min-[680px]:items-center @min-[680px]:justify-between @min-[680px]:gap-4">
						<Select
							value={chosen}
							onValueChange={(value) => {
								setHost(value);
								setPage(1);
							}}
						>
							<SelectTrigger
								aria-label={filterSummary}
								className="w-full data-[size=default]:h-10 @min-[680px]:w-60"
							>
								<SelectValue>{filterSummary}</SelectValue>
							</SelectTrigger>
							<SelectContent>
								<SelectItem value={ALL_HOSTS}>{text.allHosts}</SelectItem>
								{hosts.map(([id, hostname]) => (
									<SelectItem key={id} value={id}>
										{hostname}
									</SelectItem>
								))}
							</SelectContent>
						</Select>
						{hasTable && (
							<p className="text-sm text-muted-foreground">{text.sorted}</p>
						)}
					</div>
				)}
				{hasTable && filtered.length > 0 && (
					<>
						<div className="overflow-hidden rounded-lg border bg-card">
							<Table>
								<TableHeader>
									<TableRow>
										<TableHead>{columns.source}</TableHead>
										<TableHead className="hidden @min-[680px]:table-cell">
											{columns.host}
										</TableHead>
										<TableHead className="text-right">
											{columns.forget}
										</TableHead>
										<TableHead className="text-right">{columns.keep}</TableHead>
									</TableRow>
								</TableHeader>
								{shown.map((instance, i) => (
									<InstanceRow
										key={`${instance.host_id}-${instance.source_type}-${instance.source_label}-${first + i}`}
										instance={instance}
									/>
								))}
							</Table>
						</div>
						<div className="flex flex-wrap items-center justify-between gap-2">
							<p className="text-sm text-muted-foreground">
								{text.showingSources(
									first + 1,
									first + shown.length,
									sourceCount(filtered.length),
								)}
							</p>
							<div className="flex gap-2">
								<Button
									type="button"
									variant="outline"
									size="sm"
									disabled={current <= 1}
									onClick={() => setPage(current - 1)}
								>
									{copy.jobs.previous}
								</Button>
								<Button
									type="button"
									variant="outline"
									size="sm"
									disabled={current >= lastPage}
									onClick={() => setPage(current + 1)}
								>
									{copy.jobs.next}
								</Button>
							</div>
						</div>
						{data.instances_truncated > 0 && (
							<p className="text-sm text-muted-foreground">
								{text.moreSnapshots(data.instances_truncated)}
							</p>
						)}
					</>
				)}
				{data.wal.length > 0 && (
					<div className={cn(hasTable && filtered.length > 0 && "pt-4")}>
						<WalArchive
							wal={data.wal}
							host={chosen === ALL_HOSTS ? undefined : chosen}
						/>
					</div>
				)}
			</div>
		</div>
	);
}
