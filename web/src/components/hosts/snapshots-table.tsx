import { keepPreviousData, useQueryClient } from "@tanstack/react-query";
import { getRouteApi, Link } from "@tanstack/react-router";
import { ChevronRight, FolderOpen, Layers, RefreshCw } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { toast } from "sonner";
import {
	getListHostSnapshotsQueryKey,
	useHostSources,
	useListHostSnapshots,
	useSyncCatalog,
} from "@/api/gen/endpoints";
import type {
	HostDetail,
	SnapshotItem,
	SourceCount,
	WalDay,
} from "@/api/gen/model";
import { Illustration } from "@/components/brand/illustration";
import { RelativeTime } from "@/components/relative-time";
import { SnapshotActionsMenu } from "@/components/snapshots/snapshot-actions-menu";
import {
	type SnapshotAction,
	SnapshotDialogs,
} from "@/components/snapshots/snapshot-dialogs";
import {
	PolicyDeletedBadge,
	ProvenanceBadge,
	SuspiciousBadge,
} from "@/components/snapshots/suspicious-badge";
import { StatusBadge } from "@/components/status-badge";
import { Truncated } from "@/components/truncated";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
	Empty,
	EmptyDescription,
	EmptyHeader,
	EmptyTitle,
} from "@/components/ui/empty";
import {
	Select,
	SelectContent,
	SelectItem,
	SelectTrigger,
	SelectValue,
} from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import {
	Table,
	TableBody,
	TableCell,
	TableHead,
	TableHeader,
	TableRow,
} from "@/components/ui/table";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { copy } from "@/copy";
import { toastFailure } from "@/lib/failure";
import {
	formatBytes,
	formatCount,
	formatMoment,
	formatMonthDay,
} from "@/lib/format";
import { useCan } from "@/lib/session";
import {
	parseSourceType,
	SOURCE_TYPES,
	type SourceType,
	snapshotTypeIcon,
	sourceTypeIcon,
	sourceTypeLabel,
} from "@/lib/source-type";
import { cn } from "@/lib/utils";

const route = getRouteApi("/_app/hosts/$id");

const SHORT_ID = 8;
const TIME_ZONE = Intl.DateTimeFormat().resolvedOptions().timeZone;
const ALL = "all";
const SOURCE_CAP = "max-w-36 @min-[1040px]:max-w-48";
const SOURCE_CAP_MIXED =
	"max-w-28 @min-[680px]:max-w-36 @min-[1040px]:max-w-48";
// A cluster label wraps instead of truncating; the fixed width keeps the
// column from shrinking to its longest word beside the Contents column.
const CLUSTER_LABEL = "min-w-0 whitespace-normal wrap-break-word";
const CLUSTER_CAP = "w-36 @min-[1040px]:w-48";
const REFRESH_MS = 15_000;
const FROM_680 = "hidden @min-[680px]:table-cell";
const FROM_840 = "hidden @min-[840px]:table-cell";
const FROM_920 = "hidden @min-[920px]:table-cell";
const FROM_1040 = "hidden @min-[1040px]:table-cell";
const SOURCE_FLEX =
	"w-full max-w-0 @min-[680px]:w-auto @min-[680px]:max-w-none";
const PAD = "px-2 @min-[680px]:px-4";
const PAD_STATUS = "px-1 @min-[680px]:px-4";
const NESTED = "pl-8 @min-[680px]:pl-8";
const COLUMNS = 8;
const STATUS_ICON =
	"[&_[data-status]>span]:sr-only @min-[680px]:[&_[data-status]>span]:not-sr-only";

const source = (snapshot: SnapshotItem) =>
	snapshot.policy_name ??
	(snapshot.stdin_name
		? copy.snapshots.cliSource(snapshot.stdin_name)
		: copy.jobs.cliBadge);

const contents = (snapshot: SnapshotItem) =>
	snapshot.stdin_name ?? snapshot.paths.join(", ");

const fileTotal = ({ stats }: SnapshotItem) =>
	stats.files_new + stats.files_changed + stats.files_unchanged;

function SourceTypeFilter({
	counts,
	value,
	onChange,
}: {
	counts: SourceCount[];
	value: SourceType | undefined;
	onChange: (next: SourceType | undefined) => void;
}) {
	const total = counts.reduce((sum, { count }) => sum + count, 0);
	const items = SOURCE_TYPES.flatMap((type) => {
		const count = counts.find((c) => c.source_type === type)?.count;
		return count === undefined ? [] : [{ type, count }];
	});
	const options: { type: SourceType | typeof ALL; count: number }[] = [
		{ type: ALL, count: total },
		...items,
	];
	const current = value ?? ALL;
	const change = (next: string) =>
		onChange(next === ALL ? undefined : parseSourceType(next));
	const active = items.find((item) => item.type === value);
	const summary = copy.snapshots.filter.selectValue(
		active ? sourceTypeLabel(active.type) : copy.snapshots.filter.all,
		active?.count ?? total,
	);

	return (
		<>
			<ToggleGroup
				type="single"
				variant="outline"
				size="lg"
				spacing={0}
				aria-label={copy.snapshots.filter.label}
				className="hidden @min-[680px]:flex"
				value={current}
				onValueChange={(next) => next && change(next)}
			>
				{options.map(({ type, count }) => {
					const Icon = type === ALL ? undefined : sourceTypeIcon[type];
					return (
						<ToggleGroupItem
							key={type}
							value={type}
							className="gap-2 px-4 font-normal data-[state=on]:bg-primary-subtle data-[state=on]:font-semibold data-[state=on]:text-primary-strong"
						>
							{Icon && (
								<Icon
									aria-hidden
									className="hidden text-muted-foreground @min-[840px]:block"
								/>
							)}
							{type === ALL ? copy.snapshots.filter.all : sourceTypeLabel(type)}
							<span className="font-normal text-muted-foreground tabular-nums group-data-[state=on]/toggle:font-semibold group-data-[state=on]/toggle:text-primary-strong">
								{count}
							</span>
						</ToggleGroupItem>
					);
				})}
			</ToggleGroup>
			<Select value={current} onValueChange={change}>
				<SelectTrigger
					aria-label={summary}
					className="w-full data-[size=default]:h-10 @min-[680px]:hidden"
				>
					<SelectValue>{summary}</SelectValue>
				</SelectTrigger>
				<SelectContent>
					<SelectItem value={ALL}>
						{copy.snapshots.filter.all}
						<span className="text-muted-foreground tabular-nums">{total}</span>
					</SelectItem>
					{items.map(({ type, count }) => (
						<SelectItem key={type} value={type}>
							{sourceTypeLabel(type)}
							<span className="text-muted-foreground tabular-nums">
								{count}
							</span>
						</SelectItem>
					))}
				</SelectContent>
			</Select>
		</>
	);
}

function TypeIcon({ type }: { type: string }) {
	const Icon = snapshotTypeIcon(type);
	return <Icon aria-hidden className="size-4 shrink-0 text-muted-foreground" />;
}

function SkeletonRows() {
	return Array.from({ length: 5 }, (_, i) => (
		<TableRow key={i} aria-hidden className="h-12">
			<TableCell className={PAD}>
				<Skeleton className="h-4 w-20" />
			</TableCell>
			<TableCell className={cn(PAD, FROM_680)}>
				<Skeleton className="h-4 w-20" />
			</TableCell>
			<TableCell className={cn(PAD, SOURCE_FLEX)}>
				<Skeleton className="h-4 w-24 max-w-full" />
			</TableCell>
			<TableCell className={cn("px-4", FROM_920)}>
				<Skeleton className="h-4 w-40" />
			</TableCell>
			<TableCell className={cn("px-4", FROM_840)}>
				<Skeleton className="h-4 w-14" />
			</TableCell>
			<TableCell className={cn("px-4", FROM_1040)}>
				<Skeleton className="h-4 w-12" />
			</TableCell>
			<TableCell className={PAD_STATUS}>
				<Skeleton className="h-4 w-6 @min-[680px]:w-16" />
			</TableCell>
			<TableCell className={PAD}>
				<Skeleton className="h-8 w-36" />
			</TableCell>
		</TableRow>
	));
}

const sysidOf = (ref?: string | null) => ref?.split("/")[1];

function rowLabel(snapshot: SnapshotItem, ports: Map<string, number>) {
	if (snapshot.source_type === "postgres-cluster") {
		const sysid = sysidOf(snapshot.source_ref);
		return copy.snapshots.wal.base(
			sysid === undefined ? undefined : ports.get(sysid),
			snapshot.source_label,
		);
	}
	return snapshot.source_label ?? sourceTypeLabel(snapshot.source_type);
}

function SnapshotRow({
	snapshot,
	hostId,
	labelled,
	showFiles,
	ports,
	nested = false,
	onAction,
}: {
	snapshot: SnapshotItem;
	hostId: string;
	labelled: boolean;
	showFiles: string;
	ports: Map<string, number>;
	nested?: boolean;
	onAction: (action: SnapshotAction) => void;
}) {
	const label = rowLabel(snapshot, ports);
	const cluster = snapshot.source_type === "postgres-cluster";
	const labelText = cluster ? (
		<span className={CLUSTER_LABEL}>{label}</span>
	) : (
		<Truncated text={label} className="min-w-0" />
	);
	return (
		<TableRow className="h-12">
			<TableCell className={cn("text-sm", PAD, nested && NESTED)}>
				<RelativeTime value={new Date(snapshot.time)} />
				{labelled && (
					<span className="mt-1 flex max-w-40 items-center gap-2 font-semibold @min-[680px]:hidden">
						<TypeIcon type={snapshot.source_type} />
						{labelText}
					</span>
				)}
			</TableCell>
			<TableCell
				className={cn("font-mono text-sm", PAD, FROM_680)}
				title={snapshot.id}
			>
				{snapshot.id.slice(0, SHORT_ID)}
			</TableCell>
			<TableCell
				className={cn(
					"text-sm font-semibold",
					PAD,
					labelled ? FROM_680 : SOURCE_FLEX,
				)}
			>
				<div
					className={cn(
						"flex flex-col items-start py-1",
						labelled
							? cn("gap-0", cluster ? CLUSTER_CAP : SOURCE_CAP_MIXED)
							: "gap-1",
					)}
				>
					{labelled && (
						<span className="flex max-w-full items-center gap-2">
							<TypeIcon type={snapshot.source_type} />
							{labelText}
						</span>
					)}
					<Truncated
						text={source(snapshot)}
						className={
							labelled
								? "max-w-full font-normal text-muted-foreground"
								: SOURCE_CAP
						}
					/>
					{snapshot.policy_deleted && <PolicyDeletedBadge />}
				</div>
			</TableCell>
			<TableCell className={cn("w-full max-w-0 px-4 text-sm", FROM_920)}>
				<Truncated text={contents(snapshot)} className="font-mono" />
			</TableCell>
			<TableCell
				className={cn("px-4 text-right text-sm tabular-nums", FROM_840)}
			>
				{formatBytes(snapshot.stats.bytes_total)}
			</TableCell>
			<TableCell
				className={cn("px-4 text-right text-sm tabular-nums", showFiles)}
			>
				{formatCount(fileTotal(snapshot))}
			</TableCell>
			<TableCell className={PAD_STATUS}>
				<div className={cn("flex flex-wrap items-center gap-1", STATUS_ICON)}>
					<ProvenanceBadge snapshot={snapshot} />
					{snapshot.suspicious && <SuspiciousBadge snapshot={snapshot} />}
					{snapshot.incomplete ? (
						<StatusBadge status="warning">
							{copy.snapshots.incomplete}
						</StatusBadge>
					) : (
						<StatusBadge status="success">
							{copy.snapshots.complete}
						</StatusBadge>
					)}
				</div>
			</TableCell>
			<TableCell className={cn("@min-[840px]:min-w-48", PAD)}>
				<div className="flex items-center justify-end gap-1">
					<Button asChild variant="outline" size="sm">
						<Link
							to="/restore"
							search={{ host: hostId, snapshot: snapshot.id }}
							aria-label={copy.snapshots.browseFilesFor(
								snapshot.id.slice(0, SHORT_ID),
							)}
						>
							<FolderOpen aria-hidden className="@min-[840px]:hidden" />
							<span className="sr-only @min-[840px]:not-sr-only">
								{copy.snapshots.browseFiles}
							</span>
						</Link>
					</Button>
					<SnapshotActionsMenu snapshot={snapshot} onAction={onAction} />
				</div>
			</TableCell>
		</TableRow>
	);
}

function WalDayRow({
	day,
	hostId,
	labelled,
	showFiles,
	ports,
	onAction,
}: {
	day: WalDay;
	hostId: string;
	labelled: boolean;
	showFiles: string;
	ports: Map<string, number>;
	onAction: (snapshot: SnapshotItem, action: SnapshotAction) => void;
}) {
	const [open, setOpen] = useState(false);
	const [page, setPage] = useState(1);
	const now = Date.now();
	const title =
		now >= day.from && now < day.to
			? copy.snapshots.wal.today(formatMoment(day.from))
			: formatMonthDay(day.from);
	const port = ports.get(day.sysid);
	const source = copy.snapshots.wal.row(port);
	const nested = useListHostSnapshots(
		hostId,
		{
			source_type: "postgres-wal",
			source_ref: day.source_ref,
			from: day.from,
			to: day.to,
			page,
		},
		{
			query: {
				enabled: open,
				placeholderData: keepPreviousData,
				refetchInterval: REFRESH_MS,
				refetchIntervalInBackground: false,
			},
		},
	);
	const batches = nested.data;
	const first = batches ? (batches.page - 1) * batches.page_size : 0;
	const lastPage = batches
		? Math.max(1, Math.ceil(batches.total / batches.page_size))
		: 1;

	return (
		<>
			<TableRow className="h-12">
				<TableCell className={cn("text-sm whitespace-normal", PAD)}>
					<div className="flex items-center gap-1">
						<Button
							type="button"
							variant="ghost"
							size="icon-sm"
							aria-expanded={open}
							aria-label={
								open
									? copy.snapshots.wal.collapse(title)
									: copy.snapshots.wal.expand(title)
							}
							onClick={() => {
								setOpen(!open);
								setPage(1);
							}}
						>
							<ChevronRight
								aria-hidden
								className={cn("transition-transform", open && "rotate-90")}
							/>
						</Button>
						{title}
					</div>
					{labelled && (
						<span className="mt-1 flex max-w-40 items-center gap-2 font-semibold @min-[680px]:hidden">
							<Layers
								aria-hidden
								className="size-4 shrink-0 text-muted-foreground"
							/>
							<span className={CLUSTER_LABEL}>{source}</span>
						</span>
					)}
				</TableCell>
				<TableCell className={cn(PAD, FROM_680)} />
				<TableCell
					className={cn(
						"text-sm font-semibold",
						PAD,
						labelled ? FROM_680 : SOURCE_FLEX,
					)}
				>
					<div
						className={cn("flex flex-col items-start gap-0 py-1", CLUSTER_CAP)}
					>
						<span className="flex max-w-full items-center gap-2">
							<Layers
								aria-hidden
								className="size-4 shrink-0 text-muted-foreground"
							/>
							<span className={CLUSTER_LABEL}>{source}</span>
						</span>
						<span
							className={cn(
								CLUSTER_LABEL,
								"max-w-full font-normal text-muted-foreground",
							)}
						>
							{copy.snapshots.wal.batchesOf(day.batches, day.policy_name)}
						</span>
					</div>
				</TableCell>
				<TableCell className={cn("px-4", FROM_920)} />
				<TableCell
					className={cn("px-4 text-right text-sm tabular-nums", FROM_840)}
				>
					{formatBytes(day.bytes_total)}
				</TableCell>
				<TableCell className={cn("px-4", showFiles)} />
				<TableCell className={PAD_STATUS} />
				<TableCell className={PAD} />
			</TableRow>
			{open && batches === undefined && nested.isError && (
				<TableRow>
					<TableCell colSpan={COLUMNS} className={cn(PAD, NESTED)}>
						<div className="flex items-center justify-between gap-4 text-sm">
							{copy.snapshots.loadFailed}
							<Button
								type="button"
								variant="secondary"
								size="sm"
								onClick={() => nested.refetch()}
							>
								{copy.errors.retry}
							</Button>
						</div>
					</TableCell>
				</TableRow>
			)}
			{open && batches === undefined && !nested.isError && (
				<TableRow aria-hidden className="h-12">
					<TableCell colSpan={COLUMNS} className={cn(PAD, NESTED)}>
						<Skeleton className="h-4 w-48 max-w-full" />
					</TableCell>
				</TableRow>
			)}
			{open &&
				batches?.items.map((snapshot) => (
					<SnapshotRow
						key={snapshot.id}
						nested
						snapshot={snapshot}
						hostId={hostId}
						labelled={labelled}
						showFiles={showFiles}
						ports={ports}
						onAction={(next) => onAction(snapshot, next)}
					/>
				))}
			{open && batches !== undefined && batches.total > 0 && (
				<TableRow>
					<TableCell colSpan={COLUMNS} className={cn(PAD, NESTED)}>
						<div className="flex items-center justify-between">
							<p className="text-xs text-muted-foreground">
								{copy.snapshots.wal.showing(
									first + 1,
									first + batches.items.length,
									batches.total,
								)}
							</p>
							<div className="flex gap-2">
								<Button
									variant="outline"
									size="sm"
									disabled={page <= 1}
									onClick={() => setPage(page - 1)}
								>
									{copy.jobs.previous}
								</Button>
								<Button
									variant="outline"
									size="sm"
									disabled={page >= lastPage}
									onClick={() => setPage(page + 1)}
								>
									{copy.jobs.next}
								</Button>
							</div>
						</div>
					</TableCell>
				</TableRow>
			)}
		</>
	);
}

export function SnapshotsTable({ host }: { host: HostDetail }) {
	const queryClient = useQueryClient();
	const [page, setPage] = useState(1);
	const type = parseSourceType(route.useSearch().type);
	const navigate = route.useNavigate();
	const [action, setAction] = useState<{
		snapshot: SnapshotItem;
		action: SnapshotAction;
	}>();
	const query = useListHostSnapshots(
		host.id,
		{
			page,
			source_type: type,
			...(type === undefined && { fold_wal: true, tz: TIME_ZONE }),
		},
		{
			query: {
				placeholderData: keepPreviousData,
				refetchInterval: REFRESH_MS,
				refetchIntervalInBackground: false,
			},
		},
	);
	const sync = useSyncCatalog();
	const canSync = useCan()("catalog:write");
	const data = query.data;
	const first = data ? (data.page - 1) * data.page_size : 0;
	const lastPage = data
		? Math.max(1, Math.ceil(data.total / data.page_size))
		: 1;

	const walDays = data?.wal_days ?? [];
	const postgres =
		walDays.length > 0 ||
		(data?.items.some((i) => i.source_type === "postgres-cluster") ?? false);
	const sources = useHostSources(host.id, {
		query: {
			enabled: postgres,
			refetchInterval: REFRESH_MS,
			refetchIntervalInBackground: false,
		},
	});
	const ports = useMemo(
		() =>
			new Map(
				(sources.data?.groups ?? []).flatMap((g) =>
					g.server_id != null ? [[g.server_id, g.port] as const] : [],
				),
			),
		[sources.data],
	);
	const rows = useMemo(
		() =>
			[
				...(data?.items ?? []).map((snapshot) => ({
					kind: "snapshot" as const,
					at: snapshot.received_at,
					snapshot,
				})),
				...(data?.wal_days ?? []).map((day) => ({
					kind: "wal" as const,
					at: day.last_received_at,
					day,
				})),
			].sort((a, b) => b.at - a.at),
		[data],
	);
	const empty = data !== undefined && data.total === 0 && walDays.length === 0;

	const counts = data?.source_counts ?? [];
	const several = counts.length > 1;
	const labelled =
		walDays.length > 0 || counts.some((c) => c.source_type !== "files");
	const showFiles = labelled ? FROM_1040 : FROM_920;

	function selectType(next: SourceType | undefined) {
		setPage(1);
		void navigate({ search: (s) => ({ ...s, type: next }), replace: true });
	}

	useEffect(() => {
		if (data && !query.isPlaceholderData && page > lastPage) {
			setPage(lastPage);
		}
	}, [data, query.isPlaceholderData, page, lastPage]);

	useEffect(() => {
		if (
			data &&
			type &&
			!query.isPlaceholderData &&
			!data.source_counts.some((c) => c.source_type === type)
		) {
			void navigate({
				search: (s) => ({ ...s, type: undefined }),
				replace: true,
			});
		}
	}, [data, type, query.isPlaceholderData, navigate]);

	function checkStorage() {
		sync.mutate(
			{ id: host.repository_id },
			{
				onSuccess: ({ added }) => {
					toast.success(copy.snapshots.catalogUpdated(added));
					void queryClient.invalidateQueries({
						queryKey: getListHostSnapshotsQueryKey(host.id),
					});
				},
				onError: (error) =>
					toastFailure(
						error,
						copy.errors.submit(copy.snapshots.syncFailed, error.message),
					),
			},
		);
	}

	return (
		<div className="flex flex-col gap-4 pt-4">
			{(several || canSync) && (
				<div className="@container">
					<div
						className={cn(
							"flex",
							several
								? "flex-col gap-4 @min-[680px]:flex-row @min-[680px]:flex-wrap @min-[680px]:items-center @min-[680px]:justify-between"
								: "justify-end",
						)}
					>
						{several && (
							<SourceTypeFilter
								counts={counts}
								value={type}
								onChange={selectType}
							/>
						)}
						{canSync && (
							<Button
								variant="outline"
								size="sm"
								className={cn(
									several &&
										"self-start @min-[680px]:ml-auto @min-[680px]:self-center",
								)}
								disabled={sync.isPending}
								onClick={checkStorage}
							>
								{sync.isPending ? <Spinner /> : <RefreshCw aria-hidden />}
								{sync.isPending
									? copy.snapshots.syncing
									: copy.snapshots.syncCatalog}
							</Button>
						)}
					</div>
				</div>
			)}

			{data === undefined && query.isError && (
				<Alert variant="destructive" role="alert">
					<AlertDescription className="flex items-center justify-between gap-4">
						{copy.snapshots.loadFailed}
						<Button
							type="button"
							variant="secondary"
							size="sm"
							onClick={() => query.refetch()}
						>
							{copy.errors.retry}
						</Button>
					</AlertDescription>
				</Alert>
			)}

			{empty && (
				<Empty className="py-24">
					<EmptyHeader>
						<Illustration
							name="preview-host-tabs"
							width={320}
							height={216}
							className="h-auto w-80 max-w-full"
						/>
						<EmptyTitle>{copy.snapshots.emptyHeading}</EmptyTitle>
						<EmptyDescription>{copy.snapshots.emptyBody}</EmptyDescription>
					</EmptyHeader>
				</Empty>
			)}

			{(query.isPending || (data !== undefined && !empty)) && (
				<div className="@container overflow-hidden rounded-lg border bg-card">
					<Table>
						<TableHeader className="bg-muted">
							<TableRow>
								<TableHead className={PAD}>
									{copy.snapshots.columns.created}
								</TableHead>
								<TableHead className={cn(PAD, FROM_680)}>
									{copy.snapshots.columns.snapshot}
								</TableHead>
								<TableHead
									className={cn(PAD, labelled ? FROM_680 : SOURCE_FLEX)}
								>
									{copy.snapshots.columns.source}
								</TableHead>
								<TableHead className={cn("px-4", FROM_920)}>
									{copy.snapshots.columns.contents}
								</TableHead>
								<TableHead className={cn("px-4 text-right", FROM_840)}>
									{copy.snapshots.columns.size}
								</TableHead>
								<TableHead className={cn("px-4 text-right", showFiles)}>
									{copy.snapshots.columns.files}
								</TableHead>
								<TableHead className={PAD_STATUS}>
									<span className="sr-only @min-[680px]:not-sr-only">
										{copy.snapshots.columns.status}
									</span>
								</TableHead>
								<TableHead className={PAD}>
									<span className="sr-only">
										{copy.snapshots.columns.actions}
									</span>
								</TableHead>
							</TableRow>
						</TableHeader>
						<TableBody>
							{data === undefined ? (
								<SkeletonRows />
							) : (
								rows.map((row) =>
									row.kind === "snapshot" ? (
										<SnapshotRow
											key={row.snapshot.id}
											snapshot={row.snapshot}
											hostId={host.id}
											labelled={labelled}
											showFiles={showFiles}
											ports={ports}
											onAction={(next) =>
												setAction({ snapshot: row.snapshot, action: next })
											}
										/>
									) : (
										<WalDayRow
											key={`${row.day.source_ref}:${row.day.day}`}
											day={row.day}
											hostId={host.id}
											labelled={labelled}
											showFiles={showFiles}
											ports={ports}
											onAction={(snapshot, next) =>
												setAction({ snapshot, action: next })
											}
										/>
									),
								)
							)}
						</TableBody>
					</Table>
				</div>
			)}

			<SnapshotDialogs target={action} onClose={() => setAction(undefined)} />

			{data !== undefined && data.total > 0 && (
				<>
					<div className="flex items-center justify-between">
						<p className="text-xs text-muted-foreground">
							{copy.jobs.showing(
								first + 1,
								first + data.items.length,
								data.total,
							)}
						</p>
						<div className="flex gap-2">
							<Button
								variant="outline"
								size="sm"
								disabled={page <= 1}
								onClick={() => setPage(page - 1)}
							>
								{copy.jobs.previous}
							</Button>
							<Button
								variant="outline"
								size="sm"
								disabled={page >= lastPage}
								onClick={() => setPage(page + 1)}
							>
								{copy.jobs.next}
							</Button>
						</div>
					</div>
					<p className="text-sm text-muted-foreground">
						{copy.snapshots.footnote}
					</p>
				</>
			)}
		</div>
	);
}
