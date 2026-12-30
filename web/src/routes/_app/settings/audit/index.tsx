import { keepPreviousData } from "@tanstack/react-query";
import { createFileRoute } from "@tanstack/react-router";
import { useEffect, useMemo, useRef, useState } from "react";
import { z } from "zod";
import { useGetAuditRetention, useListAuditRecords } from "@/api/gen/endpoints";
import type { ListAuditRecordsParams } from "@/api/gen/model";
import { ScopeGate } from "@/components/no-access";
import {
	AuditFeed,
	AuditSkeleton,
} from "@/components/settings/audit/audit-feed";
import {
	ACTION_GROUPS,
	AuditFilters,
	DEFAULT_PERIOD,
	type FilterKey,
	OUTCOME_FILTERS,
	PERIODS,
} from "@/components/settings/audit/audit-filters";
import {
	ExportButton,
	type ExportFilters,
} from "@/components/settings/audit/export-dialog";
import { IntegrityLine } from "@/components/settings/audit/integrity-line";
import { SettingsNav } from "@/components/settings/settings-nav";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
	Empty,
	EmptyContent,
	EmptyDescription,
	EmptyHeader,
	EmptyTitle,
} from "@/components/ui/empty";
import { copy } from "@/copy";
import { formatDate } from "@/lib/format";
import { useCan } from "@/lib/session";

const text = copy.audit;

const PAGE_SIZE = 50;
const SEARCH_DEBOUNCE_MS = 300;
const ACTIVE_REFRESH_MS = 5_000;
const DAY_MS = 86_400_000;
const PERIOD_DAYS = { "1d": 1, "7d": 7, "30d": 30, "90d": 90 } as const;

const word = z
	.union([z.string(), z.number()])
	.transform(String)
	.optional()
	.catch(undefined);

export const Route = createFileRoute("/_app/settings/audit/")({
	validateSearch: z.object({
		q: word,
		actor: word,
		action: z.enum(ACTION_GROUPS).optional().catch(undefined),
		outcome: z.enum(OUTCOME_FILTERS).optional().catch(undefined),
		/** `kind:id`. */
		object: word,
		period: z.enum(PERIODS).optional().catch(undefined),
		page: z.number().int().min(1).optional().catch(undefined),
	}),
	component: AuditPage,
});

/** The period and the filters of the page, as the API takes them. */
function useFilters(): ExportFilters {
	const { q, actor, action, outcome, object, period } = Route.useSearch();
	const days = period ?? DEFAULT_PERIOD;
	// Fixed while the period is, so that the pages of one list stay one list.
	const from = useMemo(
		() =>
			days === "all" ? undefined : Date.now() - PERIOD_DAYS[days] * DAY_MS,
		[days],
	);
	const colon = object?.indexOf(":") ?? -1;
	return {
		q,
		actor,
		group: action,
		outcome,
		object_kind: colon > 0 ? object?.slice(0, colon) : undefined,
		object_id: colon > 0 ? object?.slice(colon + 1) : undefined,
		from,
	};
}

function AuditLog({ filters }: { filters: ExportFilters }) {
	const {
		q,
		actor,
		action,
		outcome,
		object,
		period,
		page = 1,
	} = Route.useSearch();
	const navigate = Route.useNavigate();

	const { from } = filters;
	const params: ListAuditRecordsParams = {
		...filters,
		page: page > 1 ? page : undefined,
	};
	const records = useListAuditRecords(params, {
		query: {
			placeholderData: keepPreviousData,
			refetchInterval: (query) =>
				query.state.data?.items.some(
					(i) => i.outcome === "running" || i.outcome === "started",
				)
					? ACTIVE_REFRESH_MS
					: false,
			refetchIntervalInBackground: false,
		},
	});

	const pushed = useRef(q ?? "");
	const [query, setQuery] = useState(q ?? "");
	useEffect(() => {
		if ((q ?? "") === pushed.current) return;
		pushed.current = q ?? "";
		setQuery(q ?? "");
	}, [q]);
	useEffect(() => {
		const wanted = query.trim();
		if (wanted === pushed.current) return;
		const timer = setTimeout(() => {
			pushed.current = wanted;
			void navigate({
				search: (prev) => ({
					...prev,
					q: wanted || undefined,
					page: undefined,
				}),
				replace: true,
			});
		}, SEARCH_DEBOUNCE_MS);
		return () => clearTimeout(timer);
	}, [query, navigate]);

	const setFilter = (key: FilterKey, value: string | undefined) =>
		void navigate({
			search: (prev) => ({ ...prev, [key]: value, page: undefined }),
		});
	const setPage = (next: number) =>
		void navigate({
			search: (prev) => ({ ...prev, page: next > 1 ? next : undefined }),
		});

	const data = records.data;
	const total = data?.total ?? 0;
	const lastPage = Math.max(1, Math.ceil(total / PAGE_SIZE));
	const offLast = data !== undefined && total > 0 && page > lastPage;
	useEffect(() => {
		if (offLast && !records.isPlaceholderData) {
			void navigate({
				search: (prev) => ({
					...prev,
					page: lastPage > 1 ? lastPage : undefined,
				}),
				replace: true,
			});
		}
	}, [offLast, lastPage, records.isPlaceholderData, navigate]);

	const keptDays = useGetAuditRetention().data?.days;
	const narrowed = Boolean(q || actor || action || outcome || object);
	// A log older than the period may hold records the period hides.
	const nothingRecorded =
		data !== undefined &&
		total === 0 &&
		!narrowed &&
		(period === undefined || period === "all") &&
		(from === undefined || !data.started_at || data.started_at >= from);

	const about =
		params.object_kind === undefined
			? undefined
			: (data?.items.find(
					(i) =>
						i.object?.kind === params.object_kind &&
						i.object?.id === params.object_id,
				)?.object?.name ?? params.object_kind);

	let body: React.ReactNode;
	if (data === undefined) {
		body = records.isPending ? <AuditSkeleton /> : null;
	} else if (nothingRecorded) {
		body = (
			<Empty>
				<EmptyHeader>
					<EmptyTitle>{text.nothing}</EmptyTitle>
					<EmptyDescription>
						{text.nothingBody(
							data.started_at ? formatDate(data.started_at) : undefined,
						)}
					</EmptyDescription>
				</EmptyHeader>
			</Empty>
		);
	} else if (data.items.length === 0 && !offLast) {
		body = (
			<Empty>
				<EmptyHeader>
					<EmptyTitle>{text.noMatch}</EmptyTitle>
					{keptDays != null && (
						<EmptyDescription>{text.noMatchBody(keptDays)}</EmptyDescription>
					)}
				</EmptyHeader>
				<EmptyContent>
					<Button
						variant="outline"
						onClick={() => {
							setQuery("");
							// With nothing else set, the default period is the filter.
							void navigate({
								search: narrowed || period ? {} : { period: "all" },
							});
						}}
					>
						{text.clearFilters}
					</Button>
				</EmptyContent>
			</Empty>
		);
	} else {
		body = (
			<AuditFeed
				items={data.items}
				onFilter={(key, value) => {
					setFilter(key, value);
					// The record may leave the list, and its button with it.
					document.querySelector<HTMLElement>("[data-page-title]")?.focus();
				}}
			/>
		);
	}

	const first = (page - 1) * PAGE_SIZE + 1;

	return (
		<>
			<IntegrityLine />

			{!nothingRecorded && (
				<AuditFilters
					query={query}
					onQueryChange={setQuery}
					actor={actor}
					action={action}
					outcome={outcome}
					period={period}
					about={about}
					onSet={setFilter}
				/>
			)}

			{records.isError && (
				<Alert variant="destructive" role="alert">
					<AlertDescription className="flex items-center justify-between gap-4">
						{text.loadFailed}
						<Button
							type="button"
							variant="outline"
							size="sm"
							onClick={() => records.refetch()}
						>
							{copy.errors.retry}
						</Button>
					</AlertDescription>
				</Alert>
			)}

			{body}

			{data !== undefined && data.items.length > 0 && (
				<div className="flex flex-wrap items-center justify-between gap-4">
					<p className="text-sm text-muted-foreground tabular-nums">
						{text.showing(first, first + data.items.length - 1, total)}
					</p>
					{lastPage > 1 && (
						<div className="flex gap-2">
							<Button
								variant="outline"
								disabled={page <= 1}
								onClick={() => setPage(page - 1)}
							>
								{text.newer}
							</Button>
							<Button
								variant="outline"
								disabled={page >= lastPage}
								onClick={() => setPage(page + 1)}
							>
								{text.older}
							</Button>
						</div>
					)}
				</div>
			)}
		</>
	);
}

function AuditPage() {
	const filters = useFilters();
	const can = useCan();
	return (
		<div className="flex flex-col gap-6 pb-8">
			<header className="flex flex-col gap-2">
				<div className="flex flex-wrap items-center justify-between gap-2">
					<h1 data-page-title tabIndex={-1} className="text-2xl font-semibold">
						{text.title}
					</h1>
					{can("audit:read") && <ExportButton filters={filters} />}
				</div>
				<p className="text-sm text-muted-foreground">{text.lead}</p>
			</header>

			<SettingsNav />

			<ScopeGate scope="audit:read">
				<AuditLog filters={filters} />
			</ScopeGate>
		</div>
	);
}
