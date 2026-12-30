import { useQuery, useQueryClient } from "@tanstack/react-query";
import { createFileRoute, Link, useNavigate } from "@tanstack/react-router";
import { MoreHorizontal } from "lucide-react";
import {
	getGetRepositoryQueryKey,
	getListRepositoriesQueryKey,
	useRecheck,
} from "@/api/gen/endpoints";
import type { RepositorySummary } from "@/api/gen/model";
import { Illustration } from "@/components/brand/illustration";
import { PathText } from "@/components/path-text";
import { RelativeTime } from "@/components/relative-time";
import { AgentKeyBadge } from "@/components/repos/agent-key-badge";
import { CHECKS_ANCHOR } from "@/components/repos/checks/checks-card";
import { GuaranteeCell } from "@/components/repos/guarantee-cell";
import { RECLAIM_ANCHOR } from "@/components/repos/reclaim/reclaim-card";
import { SettingsNav } from "@/components/settings/settings-nav";
import { StatusBadge } from "@/components/status-badge";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
	DropdownMenu,
	DropdownMenuContent,
	DropdownMenuItem,
	DropdownMenuSeparator,
	DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import {
	Empty,
	EmptyContent,
	EmptyDescription,
	EmptyHeader,
	EmptyTitle,
} from "@/components/ui/empty";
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
import {
	Tooltip,
	TooltipContent,
	TooltipTrigger,
} from "@/components/ui/tooltip";
import { copy } from "@/copy";
import { toastFailure } from "@/lib/failure";
import { repositoriesQuery, useCan } from "@/lib/session";
import { cn } from "@/lib/utils";

export const Route = createFileRoute("/_app/settings/repositories/")({
	component: RepositoriesPage,
});

const COLUMNS = [
	...Object.entries(copy.repos.columns),
	["checks", copy.checks.repoColumn],
];
COLUMNS.splice(3, 0, ["guarantee", copy.guarantee.column]);
const WIDE_ONLY = new Set(["agentKey", "lastChecked", "checks"]);
const LARGE_ONLY = new Set(["backend", "hosts", "location", "cleanup"]);
const wideOnly = (key: string) =>
	WIDE_ONLY.has(key)
		? "hidden 2xl:table-cell"
		: LARGE_ONLY.has(key)
			? "hidden xl:table-cell"
			: undefined;

function AddRepositoryButton() {
	return (
		<Button asChild>
			<Link to="/settings/repositories/new">{copy.repos.add}</Link>
		</Button>
	);
}

function Location({ value }: { value: string }) {
	return (
		<Tooltip>
			<TooltipTrigger asChild>
				<span
					tabIndex={0}
					className="block max-w-32 truncate font-mono text-sm xl:max-w-sm"
				>
					{value}
				</span>
			</TooltipTrigger>
			<TooltipContent className="max-w-lg">
				<PathText value={value} />
			</TooltipContent>
		</Tooltip>
	);
}

function Cleanup({ repository }: { repository: RepositorySummary }) {
	const text = copy.repos.cleanup;
	const { state, at } = repository.cleanup;
	const when = at != null && at > Date.now() && (
		<RelativeTime value={new Date(at)} />
	);
	const body =
		state === "running" ? (
			<StatusBadge status="running">{text.running}</StatusBadge>
		) : state === "waiting" ? (
			<span className="flex flex-wrap items-center gap-x-2">
				<StatusBadge status="waiting">{text.waiting}</StatusBadge>
				{when && (
					<span className="text-sm text-muted-foreground">
						{text.deletes}
						{when}
					</span>
				)}
			</span>
		) : state === "postponed" ? (
			<StatusBadge status="warnings">{text.postponed}</StatusBadge>
		) : state === "stopped" ? (
			<StatusBadge status="failed">{text.stopped}</StatusBadge>
		) : state === "idle" ? (
			<span className="text-sm">
				{when ? (
					<>
						{text.next}
						{when}
					</>
				) : (
					text.manualOnly
				)}
			</span>
		) : (
			<span className="text-sm text-muted-foreground">
				{state === "unknown" ? copy.common.dash : text.off}
			</span>
		);
	return (
		<Link
			to="/settings/repositories/$id"
			params={{ id: repository.id }}
			hash={RECLAIM_ANCHOR}
			className="inline-flex rounded-sm"
		>
			<span className="sr-only">{text.open(repository.name)}</span> {body}
		</Link>
	);
}

function Checks({ repository }: { repository: RepositorySummary }) {
	const text = copy.checks;
	const { state, finished_at: at } = repository.checks ?? {};
	if (!state) return copy.common.dash;
	return (
		<Link
			to="/settings/repositories/$id"
			params={{ id: repository.id }}
			hash={CHECKS_ANCHOR}
			className="inline-flex flex-wrap items-center gap-x-2 rounded-sm"
		>
			<span className="sr-only">{text.repoOpen(repository.name)}</span>{" "}
			<StatusBadge
				status={
					state === "passed"
						? "passed"
						: state === "failed"
							? "failed"
							: state === "never_run"
								? "never_run"
								: "neutral"
				}
			>
				{text.repoState[state]}
			</StatusBadge>
			{at != null && (
				<span className="text-sm text-muted-foreground">
					<RelativeTime value={new Date(at)} />
				</span>
			)}
		</Link>
	);
}

function RowActions({ repository }: { repository: RepositorySummary }) {
	const queryClient = useQueryClient();
	const navigate = useNavigate();
	const can = useCan();
	const recheck = useRecheck({
		mutation: {
			onError: (e) =>
				toastFailure(e, copy.errors.submit(copy.repos.checkFailed, e.message)),
			onSuccess: () =>
				Promise.all([
					queryClient.invalidateQueries({
						queryKey: getGetRepositoryQueryKey(repository.id),
					}),
					queryClient.invalidateQueries({
						queryKey: getListRepositoriesQueryKey(),
					}),
				]),
		},
	});
	return (
		<DropdownMenu modal={false}>
			<DropdownMenuTrigger asChild>
				<Button
					variant="ghost"
					size="icon"
					aria-label={copy.repos.actionsFor(repository.name)}
				>
					{recheck.isPending ? <Spinner /> : <MoreHorizontal aria-hidden />}
				</Button>
			</DropdownMenuTrigger>
			<DropdownMenuContent align="end">
				<DropdownMenuItem
					onSelect={() =>
						void navigate({
							to: "/settings/repositories/$id",
							params: { id: repository.id },
						})
					}
				>
					{copy.repos.viewRepository}
				</DropdownMenuItem>
				{can("repos:write") && (
					<>
						<DropdownMenuSeparator />
						<DropdownMenuItem
							disabled={recheck.isPending}
							onSelect={() => recheck.mutate({ id: repository.id })}
						>
							{copy.repos.checkAgain}
						</DropdownMenuItem>
					</>
				)}
			</DropdownMenuContent>
		</DropdownMenu>
	);
}

function RepositoriesPage() {
	const query = useQuery({ ...repositoriesQuery, staleTime: 0 });
	const rows = query.data;
	const canAdd = useCan()("repos:write");

	return (
		<div className="flex flex-col gap-6">
			<header className="flex items-center justify-between gap-4">
				<h1 data-page-title className="text-2xl font-semibold">
					{copy.repos.title}
				</h1>
				{canAdd && <AddRepositoryButton />}
			</header>

			<SettingsNav />

			{query.isError && (
				<Alert variant="destructive">
					<AlertDescription className="flex items-center justify-between gap-4">
						{copy.errors.list("repositories")}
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

			{rows?.length === 0 ? (
				<Empty className="py-24">
					<Illustration
						name="repos-empty"
						width={320}
						height={216}
						className="h-auto w-80 max-w-full"
					/>
					<EmptyHeader>
						<EmptyTitle>{copy.repos.emptyHeading}</EmptyTitle>
						<EmptyDescription>{copy.repos.emptyBody}</EmptyDescription>
					</EmptyHeader>
					{canAdd && (
						<EmptyContent>
							<AddRepositoryButton />
						</EmptyContent>
					)}
				</Empty>
			) : (
				(rows !== undefined || !query.isError) && (
					<div className="overflow-hidden rounded-lg border bg-card">
						<Table>
							<TableHeader className="bg-muted">
								<TableRow>
									{COLUMNS.map(([key, name]) => (
										<TableHead key={key} className={cn("px-4", wideOnly(key))}>
											{name}
										</TableHead>
									))}
									<TableHead className="px-4">
										<span className="sr-only">{copy.repos.actionsColumn}</span>
									</TableHead>
								</TableRow>
							</TableHeader>
							<TableBody>
								{rows === undefined
									? [0, 1, 2, 3, 4].map((n) => (
											<TableRow
												key={n}
												data-testid="skeleton-row"
												className="h-16"
											>
												{[...COLUMNS, ["actions", ""]].map(([key]) => (
													<TableCell
														key={key}
														className={cn("px-4", wideOnly(key))}
													>
														<Skeleton className="h-5 w-full" />
													</TableCell>
												))}
											</TableRow>
										))
									: rows.map((repository) => (
											<TableRow key={repository.id} className="h-16">
												<TableCell className="px-4">
													<Link
														to="/settings/repositories/$id"
														params={{ id: repository.id }}
														className="rounded-sm text-base font-semibold"
													>
														{repository.name}
													</Link>
												</TableCell>
												<TableCell className={cn("px-4", wideOnly("backend"))}>
													<Badge variant="secondary">
														{repository.backend}
													</Badge>
												</TableCell>
												<TableCell className={cn("px-4", wideOnly("location"))}>
													<Location value={repository.location_display} />
												</TableCell>
												<TableCell className="px-4 md:min-w-56 whitespace-normal">
													<GuaranteeCell repository={repository} />
												</TableCell>
												<TableCell className={cn("px-4", wideOnly("hosts"))}>
													{repository.hosts_count}
												</TableCell>
												<TableCell className={cn("px-4", wideOnly("agentKey"))}>
													{repository.backend === "local" ? (
														copy.common.dash
													) : (
														<AgentKeyBadge state={repository.agent_key_state} />
													)}
												</TableCell>
												<TableCell
													className={cn("px-4", wideOnly("lastChecked"))}
												>
													{repository.checked_at ? (
														<RelativeTime
															value={new Date(repository.checked_at)}
														/>
													) : (
														copy.common.dash
													)}
												</TableCell>
												<TableCell className={cn("px-4", wideOnly("cleanup"))}>
													<Cleanup repository={repository} />
												</TableCell>
												<TableCell className={cn("px-4", wideOnly("checks"))}>
													<Checks repository={repository} />
												</TableCell>
												<TableCell className="px-4">
													<RowActions repository={repository} />
												</TableCell>
											</TableRow>
										))}
							</TableBody>
						</Table>
					</div>
				)
			)}
		</div>
	);
}
