import { Search, X } from "lucide-react";
import { useListAuditActors } from "@/api/gen/endpoints";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
	Select,
	SelectContent,
	SelectItem,
	SelectTrigger,
	SelectValue,
} from "@/components/ui/select";
import { copy } from "@/copy";

const text = copy.audit;

export const ACTION_GROUPS = [
	"deletions",
	"downloads",
	"hosts",
	"jobs",
	"policies",
	"repositories",
	"restores",
	"settings",
	"sign_ins",
	"users",
] as const;
export const OUTCOME_FILTERS = [
	"done",
	"running",
	"refused",
	"failed",
	"unknown",
] as const;
export const PERIODS = ["1d", "7d", "30d", "90d", "all"] as const;
export const DEFAULT_PERIOD = "30d";

const ALL = "all-of-them";

export type FilterKey = "actor" | "action" | "outcome" | "object" | "period";

function Filter({
	label,
	value,
	options,
	onChange,
}: {
	label: string;
	value: string;
	options: [value: string, label: string][];
	onChange: (value: string) => void;
}) {
	return (
		<Select value={value} onValueChange={onChange}>
			<SelectTrigger
				aria-label={label}
				className="data-[size=default]:h-10 min-w-0 flex-1 basis-[calc(50%-0.5rem)] min-[680px]:w-38 min-[680px]:flex-none min-[680px]:basis-auto"
			>
				<SelectValue />
			</SelectTrigger>
			<SelectContent>
				{options.map(([option, name]) => (
					<SelectItem key={option} value={option}>
						{name}
					</SelectItem>
				))}
			</SelectContent>
		</Select>
	);
}

export function AuditFilters({
	query,
	onQueryChange,
	actor,
	action,
	outcome,
	period = DEFAULT_PERIOD,
	about,
	onSet,
}: {
	query: string;
	onQueryChange: (query: string) => void;
	actor?: string;
	action?: string;
	outcome?: string;
	period?: string;
	/** The name of the object the feed is narrowed to. */
	about?: string;
	onSet: (key: FilterKey, value: string | undefined) => void;
}) {
	const actors = useListAuditActors();
	const known = actors.data?.items ?? [];
	// One past the end of the list, or a link to one, still shows what is on.
	const unlisted = actor && !known.some((a) => a.id === actor);
	const set = (key: FilterKey) => (value: string) =>
		onSet(key, value === ALL ? undefined : value);

	return (
		<div className="flex flex-wrap items-center gap-4">
			<div className="relative min-w-50 flex-1 basis-full min-[680px]:basis-0">
				<Search
					aria-hidden
					className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground"
				/>
				<Input
					type="search"
					aria-label={text.searchLabel}
					placeholder={text.searchLabel}
					value={query}
					className="pl-10"
					onChange={(e) => onQueryChange(e.target.value)}
				/>
			</div>
			<Filter
				label={text.actorFilter}
				value={actor ?? ALL}
				options={[
					[ALL, text.anyone],
					...known.map((a): [string, string] => [a.id, a.name]),
					...(unlisted ? [[actor, actor] as [string, string]] : []),
				]}
				onChange={set("actor")}
			/>
			<Filter
				label={text.actionFilter}
				value={action ?? ALL}
				options={[
					[ALL, text.allActions],
					...ACTION_GROUPS.map((g): [string, string] => [g, text.groups[g]]),
				]}
				onChange={set("action")}
			/>
			<Filter
				label={text.outcomeFilter}
				value={outcome ?? ALL}
				options={[
					[ALL, text.anyResult],
					...OUTCOME_FILTERS.map((o): [string, string] => [
						o,
						text.outcomes[o],
					]),
				]}
				onChange={set("outcome")}
			/>
			<Filter
				label={text.periodFilter}
				value={period}
				options={PERIODS.map((p) => [p, text.periods[p]])}
				onChange={(value) =>
					onSet("period", value === DEFAULT_PERIOD ? undefined : value)
				}
			/>
			{about !== undefined && (
				<Button
					type="button"
					variant="outline"
					className="h-auto min-h-10 max-w-full py-1 whitespace-normal"
					onClick={() => onSet("object", undefined)}
				>
					<span className="min-w-0 wrap-anywhere">{text.about(about)}</span>
					<X aria-hidden />
				</Button>
			)}
		</div>
	);
}
