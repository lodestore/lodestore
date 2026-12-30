import { Link } from "@tanstack/react-router";
import {
	Ban,
	ChevronDown,
	ChevronRight,
	CircleX,
	Clock,
	Download,
	History,
	LogIn,
	type LucideIcon,
	Pencil,
	RotateCcw,
	Server,
	Trash2,
	TriangleAlert,
	Users,
} from "lucide-react";
import { Fragment, type ReactNode, useState } from "react";
import { useGetJob } from "@/api/gen/endpoints";
import type { AuditItem } from "@/api/gen/model";
import { PathText } from "@/components/path-text";
import type { FilterKey } from "@/components/settings/audit/audit-filters";
import { Button } from "@/components/ui/button";
import {
	Collapsible,
	CollapsibleContent,
	CollapsibleTrigger,
} from "@/components/ui/collapsible";
import { copy } from "@/copy";
import type { Phrase } from "@/copy.audit";
import {
	formatBytes,
	formatClock,
	formatCount,
	formatDate,
	formatExact,
	formatMoment,
	formatMonthDay,
} from "@/lib/format";

const text = copy.audit;

/** Items of a list or changes of a record that the feed names. */
const SHOWN = 3;

export const asNumber = (value: unknown) =>
	typeof value === "number" ? value : undefined;

/** A string of a record: whole, or the start of it that was kept. */
export function asText(value: unknown): string | undefined {
	if (typeof value === "string") return value;
	const part = (value as { part?: unknown } | null | undefined)?.part;
	return typeof part === "string" ? `${part}…` : undefined;
}

export function asList(value: unknown) {
	const list = value as { items?: unknown; total?: unknown } | undefined;
	if (!Array.isArray(list?.items)) return undefined;
	const items = list.items.map((item) => asText(item) ?? String(item));
	return { items, total: asNumber(list.total) ?? items.length };
}

export const sameDay = (a: number, b: number) =>
	new Date(a).toDateString() === new Date(b).toDateString();

/** Folded repeats show their last moment, unless that is on another day. */
export function shownAt(item: AuditItem) {
	const last = asNumber(item.details.last_at);
	return last !== undefined && sameDay(last, item.at) ? last : item.at;
}

export const actorName = (item: AuditItem) => {
	const actor = item.actor;
	if (!actor || actor.kind === "unknown") return text.someone;
	if (actor.kind === "system") return text.system;
	return actor.name ?? actor.kind;
};

const LINK_CLASS =
	"rounded-sm font-semibold wrap-anywhere text-primary-strong outline-none hover:underline focus-visible:ring-2 focus-visible:ring-ring";

/** The name of a thing, linked if it is still there and has a page. */
function ObjectName({
	kind,
	id,
	name,
	exists,
}: {
	kind: string;
	id?: string | null;
	name: string;
	exists: boolean;
}) {
	const link = { className: LINK_CLASS, children: name };
	if (exists && id) {
		if (kind === "host")
			return <Link to="/hosts/$id" params={{ id }} {...link} />;
		if (kind === "repository")
			return <Link to="/settings/repositories/$id" params={{ id }} {...link} />;
		if (kind === "channel")
			return (
				<Link to="/settings/notifications/$id" params={{ id }} {...link} />
			);
		if (kind === "job")
			return <Link to="/jobs/$id" params={{ id }} {...link} />;
		// A policy is addressed by its name.
		if (kind === "policy")
			return <Link to="/policies/$name" params={{ name }} {...link} />;
		if (kind === "user") return <Link to="/settings/users" {...link} />;
		if (kind === "token") return <Link to="/settings/tokens" {...link} />;
	}
	return <span className="font-semibold wrap-anywhere">{name}</span>;
}

export const has = <T extends object>(
	catalog: T,
	key: string,
): key is keyof T & string => Object.hasOwn(catalog, key);

function phraseOf(item: AuditItem): Phrase | undefined {
	const { action, details } = item;
	if (!has(text.actions, action)) return undefined;
	if (action === "audit.change_store" && typeof details.use === "boolean") {
		if (!details.use) return text.storeChange.stop;
		const was = asText(details.old_address);
		return was && was !== asText(details.address)
			? text.storeChange.accept
			: text.storeChange.again;
	}
	if (action === "auth.accept_link" && details.link === "password_reset")
		return text.passwordReset;
	if (action === "retention.deleted") {
		const deleted =
			asNumber(details.deleted) ?? asList(details.snapshots)?.total;
		if (deleted) return { ...text.actions[action], of: text.retained(deleted) };
	}
	return text.actions[action];
}

const nothingChanged = (outcome: string) =>
	outcome === "refused" || outcome === "failed";

function Sentence({ item }: { item: AuditItem }) {
	const { action, object, details, count, outcome } = item;
	const name = actorName(item);
	const who =
		name === text.someone ? (
			name
		) : (
			<span className="font-semibold">{name}</span>
		);

	// A fold of refusals of several kinds carries the first one's action.
	if (details.others) {
		return (
			<>
				{who} {text.others(count ?? 1)}
			</>
		);
	}
	if (details.other_addresses) return text.otherAddresses(count ?? 1);

	const removed = asNumber(details.count);
	const cutoff = asNumber(details.cutoff);
	if (
		action === "audit.expired" &&
		removed !== undefined &&
		cutoff !== undefined
	) {
		return (
			<>
				{who} {text.expired(removed, formatMonthDay(cutoff))}
			</>
		);
	}

	const phrase = phraseOf(item);
	if (!phrase)
		return (
			<>
				{text.did(name)} {action}
			</>
		);

	const signedIn = action === "auth.sign_in" && !nothingChanged(outcome);
	const named = object?.name;
	const template = signedIn
		? ""
		: named
			? phrase.of
			: (phrase.none ?? phrase.of);
	const [before, after] = template.split("{}");
	const target = action === "restore.start" && asText(details.target_host);
	const targetId = asText(details.target_host_id);
	const repeated = count && count > 1 && item.first_at != null;
	return (
		<>
			{who} {nothingChanged(outcome) ? text.tried(phrase.tried) : phrase.did}
			{before && ` ${before.trimEnd()}`}
			{after !== undefined && object && named && (
				<>
					{" "}
					{action.startsWith("auth.") ? (
						<span className="font-semibold wrap-anywhere">{named}</span>
					) : (
						<ObjectName {...object} name={named} />
					)}
					{after}
				</>
			)}
			{target && (
				<>
					{` ${text.restoreTo} `}
					<ObjectName
						kind="host"
						id={targetId}
						name={target}
						exists={targetId !== undefined}
					/>
				</>
			)}
			{repeated ? ` ${text.times(count)}` : null}
		</>
	);
}

function reasonOf(item: AuditItem) {
	const { code, needs, actor, follow } = item;
	// A wrong password says nothing the sentence does not.
	if (!code || code === "wrong_password") return undefined;
	if (item.details.others || item.details.other_addresses) return undefined;
	if (code === "forbidden" && needs.length > 0)
		return text.noPermission(actor?.kind === "token" ? "token" : "role", needs);
	if (code === "interrupted" && follow) return text.interruptedJob;
	return has(text.reasons, code) ? text.reasons[code] : code;
}

const TIMES = new Set(["expires_at", "silence.until"]);

function fieldValue(field: string, value: unknown, none: string): string {
	if (value === undefined || value === null) return none;
	if (typeof value === "boolean") return value ? text.yes : text.no;
	if (typeof value === "number") {
		if (TIMES.has(field)) return formatExact(value);
		return has(text.units, field) ? text.units[field](value) : String(value);
	}
	const words = asText(value) ?? JSON.stringify(value);
	if (field === "role" && has(text.roles, words)) return text.roles[words];
	if (field === "status" && has(text.statuses, words))
		return text.statuses[words];
	return words;
}

export type ShownChange = {
	field: string;
	label: string;
} & (
	| { kind: "value"; was: unknown; now: unknown }
	| { kind: "secret" | "unknown" }
	| { kind: "list"; added: string; removed: string }
);

const only = (change: object, keys: string[]) =>
	Object.keys(change).every((key) => keys.includes(key));

/** One entry of `changes`; a form of a later version keeps only its name. */
export function readChange(change: Record<string, unknown>): ShownChange {
	const field = asText(change.field) ?? "";
	const label = has(text.fields, field) ? text.fields[field] : field;
	const { added, removed } = change;
	if (change.secret === true && only(change, ["field", "secret"]))
		return { field, label, kind: "secret" };
	if (
		Array.isArray(added) &&
		Array.isArray(removed) &&
		only(change, [
			"field",
			"added",
			"removed",
			"added_total",
			"removed_total",
			"codes",
		])
	) {
		const items = (list: unknown[], total: unknown) => {
			const shown = list.map((item) => asText(item)).join(", ");
			const more = (asNumber(total) ?? list.length) - list.length;
			return more > 0 ? `${shown} ${text.more(more)}` : shown;
		};
		return {
			field,
			label,
			kind: "list",
			added: items(added, change.added_total),
			removed: items(removed, change.removed_total),
		};
	}
	if (only(change, ["field", "was", "now"]))
		return { field, label, kind: "value", was: change.was, now: change.now };
	return { field, label, kind: "unknown" };
}

export function valueText(field: string, value: unknown, table = false) {
	return fieldValue(field, value, table ? text.noValue : text.none);
}

export function listWords(change: ShownChange & { kind: "list" }) {
	const words = [
		change.added && text.added(change.added),
		change.removed && text.removed(change.removed),
	].filter(Boolean);
	return words.length > 0 ? words.join("; ") : text.reordered;
}

function ChangeLine({ change }: { change: ShownChange }) {
	// The role is what the sentence is about.
	const label = change.field === "role" ? undefined : change.label;
	return (
		<div className="wrap-anywhere">
			{label && `${label}: `}
			{change.kind === "value" && (
				<>
					<span className="text-muted-foreground">
						{valueText(change.field, change.was)}
					</span>
					{" → "}
					<span className="font-semibold">
						{valueText(change.field, change.now)}
					</span>
				</>
			)}
			{change.kind === "list" && listWords(change)}
			{(change.kind === "secret" || change.kind === "unknown") && text.changed}
		</div>
	);
}

export function Paths({ items }: { items: string[] }) {
	return items.map((path, i) => (
		<Fragment key={path}>
			{i > 0 && ", "}
			<span className="font-mono">
				<PathText value={path} />
			</span>
		</Fragment>
	));
}

/** What the feed says under the sentence. */
function Told({ item, open }: { item: AuditItem; open: boolean }) {
	const { action, details, changes } = item;
	const lines: ReactNode[] = [];
	const reason = reasonOf(item);
	if (reason) lines.push(<div key="code">{reason}</div>);

	const paths = asList(details.paths);
	if (details.paths === "all")
		lines.push(<div key="paths">{text.allPaths}</div>);
	if (paths) {
		const shown = paths.items.slice(0, SHOWN);
		lines.push(
			<div key="paths">
				<Paths items={shown} />
				{paths.total > shown.length &&
					` ${text.morePaths(paths.total - shown.length)}`}
			</div>,
		);
	}

	if (action === "audit.change_store") {
		const was = asText(details.old_address);
		const now = asText(details.address);
		if (was && now && was !== now) {
			lines.push(
				<ChangeLine
					key="address"
					change={{
						field: "address",
						label: text.address,
						kind: "value",
						was,
						now,
					}}
				/>,
			);
		}
	}
	// An opened acknowledgement says its reason in the block of the gap.
	const given =
		action.startsWith("audit.") &&
		!(open && action === "audit.acknowledge_gap") &&
		asText(details.reason as unknown);
	if (given) {
		lines.push(
			<div key="reason" className="wrap-anywhere">
				{given}
			</div>,
		);
	}

	for (const change of changes.slice(0, SHOWN).map(readChange)) {
		lines.push(<ChangeLine key={`change ${change.field}`} change={change} />);
	}
	if (changes.length > SHOWN)
		lines.push(<div key="more">{text.more(changes.length - SHOWN)}</div>);

	return lines.length > 0 ? <div className="mt-1">{lines}</div> : null;
}

const PERSON = new Set(["user", "token", "host"]);

/** The muted line: where from, whose token, which snapshot. */
function metaOf(item: AuditItem) {
	const { actor, action, details } = item;
	const parts: string[] = [];
	const first = item.first_at;
	const last = asNumber(details.last_at);
	if (first != null && last !== undefined) {
		const moment = sameDay(first, last) ? formatClock : formatMoment;
		parts.push(text.range(moment(first), moment(last)));
	}
	if (actor?.kind === "token" && actor.owner)
		parts.push(text.tokenOf(actor.owner.name));
	const taken = asNumber(details.snapshot_at);
	if (action === "restore.start" && taken !== undefined)
		parts.push(text.snapshotTaken(formatMoment(taken)));
	const host = action === "retention.deleted" && asText(details.host);
	if (host) parts.push(text.byServer(host));
	if (actor?.id && !actor.exists && PERSON.has(actor.kind))
		parts.push(text.deletedLater(actorName(item)));
	const address = item.address ?? asList(details.addresses)?.items[0];
	if (address) parts.push(text.from(address));
	return parts
		.map((part, i) =>
			i < parts.length - 1 && !part.endsWith(".") ? `${part}.` : part,
		)
		.join(" ");
}

function iconOf({ actor, action }: AuditItem): LucideIcon {
	if (action === "audit.acknowledge_gap") return History;
	if (actor?.kind === "system") return Server;
	if (action.startsWith("restore.")) return RotateCcw;
	if (/\.(delete|revoke)$/.test(action)) return Trash2;
	if (action.startsWith("download.") || action === "audit.export")
		return Download;
	if (action.startsWith("auth.") || action.startsWith("request.")) return LogIn;
	if (/^(user|account|token)\./.test(action)) return Users;
	if (/^(host|agent_update|join_token)\./.test(action)) return Server;
	return Pencil;
}

const OUTCOMES = {
	started: [Clock, text.outcomes.running, ""],
	running: [Clock, text.outcomes.running, ""],
	refused: [Ban, text.outcomes.refused, ""],
	failed: [CircleX, text.outcomes.failed, "text-destructive"],
	unknown: [TriangleAlert, text.outcomes.unknown, "text-warning"],
} as const;

function Outcome({ outcome }: { outcome: string }) {
	if (outcome === "done") return null;
	const [Icon, label, tone] = has(OUTCOMES, outcome)
		? OUTCOMES[outcome]
		: ([TriangleAlert, outcome, "text-warning"] as const);
	return (
		<span
			data-outcome
			className={`col-span-2 col-start-2 flex items-center gap-2 self-start min-[680px]:col-span-1 min-[680px]:col-start-4 min-[680px]:row-start-1 ${tone}`}
		>
			<Icon aria-hidden className="size-4 shrink-0" />
			{label}
		</span>
	);
}

type Row = [label: string, value: ReactNode];

/** Facts a sentence or a name already tells, and ids and digests that tell nothing. */
const UNTOLD = new Set([
	"breaks",
	"host_id",
	"last_at",
	"logs",
	"others",
	"other_addresses",
	"paths",
	"points",
	"problem",
	"target_host",
	"target_host_id",
	"through_hash",
	"token_created_by_id",
	"unsealed",
	"use",
]);
const MOMENTS = new Set([
	"expires_at",
	"finished_at",
	"from_at",
	"to_at",
	"until",
]);
const BYTES = new Set(["bytes_freed", "locked_bytes"]);
const RECORDS = new Set(["after", "caused_by", "through_seq"]);

/** A fact of a kind this version has no words for keeps its value. */
function factValue(item: AuditItem, key: string, value: unknown): ReactNode {
	const conflicts = copy.restore.restoreDialog.conflictOptions;
	if (key === "conflict" && typeof value === "string" && has(conflicts, value))
		return conflicts[value];
	// `from` and `to` are moments of an export and record numbers of a gap.
	const span = key === "from" || key === "to";
	const list = asList(value);
	if (list) {
		if (list.total === 0) return undefined;
		const more = list.total - list.items.length;
		return (
			<>
				{list.items.map((entry) => (
					<div key={entry} className="font-mono">
						<PathText value={entry} />
					</div>
				))}
				{more > 0 && <div>{text.more(more)}</div>}
			</>
		);
	}
	if (value === false || value === undefined || value === null)
		return undefined;
	if (value === true) return text.yes;
	const number = asNumber(value);
	if (number !== undefined) {
		if (MOMENTS.has(key) || (span && item.action === "audit.export"))
			return formatExact(number);
		if (key === "cutoff") return formatDate(number);
		if (BYTES.has(key)) return formatBytes(number);
		if (RECORDS.has(key) || span) return formatCount(number);
		if (key === "days") return text.units.days(number);
		if (key === "count" || key === "records") return formatCount(number);
		return String(number);
	}
	if (key === "until" && value === "forever") return text.forever;
	return asText(value) ?? JSON.stringify(value);
}

function whyOf(item: AuditItem): ReactNode {
	const { code, needs, actor, action } = item;
	if (code === "forbidden" && needs.length > 0 && !item.details.others) {
		return (
			<>
				{text.whyRefused.needs}{" "}
				<span className="font-mono">{needs.join(", ")}</span>.{" "}
				{text.whyRefused.lacks(actor?.kind === "token" ? "token" : "role")}
			</>
		);
	}
	const reason = reasonOf(item);
	if (code === "interrupted" && action === "snapshot.delete")
		return `${reason} ${text.checkSnapshot}`;
	return reason;
}

/** The rows of the record's kind, in the order of the approved frames. */
function factsOf(item: AuditItem): Row[] {
	const { action, object, actor, details } = item;
	const rows: Row[] = [];
	const used = new Set(UNTOLD);
	const restore = action === "restore.start";

	const taken = asNumber(details.snapshot_at);
	const snapshot =
		taken !== undefined ? formatMoment(taken) : asText(details.snapshot);
	if (snapshot) {
		used.add("snapshot").add("snapshot_at");
		const host = object?.name;
		const where = restore ? text.snapshotOf : text.at;
		rows.push([
			restore ? text.restoreFrom : text.snapshot,
			host ? where(host, snapshot) : snapshot,
		]);
	}
	const target = restore && asText(details.target_host);
	if (target) {
		const key = ["destination", "database", "directory"].find((k) =>
			asText(details[k]),
		);
		if (key) used.add(key);
		rows.push([
			text.restoredTo,
			<>
				{target}
				{key && (
					<>
						,{" "}
						<span className="font-mono">
							<PathText value={asText(details[key]) as string} />
						</span>
					</>
				)}
			</>,
		]);
	}
	const paths = asList(details.paths);
	if (paths) rows.push([text.paths, factValue(item, "paths", details.paths)]);
	else if (details.paths !== undefined) {
		const all = details.paths === "all";
		rows.push([text.paths, all ? text.allPaths : text.notRecorded]);
	}

	const why = whyOf(item);
	if (why) rows.push([text.why, why]);
	if (actor?.kind === "token" && actor.owner) {
		rows.push([text.token, text.ownedBy(actorName(item), actor.owner.name)]);
	}

	// The reason of a decision about the log is under the sentence.
	if (action.startsWith("audit.")) used.add("reason");
	if (
		action === "audit.change_store" &&
		asText(details.old_address) !== asText(details.address)
	)
		used.add("old_address").add("address");
	// Only what is not so by default.
	if (details.kind === "files") used.add("kind");
	if (!details.replace) used.add("conflict");

	for (const [key, value] of Object.entries(details)) {
		if (used.has(key)) continue;
		const shown = factValue(item, key, value);
		if (shown === undefined) continue;
		const label = has(text.details, key) ? text.details[key] : key;
		rows.push([label, shown]);
	}
	return rows;
}

function Facts({ rows }: { rows: Row[] }) {
	return (
		<dl className="grid grid-cols-1 gap-x-6 gap-y-1 min-[680px]:grid-cols-[7.5rem_minmax(0,1fr)] min-[680px]:gap-y-2">
			{rows.map(([label, value]) => (
				<Fragment key={label}>
					<dt className="text-muted-foreground">{label}</dt>
					<dd className="mb-2 wrap-anywhere min-[680px]:mb-0">{value}</dd>
				</Fragment>
			))}
		</dl>
	);
}

function Cell({
	prefix,
	children,
	className = "",
}: {
	/** The column's name, where the columns are stacked. */
	prefix?: string;
	children: ReactNode;
	className?: string;
}) {
	return (
		<td
			className={`block wrap-anywhere min-[680px]:table-cell min-[680px]:py-2 min-[680px]:pr-4 ${className}`}
		>
			{prefix && <span className="min-[680px]:hidden">{prefix}: </span>}
			{children}
		</td>
	);
}

function Diff({ changes }: { changes: ShownChange[] }) {
	return (
		<table className="w-full text-left">
			<thead className="hidden text-muted-foreground min-[680px]:table-header-group">
				<tr>
					{[text.diff.what, text.diff.was, text.diff.now].map((name) => (
						<th key={name} className="py-2 pr-4 font-semibold">
							{name}
						</th>
					))}
				</tr>
			</thead>
			<tbody>
				{changes.map((change) => {
					let was: string | undefined;
					let now: string = text.changed;
					if (change.kind === "value") {
						was = valueText(change.field, change.was, true);
						now = valueText(change.field, change.now, true);
					} else if (change.kind === "secret") {
						was = text.notRecorded;
					} else if (change.kind === "list") {
						const none = copy.common.dash;
						was = change.removed || none;
						now = change.added || (change.removed ? none : text.reordered);
					}
					return (
						<tr
							key={change.field}
							className="block border-t py-2 min-[680px]:table-row"
						>
							<Cell>{change.label}</Cell>
							<Cell
								prefix={was === undefined ? undefined : text.diff.was}
								className="text-muted-foreground"
							>
								{was}
							</Cell>
							<Cell
								prefix={was === undefined ? undefined : text.diff.now}
								className="font-semibold"
							>
								{now}
							</Cell>
						</tr>
					);
				})}
			</tbody>
		</table>
	);
}

/** An acknowledged gap, under the heading its problem had. */
function Gap({ item }: { item: AuditItem }) {
	const { details } = item;
	const kind = asText(details.kind) ?? "";
	const from = asNumber(details.from) ?? 0;
	const to = asNumber(details.to) ?? from;
	const heading =
		kind === "missing"
			? text.gap.missing(asNumber(details.count) ?? to - from + 1)
			: kind === "changed"
				? text.gap.changed(from, to)
				: kind === "other_log" || kind === "anchor_gone" || kind === "columns"
					? text.gap[kind]
					: kind;
	const when = sameDay(item.at, Date.now())
		? text.gap.today(formatClock(item.at))
		: text.gap.on(formatDate(item.at));
	return (
		<div className="flex gap-2">
			<History aria-hidden className="mt-1 size-4 shrink-0 text-warning" />
			<div className="min-w-0 wrap-anywhere">
				<p className="font-semibold">{heading}</p>
				<p>
					{text.gap.acknowledged(actorName(item), when)}{" "}
					{asText(details.reason)}
				</p>
			</div>
		</div>
	);
}

function gapRows(item: AuditItem): Row[] {
	const { details } = item;
	const rows: Row[] = [];
	const add = (label: string, key: string, format: (n: number) => string) => {
		const value = asNumber(details[key]);
		if (value !== undefined) rows.push([label, format(value)]);
	};
	add(text.details.count, "count", formatCount);
	add(text.gap.from, "from", formatCount);
	add(text.gap.to, "to", formatCount);
	add(text.details.from_at, "from_at", formatExact);
	add(text.details.to_at, "to_at", formatExact);
	return rows;
}

function OpenJob({ id }: { id: string }) {
	// The record outlives the job: the button is for one that is still there.
	const job = useGetJob(id, { query: { retry: false } });
	if (!job.data) return null;
	return (
		<Button asChild variant="outline">
			<Link to="/jobs/$id" params={{ id }} className="no-underline!">
				{text.openJob}
			</Link>
		</Button>
	);
}

type OnFilter = (key: FilterKey, value: string) => void;

const FILTER_CLASS = "h-auto min-h-10 max-w-full py-1 whitespace-normal";

function Expanded({ item, onFilter }: { item: AuditItem; onFilter: OnFilter }) {
	const { actor, object, action, follow, outcome, address } = item;
	const gap = action === "audit.acknowledge_gap";
	const facts = gap ? gapRows(item) : factsOf(item);
	const changes = item.changes.map(readChange);
	// The line under the sentence already says a few plain values in full.
	const table =
		changes.length > SHOWN || changes.some((c) => c.kind !== "value");
	const from: Row[] =
		address && !gap && (facts.length > 0 || table)
			? [[text.address, <span className="font-mono">{address}</span>]]
			: [];
	const rows: Row[] = [
		[text.exactTime, formatExact(shownAt(item))],
		[text.record, <span className="font-mono">{formatCount(item.seq)}</span>],
		...facts,
	];
	const snapshotsHost =
		action === "snapshot.delete" &&
		outcome === "unknown" &&
		object?.exists &&
		object.id
			? object
			: undefined;
	return (
		<div className="flex flex-col gap-4 pt-4">
			{gap && <Gap item={item} />}
			<Facts rows={table ? rows : [...rows, ...from]} />
			{table && (
				<>
					<Diff changes={changes} />
					{from.length > 0 && <Facts rows={from} />}
				</>
			)}
			<div className="flex flex-wrap gap-2">
				{follow?.kind === "job" && <OpenJob id={follow.id} />}
				{snapshotsHost?.id && (
					<Button asChild variant="outline">
						<Link
							to="/hosts/$id"
							params={{ id: snapshotsHost.id }}
							search={{ tab: "snapshots" }}
							className="no-underline!"
						>
							{text.openSnapshots(snapshotsHost.name ?? snapshotsHost.kind)}
						</Link>
					</Button>
				)}
				{actor?.id && (
					<Button
						type="button"
						variant="outline"
						className={FILTER_CLASS}
						onClick={() => onFilter("actor", actor.id as string)}
					>
						<span className="min-w-0 wrap-anywhere">
							{text.recordsBy(actorName(item))}
						</span>
					</Button>
				)}
				{object?.id && object.name && (
					<Button
						type="button"
						variant="outline"
						className={FILTER_CLASS}
						onClick={() => onFilter("object", `${object.kind}:${object.id}`)}
					>
						<span className="min-w-0 wrap-anywhere">
							{text.recordsAbout(object.name)}
						</span>
					</Button>
				)}
			</div>
		</div>
	);
}

export function AuditRecord({
	item,
	onFilter,
}: {
	item: AuditItem;
	onFilter: OnFilter;
}) {
	const [open, setOpen] = useState(false);
	const Chevron = open ? ChevronDown : ChevronRight;
	const Icon = iconOf(item);
	const at = shownAt(item);
	const time = formatClock(at);
	const meta = metaOf(item);
	return (
		<Collapsible asChild open={open} onOpenChange={setOpen}>
			<li
				data-record={item.seq}
				className="grid grid-cols-[1rem_minmax(0,1fr)_2.5rem] items-start gap-x-4 gap-y-1 border-t py-4 text-sm min-[680px]:grid-cols-[3.5rem_1rem_minmax(0,1fr)_auto_2.5rem]"
			>
				<time
					dateTime={new Date(at).toISOString()}
					title={formatDate(at)}
					className="col-start-2 row-start-1 text-muted-foreground tabular-nums min-[680px]:col-start-1"
				>
					{time}
				</time>
				<Icon
					aria-hidden
					className="col-start-1 row-start-1 mt-1 size-4 text-muted-foreground min-[680px]:col-start-2"
				/>
				<div className="col-start-2 min-w-0 min-[680px]:col-start-3 min-[680px]:row-start-1">
					<p data-sentence className="text-base wrap-anywhere">
						<Sentence item={item} />
					</p>
					<Told item={item} open={open} />
					{meta && (
						<p className="mt-1 wrap-anywhere text-muted-foreground">{meta}</p>
					)}
				</div>
				<Outcome outcome={item.outcome} />
				<CollapsibleTrigger asChild>
					<Button
						type="button"
						variant="outline"
						size="icon"
						aria-label={text.showDetails(time)}
						className="col-start-3 row-span-2 row-start-1 min-[680px]:col-start-5 min-[680px]:row-span-1"
					>
						<Chevron aria-hidden />
					</Button>
				</CollapsibleTrigger>
				<CollapsibleContent className="col-span-2 col-start-2 min-w-0 min-[680px]:col-span-3 min-[680px]:col-start-3">
					<Expanded item={item} onFilter={onFilter} />
				</CollapsibleContent>
			</li>
		</Collapsible>
	);
}
