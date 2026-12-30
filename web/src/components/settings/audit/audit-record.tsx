import { Link } from "@tanstack/react-router";
import {
	Ban,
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
import { Fragment, type ReactNode } from "react";
import type { AuditItem } from "@/api/gen/model";
import { PathText } from "@/components/path-text";
import { copy } from "@/copy";
import type { Phrase } from "@/copy.audit";
import {
	formatClock,
	formatDate,
	formatDateTime,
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

const sameDay = (a: number, b: number) =>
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

const has = <T extends object>(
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
		if (TIMES.has(field)) return formatDateTime(value);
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
function Told({ item }: { item: AuditItem }) {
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
	const given =
		action.startsWith("audit.") && asText(details.reason as unknown);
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

export function AuditRecord({ item }: { item: AuditItem }) {
	const Icon = iconOf(item);
	const at = shownAt(item);
	const time = formatClock(at);
	const meta = metaOf(item);
	return (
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
				<Told item={item} />
				{meta && (
					<p className="mt-1 wrap-anywhere text-muted-foreground">{meta}</p>
				)}
			</div>
			<Outcome outcome={item.outcome} />
		</li>
	);
}
