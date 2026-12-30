import type {
	AuditIntegrity,
	IntegrityProblem,
	IntegrityStore,
} from "@/api/gen/model";
import { sameDay } from "@/components/settings/audit/audit-record";
import { copy } from "@/copy";
import type { IntegrityReason, ReasonFacts } from "@/copy.audit";
import { formatClock, formatMoment, formatMonthDay } from "@/lib/format";

const text = copy.audit.integrity;

/** `today, 03:00` or `Dec 26, 09:00`. */
export const when = (ms: number) =>
	sameDay(ms, Date.now()) ? text.today(formatClock(ms)) : formatMoment(ms);

/** `today at 14:00` or `on Dec 26 at 14:00`, inside a sentence. */
export const atWhen = (ms: number) =>
	sameDay(ms, Date.now())
		? copy.audit.gap.today(formatClock(ms))
		: text.onAt(formatMonthDay(ms), formatClock(ms));

/** The heading of a problem, also of an acknowledged one. */
export function problemTitle({
	kind,
	from,
	to,
	count,
}: {
	kind: string;
	from: number;
	to: number;
	count?: number | null;
}) {
	const gap = copy.audit.gap;
	if (kind === "missing") return gap.missing(count ?? to - from + 1);
	if (kind === "changed") return gap.changed(from, to);
	if (kind === "other_log" || kind === "anchor_gone" || kind === "columns")
		return gap[kind];
	return text.mismatch;
}

const nameOf = (stores: IntegrityStore[], id?: string | null) =>
	stores.find((s) => s.id === id)?.name;

/** The paragraphs under the heading of a problem; `head` is the newest record. */
export function problemBody(
	problem: IntegrityProblem,
	stores: IntegrityStore[],
	head?: number,
): string[] {
	const { kind, from, to, anchor, to_at } = problem;
	const named = nameOf(stores, problem.store);
	const repo = named ?? text.aRepository;
	const shown = problem.store != null && anchor != null;
	const body: string[] = [];
	if (kind === "missing") {
		if (shown && to_at != null) {
			const covered = text.covers(repo, atWhen(to_at), anchor);
			// Only a log cut short says where it ends: before the gap, as what was
			// recorded since takes the lost numbers again.
			body.push(
				head !== undefined && head < anchor && to === anchor
					? `${covered} ${text.endsAt(from - 1)}`
					: covered,
			);
		}
		body.push(text.restoredOrRemoved);
	} else if (kind === "changed") {
		if (shown) body.push(text.shownBy(repo, anchor));
	} else if (kind === "other_log") {
		// The name keeps its case; only the stand-in starts the sentence.
		body.push(text.otherLog(named ?? text.someRepository, to));
	} else if (kind === "anchor_gone") {
		body.push(text.anchorGone(repo, from));
	} else if (kind === "columns") {
		body.push(text.columns(problem.records, problem.count ?? 0, problem.from));
	}
	if (problem.other_server) body.push(text.otherServer);
	return body;
}

/** What the line says when nothing confirms the log; the first reason is shown. */
export function unconfirmedText(data: AuditIntegrity, head?: number) {
	const reason = data.reasons[0] ?? "";
	if (!Object.hasOwn(text.reasons, reason)) return text.notConfirmed;
	const store = data.stores.find((s) => s.state === reason);
	const facts: ReasonFacts = {
		repo: store?.name ?? text.aRepository,
		since: store?.since != null ? when(store.since) : undefined,
		blocked: Boolean(store?.detail),
		anchorAt: store?.anchor_at != null ? when(store.anchor_at) : undefined,
		newer:
			head !== undefined && store?.anchor_record != null
				? Math.max(0, head - store.anchor_record) || undefined
				: undefined,
		checkedAt: data.checked_at != null ? when(data.checked_at) : undefined,
		change: store?.change,
		sameAddress: Boolean(
			store?.old_address && store.old_address === store.address,
		),
	};
	return text.reasons[reason as IntegrityReason](facts);
}
