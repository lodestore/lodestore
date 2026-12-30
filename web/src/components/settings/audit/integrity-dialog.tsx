import { useQueryClient } from "@tanstack/react-query";
import {
	Clock,
	History,
	Server,
	ShieldCheck,
	TriangleAlert,
} from "lucide-react";
import { useRef, useState } from "react";
import {
	getGetAuditIntegrityQueryKey,
	useStartAuditCheck,
} from "@/api/gen/endpoints";
import type { AuditIntegrity, IntegrityStore } from "@/api/gen/model";
import { has } from "@/components/settings/audit/audit-record";
import {
	atWhen,
	problemTitle,
	when,
} from "@/components/settings/audit/integrity";
import {
	type Decision,
	StoreChange,
	StoreDecisionDialog,
} from "@/components/settings/audit/store-decision-dialog";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
	Dialog,
	DialogContent,
	DialogDescription,
	DialogFooter,
	DialogHeader,
	DialogTitle,
} from "@/components/ui/dialog";
import { Spinner } from "@/components/ui/spinner";
import { copy } from "@/copy";
import type { StoreState } from "@/copy.audit";
import { failure } from "@/lib/failure";

const text = copy.audit.check;

function summary({ outcome, checked_at, records }: AuditIntegrity) {
	if (checked_at == null) return text.notChecked;
	const verdict =
		outcome === "ok" || outcome === "acknowledged"
			? text.match
			: outcome === "mismatch"
				? text.mismatch
				: text.unconfirmed;
	return text.checked(when(checked_at), records, verdict);
}

/** What one repository confirms, and what can be decided about it. */
function Store({
	store,
	doubted,
	onDecide,
}: {
	store: IntegrityStore;
	/** The log does not match, or its check failed: no repository is shown as a success then. */
	doubted: boolean;
	onDecide: (
		kind: Decision["kind"],
		event: React.MouseEvent<HTMLElement>,
	) => void;
}) {
	const state = store.state as StoreState | null | undefined;
	const lines: React.ReactNode[] = [];
	const facts = {
		since: store.since != null ? when(store.since) : undefined,
		anchorAt: store.anchor_at != null ? when(store.anchor_at) : undefined,
	};
	const versions = store.versions ?? "read";
	const versionWarning = has(text.versions, versions)
		? text.versions[versions]
		: text.versions.refused;
	const unused = state === "not_used";
	const confirmed = state === "confirmed";

	if (unused) {
		const d = store.decision;
		lines.push(text.notUsed(d ? when(d.at) : undefined, d?.name, d?.reason));
	} else {
		if (confirmed) {
			const lock =
				store.object_lock === "on" || store.object_lock === "off"
					? text.lock[store.object_lock]
					: text.lock.unknown;
			lines.push(
				[facts.anchorAt && text.lastAnchor(facts.anchorAt), lock]
					.filter(Boolean)
					.join(" "),
			);
		} else if (state === "store_changed") {
			lines.push(<StoreChange store={store} />);
		} else if (state == null) {
			lines.push(text.notChecked);
		} else {
			lines.push(
				has(text.warnings, state)
					? text.warnings[state](facts)
					: text.unknownState,
			);
		}
		if (versionWarning) lines.push(versionWarning);
		if (store.hidden > 0) lines.push(text.hidden(store.hidden));
		if (state === "partial" && store.strangers > 0)
			lines.push(text.strangers(store.strangers));
	}

	const warns =
		!unused &&
		state != null &&
		(!confirmed || versionWarning !== undefined || store.hidden > 0);
	const Icon = unused
		? Server
		: warns
			? TriangleAlert
			: confirmed
				? doubted
					? Server
					: ShieldCheck
				: Clock;
	const tone = warns
		? "text-warning"
		: confirmed && !doubted
			? "text-success"
			: "text-muted-foreground";
	const decidable = !unused && !confirmed && state != null;

	return (
		<li
			data-store={store.id}
			tabIndex={-1}
			className="grid grid-cols-[1rem_minmax(0,1fr)] gap-x-2 rounded-sm py-2 outline-none focus-visible:ring-2 focus-visible:ring-ring"
		>
			<Icon aria-hidden className={`mt-px size-4 ${tone}`} />
			<span className={`wrap-anywhere ${warns ? "text-warning" : ""}`}>
				{store.name}
			</span>
			<div className="col-start-2 flex min-w-0 flex-col gap-1 wrap-anywhere text-muted-foreground">
				{lines.map((line, i) => (
					<div key={i}>{line}</div>
				))}
			</div>
			{(decidable || unused) && (
				<div className="col-start-2 mt-2 flex flex-wrap gap-2">
					{decidable && state === "store_changed" && store.can_accept && (
						<Button
							type="button"
							variant="outline"
							data-decides={store.id}
							onClick={(event) => onDecide("accept", event)}
						>
							{text.accept}
						</Button>
					)}
					<Button
						// Its own element, so a decision's opener is gone once it turns into the other.
						key={unused ? "again" : "stop"}
						type="button"
						variant="outline"
						data-decides={store.id}
						onClick={(event) => onDecide(unused ? "again" : "stop", event)}
					>
						{unused ? text.again : text.stop}
					</Button>
				</div>
			)}
		</li>
	);
}

function Acknowledged({ data }: { data: AuditIntegrity }) {
	if (data.acknowledged.length === 0) return null;
	return (
		<section className="flex flex-col gap-2">
			<h3 className="font-semibold">{text.acknowledged}</h3>
			<ul className="flex flex-col divide-y">
				{data.acknowledged.map((gap) => (
					<li key={gap.problem} className="flex gap-2 py-2">
						<History
							aria-hidden
							className="mt-px size-4 shrink-0 text-warning"
						/>
						<div className="min-w-0 wrap-anywhere">
							<p className="font-semibold">{problemTitle(gap)}</p>
							<p>
								{copy.audit.gap.acknowledged(
									gap.name ?? text.anAdministrator,
									atWhen(gap.at),
								)}{" "}
								{gap.reason}
							</p>
						</div>
					</li>
				))}
			</ul>
		</section>
	);
}

function Details({
	data,
	stale,
	onClose,
}: {
	data: AuditIntegrity;
	stale: boolean;
	onClose: () => void;
}) {
	const queryClient = useQueryClient();
	const start = useStartAuditCheck();
	const checking = data.running || start.isPending;
	const [decision, setDecision] = useState<Decision>();
	const list = useRef<HTMLUListElement>(null);
	const opener = useRef<HTMLElement>(null);
	const doubted =
		data.outcome === "mismatch" ||
		data.reasons.some((r) => r === "check_failed" || r === "check_stalled");
	const used = data.stores.filter((s) => s.state !== "not_used");

	function check() {
		start.mutate(undefined, {
			onSuccess: () =>
				queryClient.invalidateQueries({
					queryKey: getGetAuditIntegrityQueryKey(),
				}),
		});
	}

	return (
		<>
			{data.stores.length > 0 && (
				<ul ref={list} className="flex flex-col divide-y">
					{data.stores.map((store) => (
						<Store
							key={store.id}
							store={store}
							doubted={doubted}
							onDecide={(kind, event) => {
								opener.current = event.currentTarget;
								setDecision({ id: store.id, kind });
							}}
						/>
					))}
				</ul>
			)}
			<Acknowledged data={data} />
			<p className="text-muted-foreground">
				{text.limit(
					used.length > 0 && used.every((s) => s.state === "confirmed"),
				)}
			</p>
			{stale && !start.error && (
				<Alert variant="destructive" role="alert">
					<AlertDescription>{copy.audit.integrity.loadFailed}</AlertDescription>
				</Alert>
			)}
			{start.error && (
				<Alert variant="destructive" role="alert">
					<AlertDescription>
						{failure(
							start.error,
							copy.errors.submit(text.failed, start.error.message),
						)}
					</AlertDescription>
				</Alert>
			)}
			<DialogFooter>
				<Button type="button" variant="outline" onClick={onClose}>
					{text.close}
				</Button>
				<Button type="button" disabled={checking} onClick={check}>
					{checking && <Spinner />}
					{checking ? text.checking : text.checkNow}
				</Button>
			</DialogFooter>
			<StoreDecisionDialog
				decision={decision}
				stores={data.stores}
				onClose={() => setDecision(undefined)}
				onCloseAutoFocus={(event) => {
					event.preventDefault();
					const button = opener.current;
					if (button?.isConnected) return button.focus();
					// The decision took the button away, and the next check may take
					// the one that replaces it: the row stays.
					const id = button?.dataset.decides;
					list.current
						?.querySelector<HTMLElement>(`[data-store="${id}"]`)
						?.focus();
				}}
			/>
		</>
	);
}

export function IntegrityDialog({
	open,
	data,
	stale,
	onOpenChange,
	onCloseAutoFocus,
}: {
	open: boolean;
	data: AuditIntegrity;
	/** The result could not be asked again. */
	stale: boolean;
	onOpenChange: (open: boolean) => void;
	onCloseAutoFocus: (event: Event) => void;
}) {
	return (
		<Dialog open={open} onOpenChange={onOpenChange}>
			<DialogContent
				showCloseButton={false}
				onCloseAutoFocus={onCloseAutoFocus}
				className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-140"
			>
				<DialogHeader>
					<DialogTitle className="text-2xl">{text.title}</DialogTitle>
					<DialogDescription>{summary(data)}</DialogDescription>
				</DialogHeader>
				<Details
					data={data}
					stale={stale}
					onClose={() => onOpenChange(false)}
				/>
			</DialogContent>
		</Dialog>
	);
}
