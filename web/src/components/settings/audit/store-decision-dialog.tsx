import { useQueryClient } from "@tanstack/react-query";
import { TriangleAlert } from "lucide-react";
import { useEffect, useState } from "react";
import {
	getGetAuditIntegrityQueryKey,
	getListAuditRecordsQueryKey,
	useDecideAuditRepository,
} from "@/api/gen/endpoints";
import type { IntegrityStore } from "@/api/gen/model";
import { PathText } from "@/components/path-text";
import { ReasonField } from "@/components/settings/audit/acknowledge-gap-dialog";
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
import { failure } from "@/lib/failure";

const text = copy.audit.decision;
const words = copy.audit.check;

export type Decision = { id: string; kind: "accept" | "stop" | "again" };

/** Shown the same as before, though the database says something else of it. */
const sameAddress = (store: IntegrityStore) =>
	store.old_address != null && store.old_address === store.address;

function Address({ label, value }: { label: string; value: string }) {
	return (
		<div>
			{label} <PathText value={value} />
		</div>
	);
}

/** What changed of a repository; the new address never stands without the old one that is known. */
export function StoreChange({ store }: { store: IntegrityStore }) {
	const { change, old_address: was, address: now } = store;
	const same = sameAddress(store);
	const both = was && !same && <Address label={words.was} value={was} />;
	const current = now && <Address label={words.now} value={now} />;
	// One not in use has no `change`: its address may be the same, or never known.
	if (change == null && !was && now) return words.notKnown;
	if (change === "key" || change === "contents") {
		return was && !same ? (
			<>
				<div>{words.otherKeyMoved}</div>
				{both}
				{current}
			</>
		) : (
			words.otherKey
		);
	}
	if (change === "missing")
		return (
			<>
				{was && <Address label={words.was} value={was} />}
				<div>{words.gone}</div>
			</>
		);
	return (
		<>
			{change === "moved" && same && <div>{words.settingsChanged}</div>}
			{both}
			{current}
			{change === "unknown" && <div>{words.outside}</div>}
			{change === "lost" && <div>{words.lostList}</div>}
			{change !== "moved" && change !== "unknown" && change !== "lost" && (
				<div>{words.otherChange}</div>
			)}
		</>
	);
}

function DecisionForm({
	kind,
	store,
	onClose,
}: {
	kind: Decision["kind"];
	store: IntegrityStore;
	onClose: () => void;
}) {
	const queryClient = useQueryClient();
	const decide = useDecideAuditRepository();
	const [reason, setReason] = useState("");
	const [submitted, setSubmitted] = useState(false);
	const { error } = decide;
	// Using one again trusts the address it has now just as accepting does.
	const trusts = kind === "accept" || (kind === "again" && !!store.address);
	const offered = kind !== "accept" || store.can_accept;

	function submit(event: React.FormEvent) {
		event.preventDefault();
		if (decide.isPending || !offered) return;
		setSubmitted(true);
		if (!reason.trim()) return;
		decide.mutate(
			{
				data: {
					store: store.id,
					use: kind !== "stop",
					reason: reason.trim(),
					place: store.place,
				},
			},
			{
				onSuccess: (next) => {
					queryClient.setQueryData(getGetAuditIntegrityQueryKey(), next);
					void queryClient.invalidateQueries({
						queryKey: getListAuditRecordsQueryKey(),
					});
					onClose();
				},
				onError: (failed) => {
					if (failed.code === "integrity_changed")
						void queryClient.invalidateQueries({
							queryKey: getGetAuditIntegrityQueryKey(),
						});
				},
			},
		);
	}

	return (
		<form onSubmit={submit} noValidate className="flex flex-col gap-6">
			{trusts && (
				<>
					<div className="flex flex-col gap-1 wrap-anywhere">
						<StoreChange store={store} />
					</div>
					<Alert role="alert">
						<TriangleAlert aria-hidden className="text-warning" />
						<AlertDescription className="text-foreground">
							{store.change === "moved" && !sameAddress(store)
								? text.moved
								: text.changed}
						</AlertDescription>
					</Alert>
				</>
			)}
			<ReasonField
				value={reason}
				onChange={setReason}
				missing={submitted && !reason.trim()}
			/>
			{error && (
				<Alert variant="destructive" role="alert">
					<AlertDescription>
						{error.code === "integrity_changed"
							? text.changedAgain
							: error.status === 422
								? error.message
								: failure(
										error,
										copy.errors.submit(text.failed, error.message),
									)}
					</AlertDescription>
				</Alert>
			)}
			<DialogFooter>
				<Button
					type="button"
					variant="outline"
					disabled={decide.isPending}
					onClick={onClose}
				>
					{text.cancel}
				</Button>
				{offered && (
					<Button type="submit" disabled={decide.isPending}>
						{decide.isPending && <Spinner />}
						{text[kind].confirm}
					</Button>
				)}
			</DialogFooter>
		</form>
	);
}

export function StoreDecisionDialog({
	decision,
	stores,
	onClose,
	onCloseAutoFocus,
}: {
	decision: Decision | undefined;
	stores: IntegrityStore[];
	onClose: () => void;
	onCloseAutoFocus: (event: Event) => void;
}) {
	const store = stores.find((s) => s.id === decision?.id);
	// Someone else may have decided while the dialog was open.
	const over =
		decision !== undefined &&
		(!store || (decision.kind === "accept" && !store.change));
	useEffect(() => {
		if (over) onClose();
	}, [over, onClose]);
	const kind = decision?.kind;
	const view =
		kind === "accept" && store && sameAddress(store)
			? { ...text.accept, ...text.settings }
			: kind && text[kind];

	return (
		<Dialog
			open={decision !== undefined && !over}
			onOpenChange={(next) => !next && onClose()}
		>
			<DialogContent
				showCloseButton={false}
				onCloseAutoFocus={onCloseAutoFocus}
				className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-140"
			>
				{kind && view && store && (
					<>
						<DialogHeader>
							<DialogTitle className="text-2xl wrap-anywhere">
								{view.title(store.name)}
							</DialogTitle>
							<DialogDescription>{view.body}</DialogDescription>
						</DialogHeader>
						<DecisionForm kind={kind} store={store} onClose={onClose} />
					</>
				)}
			</DialogContent>
		</Dialog>
	);
}
