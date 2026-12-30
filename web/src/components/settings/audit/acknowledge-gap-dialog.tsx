import { useQueryClient } from "@tanstack/react-query";
import { Download, History } from "lucide-react";
import { useState } from "react";
import {
	getGetAuditIntegrityQueryKey,
	getListAuditRecordsQueryKey,
	useAcknowledgeAuditGap,
} from "@/api/gen/endpoints";
import type { AuditIntegrity, IntegrityProblem } from "@/api/gen/model";
import { RowField } from "@/components/policies/form-field";
import {
	problemBody,
	problemTitle,
} from "@/components/settings/audit/integrity";
import {
	type Consequence,
	Consequences,
} from "@/components/settings/users/user-action-dialogs";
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
import { Input } from "@/components/ui/input";
import { Spinner } from "@/components/ui/spinner";
import { copy } from "@/copy";
import { failure } from "@/lib/failure";
import { formatMoment } from "@/lib/format";

const text = copy.audit.acknowledge;

const REASON_MAX = 500;

/** Why, for the record; `missing` marks an empty one after a try to send it. */
export function ReasonField({
	value,
	onChange,
	missing,
	helper,
}: {
	value: string;
	onChange: (value: string) => void;
	missing: boolean;
	helper?: string;
}) {
	return (
		<RowField
			label={text.reason}
			helper={helper}
			error={missing ? text.reasonMissing : undefined}
		>
			{(a11y) => (
				<Input
					{...a11y}
					name="reason"
					required
					maxLength={REASON_MAX}
					autoComplete="off"
					className="h-10"
					value={value}
					onChange={(event) => onChange(event.target.value)}
				/>
			)}
		</RowField>
	);
}

/** One line of what is acknowledged. */
function Gap({
	problem,
	data,
	head,
}: {
	problem: IntegrityProblem;
	data: AuditIntegrity;
	head?: number;
}) {
	const { kind, from, to, from_at, to_at } = problem;
	if (kind === "missing") {
		const moments =
			from_at != null && to_at != null
				? copy.audit.range(formatMoment(from_at), formatMoment(to_at))
				: undefined;
		return text.lost(from, to, moments);
	}
	return (
		<>
			<span className="block font-semibold">{problemTitle(problem)}</span>
			{problemBody(problem, data.stores, head).map((line) => (
				<span key={line} className="block">
					{line}
				</span>
			))}
		</>
	);
}

function AcknowledgeForm({
	data,
	head,
	onCancel,
	onDone,
	onDetails,
}: {
	data: AuditIntegrity;
	head?: number;
	onCancel: () => void;
	onDone: () => void;
	onDetails: (event: React.MouseEvent<HTMLElement>) => void;
}) {
	const queryClient = useQueryClient();
	const acknowledge = useAcknowledgeAuditGap();
	const [reason, setReason] = useState("");
	const [submitted, setSubmitted] = useState(false);
	const { error } = acknowledge;

	function submit(event: React.FormEvent) {
		event.preventDefault();
		if (acknowledge.isPending) return;
		setSubmitted(true);
		if (!reason.trim()) return;
		acknowledge.mutate(
			{
				data: {
					// Exactly what is on screen: the server takes no other set.
					problems: data.problems.map((p) => p.id),
					reason: reason.trim(),
				},
			},
			{
				onSuccess: (next) => {
					queryClient.setQueryData(getGetAuditIntegrityQueryKey(), next);
					void queryClient.invalidateQueries({
						queryKey: getListAuditRecordsQueryKey(),
					});
					onDone();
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
			<Consequences
				items={[
					...data.problems.map(
						(problem): Consequence => [
							History,
							<Gap
								key={problem.id}
								problem={problem}
								data={data}
								head={head}
							/>,
						],
					),
					[Download, text.compare],
				]}
			/>
			<ReasonField
				value={reason}
				onChange={setReason}
				missing={submitted && !reason.trim()}
				helper={text.reasonHelp}
			/>
			{error && (
				<Alert variant="destructive" role="alert">
					<AlertDescription className="flex flex-col items-start gap-2">
						{error.code === "integrity_changed"
							? text.changed
							: error.code === "repository_required"
								? error.message
								: failure(
										error,
										copy.errors.submit(text.failed, error.message),
									)}
						{error.code === "repository_required" && (
							<Button
								type="button"
								variant="outline"
								className="text-foreground"
								onClick={onDetails}
							>
								{copy.audit.check.open}
							</Button>
						)}
					</AlertDescription>
				</Alert>
			)}
			<DialogFooter>
				<Button
					type="button"
					variant="outline"
					disabled={acknowledge.isPending}
					onClick={onCancel}
				>
					{text.cancel}
				</Button>
				<Button type="submit" disabled={acknowledge.isPending}>
					{acknowledge.isPending && <Spinner />}
					{text.confirm}
				</Button>
			</DialogFooter>
		</form>
	);
}

export function AcknowledgeGapDialog({
	open,
	data,
	head,
	onCancel,
	onDone,
	onDetails,
	onCloseAutoFocus,
}: {
	open: boolean;
	data: AuditIntegrity;
	head?: number;
	onCancel: () => void;
	onDone: () => void;
	onDetails: (event: React.MouseEvent<HTMLElement>) => void;
	onCloseAutoFocus: (event: Event) => void;
}) {
	return (
		<Dialog open={open} onOpenChange={(next) => !next && onCancel()}>
			<DialogContent
				showCloseButton={false}
				onCloseAutoFocus={onCloseAutoFocus}
				className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-140"
			>
				<DialogHeader>
					<DialogTitle className="text-2xl">{text.title}</DialogTitle>
					<DialogDescription>
						{data.more ? text.bodyMore : text.body}
					</DialogDescription>
				</DialogHeader>
				<AcknowledgeForm
					data={data}
					head={head}
					onCancel={onCancel}
					onDone={onDone}
					onDetails={onDetails}
				/>
			</DialogContent>
		</Dialog>
	);
}
