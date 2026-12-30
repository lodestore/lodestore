import { useQueryClient } from "@tanstack/react-query";
import { TriangleAlert } from "lucide-react";
import { useEffect, useState } from "react";
import {
	getGetAuditIntegrityQueryKey,
	getGetAuditRetentionQueryKey,
	getListAuditRecordsQueryKey,
	usePreviewAuditRetention,
	useSetAuditRetention,
} from "@/api/gen/endpoints";
import type { AuditRetention } from "@/api/gen/model";
import { TextWithPaths } from "@/components/path-text";
import { RowField } from "@/components/policies/form-field";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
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
import { formatDate } from "@/lib/format";

const text = copy.audit.retention;
const MIN_DAYS = 90;
const MAX_DAYS = 3650;
const PREVIEW_DEBOUNCE_MS = 300;

function RetentionForm({
	retention,
	onClose,
	onDetails,
}: {
	retention: AuditRetention;
	onClose: () => void;
	onDetails: (event: React.MouseEvent<HTMLElement>) => void;
}) {
	const queryClient = useQueryClient();
	const put = useSetAuditRetention();
	const current = retention.days ?? undefined;
	const [value, setValue] = useState(current?.toString() ?? "");
	const [submitted, setSubmitted] = useState(false);
	const typed = /^\d+$/.test(value.trim()) ? Number(value) : undefined;
	const days =
		typed !== undefined && typed >= MIN_DAYS && typed <= MAX_DAYS
			? typed
			: undefined;
	// With no period to compare with, any new one may delete records.
	const shortening =
		days !== undefined && (current === undefined || days < current);

	const [asked, setAsked] = useState(days);
	useEffect(() => {
		const timer = setTimeout(() => setAsked(days), PREVIEW_DEBOUNCE_MS);
		return () => clearTimeout(timer);
	}, [days]);
	const preview = usePreviewAuditRetention(
		{ days: asked ?? MIN_DAYS },
		{ query: { enabled: shortening && asked === days } },
	);
	const counted = shortening && asked === days ? preview.data : undefined;
	const blocked =
		put.isPending ||
		(days !== undefined && days === current) ||
		(shortening && counted === undefined);

	function submit(event: React.FormEvent) {
		event.preventDefault();
		if (blocked) return;
		setSubmitted(true);
		if (days === undefined) return;
		put.mutate(
			{ data: { days } },
			{
				onSuccess: () => {
					for (const queryKey of [
						getGetAuditRetentionQueryKey(),
						getGetAuditIntegrityQueryKey(),
						getListAuditRecordsQueryKey(),
					])
						void queryClient.invalidateQueries({ queryKey });
					onClose();
				},
			},
		);
	}

	const { error } = put;

	return (
		<form onSubmit={submit} noValidate className="flex flex-col gap-6">
			{retention.problem && (
				<Alert role="alert">
					<TriangleAlert aria-hidden className="text-warning" />
					<AlertDescription className="flex flex-col items-start gap-2 text-foreground">
						<p>
							<TextWithPaths text={retention.problem} />
						</p>
						<p>
							{text.records(
								retention.records,
								retention.oldest_at != null
									? formatDate(retention.oldest_at)
									: undefined,
							)}
						</p>
						<Button type="button" variant="outline" onClick={onDetails}>
							{copy.audit.check.open}
						</Button>
					</AlertDescription>
				</Alert>
			)}
			<RowField
				label={text.days}
				helper={text.daysHelp}
				error={submitted && days === undefined ? text.daysInvalid : undefined}
			>
				{(a11y) => (
					<Input
						{...a11y}
						name="days"
						inputMode="numeric"
						autoComplete="off"
						className="h-10 font-mono"
						value={value}
						onChange={(event) => setValue(event.target.value)}
					/>
				)}
			</RowField>
			{counted !== undefined && counted.records > 0 && (
				<Alert role="alert">
					<TriangleAlert aria-hidden className="text-warning" />
					<AlertTitle>{text.deleted(counted.records)}</AlertTitle>
					<AlertDescription className="text-foreground">
						{text.older(counted.records, formatDate(counted.before))}
					</AlertDescription>
				</Alert>
			)}
			{shortening && asked === days && preview.isError && (
				<Alert variant="destructive" role="alert">
					<AlertDescription className="flex items-center justify-between gap-4">
						{text.countFailed}
						<Button
							type="button"
							variant="outline"
							size="sm"
							onClick={() => void preview.refetch()}
						>
							{copy.errors.retry}
						</Button>
					</AlertDescription>
				</Alert>
			)}
			{error && (
				<Alert variant="destructive" role="alert">
					<AlertDescription>
						{error.code === "repository_required"
							? error.message
							: failure(error, copy.errors.submit(text.failed, error.message))}
					</AlertDescription>
				</Alert>
			)}
			<DialogFooter>
				<Button
					type="button"
					variant="outline"
					disabled={put.isPending}
					onClick={onClose}
				>
					{text.cancel}
				</Button>
				<Button type="submit" disabled={blocked}>
					{put.isPending && <Spinner />}
					{days === undefined ? text.save : text.keep(days)}
				</Button>
			</DialogFooter>
		</form>
	);
}

export function RetentionDialog({
	open,
	retention,
	onOpenChange,
	onDetails,
	onCloseAutoFocus,
}: {
	open: boolean;
	retention: AuditRetention;
	onOpenChange: (open: boolean) => void;
	onDetails: (event: React.MouseEvent<HTMLElement>) => void;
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
					<DialogDescription>{text.body}</DialogDescription>
				</DialogHeader>
				<RetentionForm
					retention={retention}
					onClose={() => onOpenChange(false)}
					onDetails={onDetails}
				/>
			</DialogContent>
		</Dialog>
	);
}
