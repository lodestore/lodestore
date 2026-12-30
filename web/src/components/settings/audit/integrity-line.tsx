import {
	Clock,
	type LucideIcon,
	ShieldAlert,
	ShieldCheck,
	TriangleAlert,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import {
	useGetAuditIntegrity,
	useGetAuditRetention,
	useListAuditRecords,
} from "@/api/gen/endpoints";
import type { AuditIntegrity } from "@/api/gen/model";
import { AcknowledgeGapDialog } from "@/components/settings/audit/acknowledge-gap-dialog";
import {
	problemBody,
	problemTitle,
	unconfirmedText,
	when,
} from "@/components/settings/audit/integrity";
import { IntegrityDialog } from "@/components/settings/audit/integrity-dialog";
import { RetentionDialog } from "@/components/settings/audit/retention-dialog";
import { Alert, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { copy } from "@/copy";

const text = copy.audit.integrity;
const RUNNING_REFRESH_MS = 2_000;

/** Success is for `ok` and `acknowledged` alone, whatever else the server says. */
function lineOf(
	data: AuditIntegrity,
	head?: number,
): [LucideIcon, tone: string, words: string] {
	const checked = data.checked_at != null ? when(data.checked_at) : "";
	const success = [ShieldCheck, "text-success"] as const;
	if (data.outcome === "ok") {
		const used = data.stores.filter((s) => s.state !== "not_used");
		const confirmed = used.filter((s) => s.state === "confirmed").length;
		return [...success, text.ok(confirmed, used.length, checked)];
	}
	if (data.outcome === "acknowledged")
		return [...success, text.acknowledged(data.acknowledged.length, checked)];
	if (data.outcome === "not_checked")
		return [
			Clock,
			"text-muted-foreground",
			text.notChecked(data.next_at != null ? when(data.next_at) : undefined),
		];
	return [TriangleAlert, "text-warning", unconfirmedText(data, head)];
}

function Line({
	icon: Icon,
	tone,
	words,
	children,
}: {
	icon: LucideIcon;
	tone: string;
	words: string;
	children?: React.ReactNode;
}) {
	return (
		<div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 text-sm">
			<p role="status" className="flex min-w-0 items-start gap-2">
				<Icon aria-hidden className={`mt-px size-4 shrink-0 ${tone}`} />
				<span className="min-w-0 wrap-anywhere">{words}</span>
			</p>
			<div className="flex flex-wrap gap-2">{children}</div>
		</div>
	);
}

function Mismatch({
	data,
	head,
	children,
}: {
	data: AuditIntegrity;
	head?: number;
	children: React.ReactNode;
}) {
	const { problems, more, overflow, stores } = data;
	const [only] = problems;
	return (
		<Alert variant="destructive" role="alert">
			<ShieldAlert aria-hidden />
			<AlertTitle>
				{problems.length > 1
					? text.problems(problems.length, more)
					: only
						? problemTitle(only)
						: text.mismatch}
			</AlertTitle>
			<div className="col-start-2 flex min-w-0 flex-col gap-2 wrap-anywhere text-foreground">
				{overflow && <p>{text.overflow}</p>}
				{problems.length > 1 ? (
					<ul className="flex flex-col divide-y">
						{problems.map((problem) => (
							<li key={problem.id} className="flex flex-col gap-1 py-2">
								<p className="font-semibold">{problemTitle(problem)}</p>
								{problemBody(problem, stores, head).map((line) => (
									<p key={line}>{line}</p>
								))}
							</li>
						))}
					</ul>
				) : (
					only &&
					problemBody(only, stores, head).map((line) => (
						<p key={line}>{line}</p>
					))
				)}
				<div className="flex flex-wrap gap-2 empty:hidden">{children}</div>
			</div>
		</Alert>
	);
}

/** Whether the log can be believed, asked apart from the records themselves. */
export function IntegrityLine() {
	const query = useGetAuditIntegrity({
		query: {
			refetchInterval: (q) =>
				q.state.data?.running ? RUNNING_REFRESH_MS : false,
		},
	});
	const data = query.data;
	// The API does not say where the log ends; the newest record does.
	const head = useListAuditRecords(undefined, {
		query: {
			enabled:
				data !== undefined &&
				(data.reasons[0] === "behind" ||
					data.problems.some((p) => p.kind === "missing")),
		},
	}).data?.items[0]?.seq;

	const canAcknowledge =
		data?.outcome === "mismatch" && data.problems.length > 0 && !data.overflow;
	const [acknowledging, setAcknowledging] = useState(false);
	// A problem that comes later does not open the dialog by itself.
	useEffect(() => {
		if (!canAcknowledge) setAcknowledging(false);
	}, [canAcknowledge]);
	const line = useRef<HTMLDivElement>(null);
	const opener = useRef<HTMLButtonElement>(null);
	const done = useRef(false);
	const [details, setDetails] = useState(false);
	const detailsOpener = useRef<HTMLElement>(null);
	const openDetails = (event: React.MouseEvent<HTMLElement>) => {
		detailsOpener.current = event.currentTarget;
		setDetails(true);
	};
	const detailsButton = (
		<Button variant="outline" onClick={openDetails}>
			{copy.audit.check.open}
		</Button>
	);

	const period = useGetAuditRetention();
	const retention = period.data;
	const [keeping, setKeeping] = useState(false);
	const keptButton = useRef<HTMLButtonElement>(null);
	const kept = retention && (
		<Button ref={keptButton} variant="outline" onClick={() => setKeeping(true)}>
			<Clock aria-hidden />
			{retention.days == null
				? copy.audit.retention.unknown
				: copy.audit.retention.kept(retention.days)}
		</Button>
	);

	let body: React.ReactNode;
	// An earlier result says nothing of now, unless it is a warning.
	if (query.isError && data?.outcome !== "mismatch") {
		body = (
			<Line icon={TriangleAlert} tone="text-warning" words={text.loadFailed}>
				<Button variant="outline" onClick={() => void query.refetch()}>
					{copy.errors.retry}
				</Button>
				{kept}
			</Line>
		);
	} else if (data === undefined) {
		body = <Skeleton className="h-10" />;
	} else if (data.outcome === "mismatch") {
		body = (
			<Mismatch data={data} head={head}>
				{canAcknowledge && (
					<Button
						ref={opener}
						variant="outline"
						onClick={() => {
							done.current = false;
							setAcknowledging(true);
						}}
					>
						{text.acknowledge}
					</Button>
				)}
				{detailsButton}
				{kept}
			</Mismatch>
		);
	} else {
		const [icon, tone, words] = lineOf(data, head);
		body = (
			<Line icon={icon} tone={tone} words={words}>
				{detailsButton}
				{kept}
			</Line>
		);
	}

	return (
		<>
			<div
				ref={line}
				tabIndex={-1}
				data-integrity
				className="flex flex-col gap-2 rounded-lg outline-none focus-visible:ring-2 focus-visible:ring-ring"
			>
				{body}
				{period.isError && !retention && (
					<Line
						icon={TriangleAlert}
						tone="text-warning"
						words={copy.audit.retention.loadFailed}
					>
						<Button variant="outline" onClick={() => void period.refetch()}>
							{copy.errors.retry}
						</Button>
					</Line>
				)}
			</div>
			{data !== undefined && (
				<AcknowledgeGapDialog
					open={acknowledging && canAcknowledge}
					data={data}
					head={head}
					onDetails={openDetails}
					onCancel={() => setAcknowledging(false)}
					onDone={() => {
						done.current = true;
						setAcknowledging(false);
					}}
					onCloseAutoFocus={(event) => {
						event.preventDefault();
						const button = opener.current;
						if (!done.current && button?.isConnected) button.focus();
						else line.current?.focus();
					}}
				/>
			)}
			{retention !== undefined && (
				<RetentionDialog
					open={keeping}
					retention={retention}
					onOpenChange={setKeeping}
					onDetails={openDetails}
					onCloseAutoFocus={(event) => {
						event.preventDefault();
						const button = keptButton.current;
						if (button?.isConnected) button.focus();
						else line.current?.focus();
					}}
				/>
			)}
			{data !== undefined && (
				<IntegrityDialog
					open={details}
					data={data}
					stale={query.isError}
					onOpenChange={setDetails}
					onCloseAutoFocus={(event) => {
						event.preventDefault();
						const button = detailsOpener.current;
						if (button?.isConnected) button.focus();
						else line.current?.focus();
					}}
				/>
			)}
		</>
	);
}
