import {
	Box,
	Copy,
	Monitor,
	RotateCcw,
	ShieldAlert,
	ShieldQuestion,
	Snowflake,
	TriangleAlert,
} from "lucide-react";
import { Fragment, memo, useRef, useState } from "react";
import { toast } from "sonner";
import {
	useContainerPreview,
	useDbFacts,
	useVmFacts,
} from "@/api/gen/endpoints";
import type { ContainerFacts, RestoreSnapshot, VmFacts } from "@/api/gen/model";
import { ContainerRestoreDialog } from "@/components/restore/container-restore-dialog";
import { DbRestoreDialog } from "@/components/restore/db-restore-dialog";
import {
	dbFacts,
	type FactProps,
	NonTxAlert,
} from "@/components/restore/db-snapshot";
import { SnapshotDateLink } from "@/components/restore/vm-disks-table";
import { VmRestoreDialog } from "@/components/restore/vm-restore-dialog";
import { SnapshotActionsMenu } from "@/components/snapshots/snapshot-actions-menu";
import {
	type SnapshotAction,
	SnapshotDialogs,
} from "@/components/snapshots/snapshot-dialogs";
import {
	isPendingVerification,
	PolicyDeletedBadge,
	ProvenanceBadge,
	SuspiciousBadge,
	suspicionReasons,
} from "@/components/snapshots/suspicious-badge";
import { UnreliableBadge } from "@/components/snapshots/unreliable-badge";
import { StatusBadge } from "@/components/status-badge";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { copy } from "@/copy";
import { copyText } from "@/lib/clipboard";
import {
	formatBytes,
	formatCount,
	formatDateTime,
	formatMonthDay,
} from "@/lib/format";
import { useCan } from "@/lib/session";
import { shortId, snapshotFiles, snapshotSource } from "@/lib/snapshot";
import { cn } from "@/lib/utils";

function Fact({ label, value, icon: Icon, warn, mono, note }: FactProps) {
	return (
		<div className="flex min-w-0 max-w-full flex-col">
			<dt className="text-sm font-semibold text-muted-foreground">{label}</dt>
			<dd
				className={cn(
					"flex min-w-0 items-center gap-1 tabular-nums wrap-anywhere",
					mono && "font-mono",
				)}
			>
				{Icon && (
					<Icon
						aria-hidden
						className={cn(
							"size-4 shrink-0",
							warn ? "text-warning" : "text-muted-foreground",
						)}
					/>
				)}
				{value}
			</dd>
			{note && (
				<dd className="text-sm text-muted-foreground wrap-anywhere">{note}</dd>
			)}
		</div>
	);
}

const vmText = copy.restore.vm;

function vmFacts(facts: VmFacts) {
	const rows: FactProps[] = [
		{
			label: vmText.source,
			value: vmText.title(facts.vmid, facts.name),
			icon: Monitor,
		},
		{
			label: vmText.modeLabel,
			value: vmText.mode[facts.mode] ?? facts.mode,
		},
	];
	if (facts.mode !== "stop") {
		const frozen = facts.fs_freeze;
		rows.push({
			label: vmText.facts.fileSystems,
			value:
				frozen === "frozen"
					? vmText.facts.frozen
					: frozen === "failed"
						? vmText.facts.notFrozen
						: frozen === "disabled"
							? vmText.facts.freezeDisabled
							: vmText.facts.noAgent,
			icon:
				frozen === "frozen"
					? Snowflake
					: frozen === "failed"
						? TriangleAlert
						: undefined,
			warn: frozen === "failed",
		});
	}
	const verification =
		facts.role === "verification" ? facts.verification : null;
	if (verification) {
		const checked = formatCount(verification.checked);
		const total = formatCount(verification.total);
		const result = {
			matched: vmText.facts.matched(checked, total),
			partial: vmText.facts.partial(checked, total),
			mismatch: vmText.facts.mismatch,
		}[verification.result as "matched" | "partial" | "mismatch"];
		rows.push({
			label: vmText.facts.verification,
			value: result ?? vmText.facts.inconclusive,
			icon: verification.result === "partial" ? TriangleAlert : undefined,
			warn: verification.result === "partial",
		});
	}
	rows.push({
		label: vmText.facts.readLabel,
		value: vmText.facts.read(
			formatBytes(facts.read_bytes),
			formatBytes(facts.size_bytes),
		),
	});
	return rows;
}

function UnreliableAlert({ facts, host }: { facts: VmFacts; host: string }) {
	const unreliable = facts.unreliable;
	if (!unreliable) return null;
	const t = vmText.unreliable;
	const from =
		unreliable.from_time != null
			? formatMonthDay(unreliable.from_time)
			: undefined;
	return (
		<Alert role="status">
			<TriangleAlert aria-hidden className="text-warning" />
			<AlertTitle>{t.title(unreliable.disk)}</AlertTitle>
			<AlertDescription>
				{unreliable.safe.length === 0 ? (
					t.bodyNoRange
				) : (
					<>
						{t.found(formatMonthDay(unreliable.found_at))}{" "}
						{t.marked(unreliable.marked, unreliable.disk, from)} {t.kept}{" "}
						{t.safeCopy}{" "}
						{unreliable.safe.map((ref, index) => (
							<Fragment key={ref.id}>
								{index > 0 && ` ${t.or} `}
								<SnapshotDateLink host={host} id={ref.id} time={ref.time} />
							</Fragment>
						))}
						.
					</>
				)}
			</AlertDescription>
		</Alert>
	);
}

const containerText = copy.restore.header;

function containerFacts(facts: ContainerFacts) {
	const mode = containerText.mode as Record<string, string | undefined>;
	return [
		{
			label: containerText.source,
			value: containerText.container(facts.vmid, facts.name),
			icon: Box,
		},
		{ label: containerText.modeLabel, value: mode[facts.mode] ?? facts.mode },
		{
			label: containerText.volumes,
			value: facts.volumes
				.map((v) => containerText.volume(v.key, formatBytes(v.size_bytes)))
				.join(" · "),
		},
		{
			label: containerText.userIds.label,
			value: facts.unprivileged
				? containerText.userIds.unprivileged(facts.root_host_uid)
				: containerText.userIds.privileged,
		},
	];
}

export const SnapshotHeader = memo(function SnapshotHeader({
	snapshot,
}: {
	snapshot?: RestoreSnapshot;
}) {
	const [action, setAction] = useState<SnapshotAction>();
	const [restoring, setRestoring] = useState(false);
	const restoreButton = useRef<HTMLButtonElement>(null);
	const can = useCan();
	const isContainer = snapshot?.source_type === "proxmox-ct";
	const container = useContainerPreview(snapshot?.id ?? "", undefined, {
		query: { enabled: isContainer && can("restore:preview") },
	}).data;
	const isVm = snapshot?.source_type === "proxmox-vm";
	const vm = useVmFacts(snapshot?.id ?? "", {
		query: { enabled: isVm },
	}).data;
	const isDb =
		snapshot?.source_type === "postgres" || snapshot?.source_type === "mysql";
	const db = useDbFacts(snapshot?.id ?? "", {
		query: { enabled: isDb },
	}).data;
	if (snapshot === undefined) {
		return (
			<div
				aria-hidden
				className="flex flex-wrap items-center justify-between gap-4 rounded-lg border bg-card p-4"
			>
				<div className="flex flex-col gap-2">
					<Skeleton className="h-6 w-48" />
					<Skeleton className="h-4 w-32" />
				</div>
				<Skeleton className="h-10 w-72" />
			</div>
		);
	}
	const reasons = suspicionReasons(snapshot);
	const mayRestore = can(isDb ? "restore:db" : "restore:guest");
	return (
		<div className="flex flex-col gap-4">
			<div className="flex flex-col gap-2 rounded-lg border bg-card p-4">
				<div className="flex flex-wrap items-start gap-4 min-[680px]:flex-nowrap min-[680px]:justify-between">
					<div className="contents min-[680px]:flex min-[680px]:min-w-0 min-[680px]:flex-1 min-[680px]:flex-wrap min-[680px]:items-center min-[680px]:justify-between min-[680px]:gap-4">
						<div className="flex min-w-0 basis-full flex-col min-[680px]:basis-auto">
							<div className="flex flex-wrap items-center gap-2">
								<h2 className="text-base font-semibold">
									{copy.restore.header.title}{" "}
									<span className="font-mono font-normal">
										{shortId(snapshot.id)}
									</span>
								</h2>
								<Button
									type="button"
									variant="ghost"
									size="icon-xs"
									aria-label={copy.restore.header.copyId}
									onClick={async () => {
										if (await copyText(snapshot.id)) {
											toast.success(copy.common.copied);
										}
									}}
								>
									<Copy aria-hidden />
								</Button>
								<ProvenanceBadge snapshot={snapshot} />
								{snapshot.suspicious && <SuspiciousBadge snapshot={snapshot} />}
								{snapshot.unreliable && <UnreliableBadge />}
								{snapshot.incomplete && (
									<StatusBadge status="warning">
										{copy.restore.header.incomplete}
									</StatusBadge>
								)}
								{snapshot.policy_deleted && <PolicyDeletedBadge />}
							</div>
							<p className="text-sm text-muted-foreground">
								{formatDateTime(snapshot.time)}
							</p>
						</div>
						<dl className="order-last flex basis-full flex-wrap gap-6 min-[680px]:order-none min-[680px]:basis-auto">
							{isContainer && container ? (
								containerFacts(container).map((fact) => (
									<Fact key={fact.label} {...fact} />
								))
							) : isVm && vm ? (
								vmFacts(vm).map((fact) => <Fact key={fact.label} {...fact} />)
							) : isDb && db ? (
								dbFacts(db).map((fact) => <Fact key={fact.label} {...fact} />)
							) : isDb ? (
								<Skeleton aria-hidden className="h-10 w-64" />
							) : (
								<Fact
									label={copy.restore.header.source}
									value={snapshotSource(snapshot)}
								/>
							)}
							{!isDb && (
								<Fact
									label={copy.restore.header.size}
									value={formatBytes(snapshot.stats.bytes_total)}
								/>
							)}
							{!isContainer && !isVm && !isDb && (
								<Fact
									label={copy.restore.header.files}
									value={formatCount(snapshotFiles(snapshot))}
								/>
							)}
						</dl>
					</div>
					{isContainer && mayRestore && (
						<Button
							ref={restoreButton}
							type="button"
							onClick={() => setRestoring(true)}
						>
							<RotateCcw aria-hidden />
							{copy.restore.container.open}
						</Button>
					)}
					{isVm && mayRestore && (
						<Button
							ref={restoreButton}
							type="button"
							variant={snapshot.unreliable ? "outline" : "default"}
							onClick={() => setRestoring(true)}
						>
							<RotateCcw aria-hidden />
							{vmText.open}
						</Button>
					)}
					{isDb && mayRestore && (
						<Button
							ref={restoreButton}
							type="button"
							onClick={() => setRestoring(true)}
						>
							<RotateCcw aria-hidden />
							{copy.restore.db.open}
						</Button>
					)}
					<SnapshotActionsMenu snapshot={snapshot} onAction={setAction} />
				</div>
				{snapshot.incomplete && (
					<p className="text-sm text-muted-foreground">
						{copy.restore.header.incompleteBody}
					</p>
				)}
			</div>
			{snapshot.verified_by == null && !isPendingVerification(snapshot) && (
				<Alert role="status">
					<ShieldQuestion aria-hidden className="text-warning" />
					<AlertTitle>{copy.restore.header.unverifiedTitle}</AlertTitle>
					<AlertDescription>
						{copy.restore.header.unverifiedBody}
					</AlertDescription>
				</Alert>
			)}
			{isDb && db && <NonTxAlert facts={db} />}
			{isVm && vm && snapshot.unreliable && (
				<UnreliableAlert facts={vm} host={snapshot.host_key} />
			)}
			{snapshot.suspicious && (
				<Alert role="status">
					<ShieldAlert aria-hidden className="text-warning" />
					<AlertTitle>{copy.restore.header.suspiciousTitle}</AlertTitle>
					<AlertDescription className="flex flex-col gap-2">
						{reasons.length > 0 && (
							<ul className="flex flex-col gap-1 wrap-anywhere">
								{reasons.map((reason, index) => (
									<li key={`${index}-${reason}`}>{reason}</li>
								))}
							</ul>
						)}
						<p>{copy.restore.header.suspiciousBody}</p>
						{can("snapshots:delete") && (
							<div className="flex flex-wrap gap-2">
								<Button
									type="button"
									variant="outline"
									size="sm"
									onClick={() => setAction("clear")}
								>
									{copy.restore.header.clearMark}
								</Button>
								<Button
									type="button"
									variant="outline"
									size="sm"
									onClick={() => setAction("delete")}
								>
									{copy.restore.header.deleteSnapshot}
								</Button>
							</div>
						)}
					</AlertDescription>
				</Alert>
			)}
			{isContainer && (
				<ContainerRestoreDialog
					open={restoring}
					onOpenChange={setRestoring}
					snapshot={snapshot}
					onCloseAutoFocus={(event) => {
						event.preventDefault();
						restoreButton.current?.focus();
					}}
				/>
			)}
			{isVm && (
				<VmRestoreDialog
					open={restoring}
					onOpenChange={setRestoring}
					snapshot={snapshot}
					onCloseAutoFocus={(event) => {
						event.preventDefault();
						restoreButton.current?.focus();
					}}
				/>
			)}
			{isDb && (
				<DbRestoreDialog
					open={restoring}
					onOpenChange={setRestoring}
					snapshot={snapshot}
					facts={db}
					onCloseAutoFocus={(event) => {
						event.preventDefault();
						restoreButton.current?.focus();
					}}
				/>
			)}
			<SnapshotDialogs
				target={action ? { snapshot, action } : undefined}
				onClose={() => setAction(undefined)}
			/>
		</div>
	);
});
