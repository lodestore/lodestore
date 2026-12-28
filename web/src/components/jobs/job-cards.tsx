import { Link } from "@tanstack/react-router";
import {
	CalendarOff,
	Check,
	CircleX,
	Copy,
	Database,
	Info,
	Lock,
	Network,
	Power,
	RefreshCw,
	ShieldAlert,
	TriangleAlert,
	UserPlus,
} from "lucide-react";
import { Fragment, type ReactNode, useState } from "react";
import { toast } from "sonner";
import { useContainerPreview, useVmFacts } from "@/api/gen/endpoints";
import type { JobDetail, PgPitrInfo } from "@/api/gen/model";
import { PathText, TextWithPaths } from "@/components/path-text";
import { DroppedKeys, KeyRows } from "@/components/restore/dropped-keys";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
	Card,
	CardAction,
	CardContent,
	CardHeader,
	CardTitle,
} from "@/components/ui/card";
import {
	Tooltip,
	TooltipContent,
	TooltipTrigger,
} from "@/components/ui/tooltip";
import { copy } from "@/copy";
import { copyText } from "@/lib/clipboard";
import {
	formatBytes,
	formatCount,
	formatDuration,
	formatRate,
} from "@/lib/format";
import { browserOffset } from "@/lib/pitr";
import { itemCount } from "@/lib/plural";
import { useCan } from "@/lib/session";
import { shortId } from "@/lib/snapshot";
import { sourceTypeNoun } from "@/lib/source-type";
import { cn } from "@/lib/utils";

type Fact = [label: string, value: ReactNode | null | undefined];

const present = (value: Fact[1]) =>
	value !== null && value !== undefined && value !== "";

function dateTime(ms?: number | null) {
	if (ms == null) return null;
	return (
		<time dateTime={new Date(ms).toISOString()}>
			{new Date(ms).toLocaleString("en", {
				dateStyle: "medium",
				timeStyle: "medium",
			})}
		</time>
	);
}

function Facts({
	title,
	facts,
	className,
}: {
	title: string;
	facts: Fact[];
	className?: string;
}) {
	return (
		<Card>
			<CardHeader>
				<CardTitle>
					<h2>{title}</h2>
				</CardTitle>
			</CardHeader>
			<CardContent>
				<dl
					className={cn(
						"grid grid-cols-[8rem_1fr] items-center gap-x-4 gap-y-2 text-sm",
						className,
					)}
				>
					{facts.map(([label, value]) => (
						<div key={label} className="contents">
							<dt className="text-muted-foreground">{label}</dt>
							<dd className="min-w-0 wrap-anywhere">
								{present(value) ? value : copy.common.dash}
							</dd>
						</div>
					))}
				</dl>
			</CardContent>
		</Card>
	);
}

function CopyCode({
	value,
	shown = value,
	label,
}: {
	value: string;
	shown?: string;
	label: string;
}) {
	return (
		<span className="inline-flex items-center gap-1">
			<code className="font-mono" title={value}>
				<PathText value={shown} />
			</code>
			<Button
				type="button"
				variant="ghost"
				size="icon-xs"
				aria-label={copy.common.copy(label)}
				onClick={async () => {
					if (await copyText(value)) toast.success(copy.common.copied);
				}}
			>
				<Copy aria-hidden />
			</Button>
		</span>
	);
}

const ShortId = ({ id }: { id: string }) => (
	<CopyCode value={id} shown={shortId(id)} label={copy.jobs.cards.snapshotId} />
);

const isAgentless = (hostId: string) => hostId.startsWith("agentless:");

function HostLink({ id, name }: { id: string; name: string }) {
	if (isAgentless(id)) return name;
	return (
		<Link
			to="/hosts/$id"
			params={{ id }}
			className="rounded-sm text-primary-strong"
		>
			{name}
		</Link>
	);
}

function SnapshotLink({ host, id }: { host: string; id: string }) {
	return (
		<Link
			to="/restore"
			search={{ host, snapshot: id }}
			className="rounded-sm text-primary-strong"
		>
			<code className="font-mono" title={id}>
				{shortId(id)}
			</code>
		</Link>
	);
}

function sourceText(job: JobDetail) {
	const c = copy.jobs.cards;
	if (job.source === "cli") return c.sourceCli(job.caller_uid ?? 0);
	if (job.source === "wal") return c.sourceWal;
	switch (job.origin) {
		case "schedule":
			return c.sourceSchedule;
		case "catchup":
			return c.sourceCatchup;
		default:
			return c.sourceRunNow;
	}
}

function limitsText(job: JobDetail) {
	const c = copy.jobs.cards;
	const limits = job.limits;
	if (!limits) return null;
	const parts = [
		limits.upload_rate_bps
			? c.limitUpload(formatRate(limits.upload_rate_bps))
			: "",
		limits.nice != null ? c.limitNice(limits.nice) : "",
		limits.ionice_class
			? c.limitIo(
					c.ioClass[limits.ionice_class as keyof typeof c.ioClass] ??
						limits.ionice_class,
				)
			: "",
	].filter(Boolean);
	return parts.length > 0 ? parts.join(" · ") : null;
}

function SuspiciousChip() {
	return (
		<Badge variant="outline" className="text-warning" data-status="suspicious">
			<ShieldAlert aria-hidden />
			{copy.jobs.cards.suspiciousBadge}
		</Badge>
	);
}

function retentionValue(job: JobDetail) {
	const c = copy.jobs.cards;
	const r = job.retention;
	if (!r || r.state !== "done") return null;
	const forgot = r.forgot ?? 0;
	const blocked = r.blocked ?? [];
	if (blocked.length > 0) {
		const reasons = [...new Set(blocked.map((b) => b.reason))];
		return (
			<Tooltip>
				<TooltipTrigger asChild>
					<span tabIndex={0} className="inline-flex items-center gap-2">
						<TriangleAlert
							aria-hidden
							className="size-4 shrink-0 text-warning"
						/>
						{c.retentionBlocked(forgot, blocked.length)}
					</span>
				</TooltipTrigger>
				<TooltipContent className="flex flex-col gap-1">
					{reasons.map((reason) => (
						<span key={reason}>
							<TextWithPaths text={reason} />
						</span>
					))}
				</TooltipContent>
			</Tooltip>
		);
	}
	return forgot === 0
		? c.retentionNothing
		: c.retentionForgot(forgot, r.kept ?? 0);
}

function policyValue(job: JobDetail) {
	if (job.source === "cli" || !job.policy_name) return null;
	if (!job.policy_exists) return job.policy_name;
	return (
		<Link
			to="/policies/$name"
			params={{ name: job.policy_name }}
			className="rounded-sm text-primary-strong"
		>
			{job.policy_name}
		</Link>
	);
}

const tookText = (job: JobDetail) =>
	job.started_at != null && job.finished_at != null
		? formatDuration(job.finished_at - job.started_at)
		: null;

/** The "CT 200 · dns" or "VM 104 · web" the snapshot came from (null while unknown) and what it became. */
export function useGuestLabels(job: JobDetail) {
	const guest = job.restore?.guest;
	const id = job.restore?.snapshot_id ?? "";
	const vm = guest?.kind === "vm";
	const can = useCan();
	const previews = (
		["restore:preview", "restore:guest", "restore:guest-in-place"] as const
	).some(can);
	const container = useContainerPreview(id, undefined, {
		query: { enabled: !!guest && !vm && previews, retry: false },
	}).data;
	const vmFacts = useVmFacts(id, {
		query: { enabled: !!guest && vm, retry: false },
	}).data;
	const facts = vm ? vmFacts : container;
	const name =
		job.restore_result?.guest?.name || (guest?.replace ? null : facts?.name);
	const label = vm ? copy.restore.header.vm : copy.restore.header.container;
	return {
		vm,
		source: facts ? label(facts.vmid, facts.name) : null,
		target: label(guest?.vmid, name),
	};
}

export function GuestSubline({ job }: { job: JobDetail }) {
	const { vm, source } = useGuestLabels(job);
	const guest = job.restore?.guest;
	const d = copy.jobs.detail;
	const text = vm
		? guest?.replace
			? d.vmReplace
			: d.vmRestore
		: guest?.replace
			? d.containerReplace
			: d.containerRestore;
	const label = vm ? copy.restore.header.vm : copy.restore.header.container;
	return text(source ?? label(null), label(guest?.vmid));
}

/** «Restore of orders as orders_copy on db-01», or the replace form; the source host is named when it is another host. */
export function DbSubline({ job }: { job: JobDetail }) {
	const d = copy.jobs.detail;
	const info = job.restore?.database;
	if (!info) return null;
	if (info.replace) return d.dbReplace(info.source_database, job.hostname);
	return info.cross_host
		? d.dbRestoreFrom(
				info.source_database,
				info.source_hostname,
				info.database,
				job.hostname,
			)
		: d.dbRestore(info.source_database, info.database, job.hostname);
}

function restoreFacts(
	job: JobDetail,
	labels: ReturnType<typeof useGuestLabels>,
): Fact[] {
	const c = copy.jobs.cards;
	const restore = job.restore;
	const guest = restore?.guest;
	const database = restore?.database;
	const source = restore?.source_host_key ?? job.host_id;
	const snapshot = restore && (
		<SnapshotLink key="snapshot" host={source} id={restore.snapshot_id} />
	);
	const pitr = restore?.pitr;
	if (pitr) {
		const c = copy.jobs.cards.pitr;
		const result = job.restore_result?.pitr;
		// A copy that was promoted, as every Latest one is, has no server to
		// ask while it replays: a failed job reports the consistency point.
		const reached =
			result?.reached_lsn &&
			(job.state !== "failed" ||
				(pitr.action !== "promote" && pitr.target_kind !== "latest"))
				? c.reachedValue(result.reached_lsn, result.timeline)
				: null;
		const facts: Fact[] = [
			[
				copy.jobs.cards.host,
				<HostLink key="host" id={job.host_id} name={job.hostname} />,
			],
			[c.base, moment(pitr.base_time, "short")],
			[c.target, upperFirst(pitrTarget(pitr))],
			[c.timeline, pitr.timeline],
			[c.reached, reached],
			[c.folder, <PathText key="folder" value={pitr.directory} />],
			[c.port, result?.port || pitr.port || null],
			[copy.jobs.cards.startedBy, restore.started_by],
			[copy.jobs.cards.duration, tookText(job)],
		];
		return facts.filter(([, value]) => present(value));
	}
	if (restore && database) {
		return [
			[c.host, <HostLink key="host" id={job.host_id} name={job.hostname} />],
			[c.snapshot, snapshot],
			[
				c.sourceHost,
				<HostLink key="source" id={source} name={restore.source_hostname} />,
			],
			[c.database, database.database],
			[
				c.dbServer,
				c.dbServerValue(
					copy.restore.snapshots.db.engines[database.engine] ?? database.engine,
					database.port,
				),
			],
			[c.startedBy, restore.started_by],
			[c.duration, tookText(job)],
		];
	}
	if (restore && guest) {
		return [
			[c.node, <HostLink key="host" id={job.host_id} name={guest.node} />],
			[c.snapshot, snapshot],
			[
				c.source,
				labels.source && c.sourceOnNode(labels.source, restore.source_hostname),
			],
			[
				labels.vm ? c.vm : c.container,
				c.containerValue(
					labels.target,
					(labels.vm && job.restore_result?.guest?.storage) || guest.storage,
				),
			],
			[c.startedBy, restore.started_by],
			[c.duration, tookText(job)],
		];
	}
	return [
		[c.host, <HostLink key="host" id={job.host_id} name={job.hostname} />],
		[c.snapshot, snapshot],
		[
			c.sourceHost,
			restore && (
				<HostLink key="source" id={source} name={restore.source_hostname} />
			),
		],
		[
			c.destination,
			restore && (
				<CopyCode
					key="destination"
					value={`${job.hostname}:${restore.destination}`}
					label={c.copyDestination}
				/>
			),
		],
		[c.ifExists, restore && c.conflict[restore.conflict]],
		[
			c.owners,
			restore && (restore.restore_owners ? c.ownersOriginal : c.ownersAgent),
		],
		[c.startedBy, restore?.started_by],
		[c.queued, dateTime(job.queued_at)],
		[c.started, dateTime(job.started_at)],
		[c.finished, dateTime(job.finished_at)],
		[c.duration, tookText(job)],
	];
}

function RestoreJobCard({ job }: { job: JobDetail }) {
	const labels = useGuestLabels(job);
	const pitr = !!job.restore?.pitr;
	return (
		<Facts
			title={pitr ? copy.jobs.cards.pitr.title : copy.jobs.cards.job}
			facts={restoreFacts(job, labels)}
			className={
				pitr
					? "grid-cols-[6.5rem_minmax(0,1fr)] min-[680px]:grid-cols-[8rem_minmax(0,1fr)_8rem_minmax(0,1fr)]"
					: undefined
			}
		/>
	);
}

function DownloadJobCard({ job }: { job: JobDetail }) {
	const c = copy.jobs.cards;
	const download = job.download;
	return (
		<Facts
			title={c.job}
			facts={[
				[c.host, <HostLink key="host" id={job.host_id} name={job.hostname} />],
				[
					c.snapshot,
					download && (
						<SnapshotLink
							key="snapshot"
							host={job.host_id}
							id={download.snapshot_id}
						/>
					),
				],
				[c.items, download && itemCount(download.items)],
				[c.format, download && copy.jobs.archiveFormat[download.format]],
				[c.startedBy, download?.started_by],
				[c.started, dateTime(job.started_at)],
				[c.finished, dateTime(job.finished_at)],
				[c.duration, tookText(job)],
			]}
		/>
	);
}

function JobCard({ job }: { job: JobDetail }) {
	if (job.kind === "restore") return <RestoreJobCard job={job} />;
	if (job.kind === "download") return <DownloadJobCard job={job} />;
	const c = copy.jobs.cards;
	const took = tookText(job);
	const limits = limitsText(job);
	return (
		<Facts
			title={c.job}
			facts={[
				[
					c.host,
					<Link
						key="host"
						to="/hosts/$id"
						params={{ id: job.host_id }}
						className="rounded-sm text-primary-strong"
					>
						{job.hostname}
					</Link>,
				],
				[c.policy, policyValue(job)],
				[c.source, sourceText(job)],
				...(limits ? [[c.limits, limits] as Fact] : []),
				[c.queued, dateTime(job.queued_at)],
				[c.started, dateTime(job.started_at)],
				[c.finished, dateTime(job.finished_at)],
				[c.duration, took],
			]}
		/>
	);
}

function ResultCard({ job }: { job: JobDetail }) {
	const c = copy.jobs.cards;
	const stats = job.stats;
	const files = stats
		? (stats.files_new ?? 0) +
			(stats.files_changed ?? 0) +
			(stats.files_unchanged ?? 0)
		: null;
	const retention = retentionValue(job);
	return (
		<Facts
			title={c.result}
			facts={[
				[
					c.snapshot,
					job.snapshot_id ? (
						<span key="snapshot" className="flex flex-wrap items-center gap-2">
							<ShortId id={job.snapshot_id} />
							{job.incomplete && (
								<Badge variant="outline" className="text-warning">
									{c.incompleteBadge}
								</Badge>
							)}
							{job.snapshot_suspicious && <SuspiciousChip />}
							<Link
								to="/hosts/$id"
								params={{ id: job.host_id }}
								search={{ tab: "snapshots" }}
								className="rounded-sm text-primary-strong"
							>
								{c.viewSnapshots}
							</Link>
							<Link
								to="/restore"
								search={{ host: job.host_id, snapshot: job.snapshot_id }}
								className="rounded-sm text-primary-strong"
							>
								{c.browseFiles}
							</Link>
						</span>
					) : null,
				],
				[c.size, stats ? formatBytes(stats.bytes_total ?? 0) : null],
				[c.files, files === null ? null : formatCount(files)],
				[c.uploaded, stats ? formatBytes(stats.bytes_added ?? 0) : null],
				[
					c.parent,
					job.snapshot_id ? (
						job.parent_id ? (
							<ShortId key="parent" id={job.parent_id} />
						) : (
							c.parentNone
						)
					) : null,
				],
				...(retention ? [[c.retention, retention] as Fact] : []),
			]}
		/>
	);
}

/** Codes the agent explains itself for a VM; its text is shown as it is, line breaks included. */
const VM_AGENT_CODES = new Set([
	"guest_ha_managed",
	"guest_running",
	"guest_target_has_snapshots",
	"guest_target_template",
	"guest_target_locked",
	"guest_target_changed",
	"restore_storage_invalid",
	"restore_config_invalid",
	"restore_nbd_unavailable",
	"restore_no_space",
	"qm_restore_failed",
	"restore_plan_invalid",
	"restore_snapshot_not_vm",
]);

/** The text of a database restore the agent refused or could not finish, or null for a code it does not know. */
function dbFailureText(
	job: Pick<
		JobDetail,
		"hostname" | "restore" | "restore_result" | "error_code" | "error_message"
	> & { error_detail?: JobDetail["error_detail"] },
) {
	const info = job.restore?.database;
	if (!info) return null;
	const host = job.hostname;
	const e = copy.jobs.errors;
	const detail = job.error_detail ?? {};
	const db = info.source_database;
	switch (job.error_code) {
		case "db_restore_isolation":
		case "db_definer_not_restored":
		case "db_cross_schema_reference":
		case "db_binlog_statement":
			return job.error_message?.trim() || null;
		case "db_access_denied":
			return e.db_access_denied(host);
		case "db_exists":
			return e.db_exists(info.database, host);
		case "db_client_too_old":
			return e.db_client_too_old(host);
		case "db_in_place_disabled":
			return e.db_in_place_disabled(host);
		case "db_no_space":
			return e.db_no_space(host);
		case "db_restore_interrupted":
			return e.db_restore_interrupted(
				job.restore_result?.database?.database || info.database,
			);
		case "db_replace_interrupted":
			return e.db_replace_interrupted(db);
		case "db_restore_pending":
			return e.db_restore_pending(detail.record ?? "");
		case "db_replace_incomplete": {
			const journal = detail.journal ?? job.restore_result?.database?.journal;
			if (detail.pending === "true") {
				if (info.engine === "postgres") {
					return e.db_replace_incomplete_pending_pg(db);
				}
				const triggers =
					detail.triggers === undefined ? undefined : Number(detail.triggers);
				return e.db_replace_incomplete_mysql(
					db,
					journal ?? "",
					Number.isNaN(triggers) ? undefined : triggers,
				);
			}
			return e.db_replace_incomplete(
				db,
				detail.step ?? "",
				journal ?? "",
				detail.record ?? "",
			);
		}
	}
	return null;
}

/** What follows the failure text of a database restore: the manual rollback command and the guide to read. */
function DbFailureExtra({ job }: { job: JobDetail }) {
	const info = job.restore?.database;
	if (!info) return null;
	const c = copy.jobs.cards;
	const detail = job.error_detail ?? {};
	const code = job.error_code;
	const rollback =
		code === "db_replace_incomplete" &&
		detail.pending === "true" &&
		info.engine === "postgres"
			? detail.rollback
			: undefined;
	const guide =
		code === "db_access_denied"
			? ([c.dbCredentialsLink, "credentials"] as const)
			: code === "db_restore_pending" ||
					code === "db_replace_incomplete" ||
					code === "db_cross_schema_reference" ||
					code === "db_binlog_statement"
				? ([c.dbRecoveryLink, "recovery-by-hand"] as const)
				: code === "db_restore_isolation"
					? ([c.dbLoadAccountLink, "the-account-that-loads-the-dump"] as const)
					: code === "db_definer_not_restored"
						? ([c.dbDefinersLink, "what-a-restore-changes"] as const)
						: undefined;
	if (!rollback && !guide) return null;
	return (
		<span className="mt-2 flex flex-col items-start gap-2">
			{rollback && (
				<code className="rounded-md bg-muted px-2 py-1 font-mono text-foreground wrap-anywhere">
					{rollback}
				</code>
			)}
			{guide && (
				<a
					href={c.dbDocsUrl(info.engine, guide[1])}
					target="_blank"
					rel="noreferrer"
					className="rounded-sm text-primary-strong"
				>
					{guide[0]}
				</a>
			)}
		</span>
	);
}

const upperFirst = (text: string) =>
	text.charAt(0).toUpperCase() + text.slice(1);

// The server writes a time target with a space, not a "T".
const parsed = (value: string) => new Date(value.replace(" ", "T"));

/** "Dec 18, 2026, 11:39:00" in the browser's zone; `short` has no year, `minute` no seconds either. */
function moment(value: string, form: "long" | "short" | "minute") {
	const at = parsed(value);
	if (Number.isNaN(at.getTime())) return value;
	return new Intl.DateTimeFormat("en", {
		month: "short",
		day: "numeric",
		year: form === "long" ? "numeric" : undefined,
		hour: "2-digit",
		minute: "2-digit",
		second: form === "minute" ? undefined : "2-digit",
		hourCycle: "h23",
	}).format(at);
}

const longTime = (value: string) =>
	copy.jobs.cards.pitr.time(
		moment(value, "long"),
		browserOffset(parsed(value)),
	);

export function pitrTarget(info: PgPitrInfo) {
	const c = copy.jobs.cards.pitr;
	const value = info.target_value ?? "";
	switch (info.target_kind) {
		case "time":
			return longTime(value);
		case "lsn":
			return c.lsn(value);
		case "name":
			return c.name(value);
		case "immediate":
			return c.immediate;
		default:
			return c.latest;
	}
}

// The line `semanage` is run with, and nothing else: it comes from the agent
// and is copied into a root shell. Its path must be the folder above the copy.
const SELINUX =
	/: (semanage fcontext -a -t postgresql_db_t '([\w./-]+)\(\/\.\*\)\?' && restorecon -Rv \2 && semanage port -a -t postgresql_port_t -p tcp (?:\d{1,5}|PORT))$/;

function pitrFailure(
	job: Pick<JobDetail, "restore" | "error_code" | "error_message">,
) {
	const c = copy.jobs.cards.pitr;
	const code = job.error_code ?? "";
	const kind = job.restore?.pitr?.target_kind;
	let title = c.failures[code] ?? c.failed;
	if (code === "pitr_target_not_reached" && kind !== "time") {
		title = kind === "name" ? c.nameNotFound : c.targetNotReached;
	}
	let text = job.error_message?.trim() ?? "";
	let label: string | undefined;
	if (code === "pitr_tablespace_outside") {
		const path = text.match(/tablespace at (.+), outside the restore folder/);
		if (path) text = c.tablespace(path[1]);
	}
	if (code === "pitr_selinux_label") {
		const found = text.match(SELINUX);
		const folder = job.restore?.pitr?.directory;
		if (found && found[2] === folder?.slice(0, folder.lastIndexOf("/"))) {
			label = found[1];
			text = `${text.slice(0, text.indexOf(". Label "))}. ${c.labelRoot}`;
		}
	}
	return { title, text, label };
}

export function restoreFailureText(
	job: Pick<
		JobDetail,
		"hostname" | "restore" | "restore_result" | "error_code" | "error_message"
	> & { error_detail?: JobDetail["error_detail"] },
) {
	const host = job.hostname;
	const path = job.restore?.destination ?? "";
	const e = copy.jobs.errors;
	if (job.restore?.pitr) {
		const failure = pitrFailure(job);
		return failure.text || failure.title;
	}
	const database = dbFailureText(job);
	if (database !== null) return database;
	const guest = job.restore?.guest;
	if (guest) {
		const vmid = guest.vmid;
		const own = job.error_message?.trim() ?? "";
		if (guest.kind === "vm") {
			if (own && VM_AGENT_CODES.has(job.error_code ?? "")) return own;
			if (job.error_code === "guest_in_place_disabled") {
				return e.vmInPlaceDisabled(guest.node);
			}
		}
		switch (job.error_code) {
			case "guest_running":
				return own || e.guestRunning(vmid);
			case "guest_ha_managed":
				return own || e.guestHaManaged(vmid);
			case "guest_target_changed":
				return e.guestTargetChanged(vmid);
			case "restore_expired":
				return e.restoreExpired;
			case "guest_plugin_missing":
				return e.guestPluginMissing(guest.node);
			case "guest_in_place_disabled":
				return e.guestInPlaceDisabled(guest.node);
			case "restore_vmid_taken":
				return e.restoreVmidTaken(vmid);
			case "restore_snapshot_not_ct":
				return e.restoreSnapshotNotCt;
			case "restore_incomplete":
				return e.restoreIncomplete;
			case "guest_target_has_snapshots":
				return e.guestTargetHasSnapshots(vmid);
			case "restore_no_space":
				return e.restoreFailed(own).replace(/\s{2,}/g, " ");
		}
	}
	switch (job.error_code) {
		case "restore_target_unwritable":
			return e.restore_target_unwritable(host, path);
		case "restore_target_not_empty":
			return e.restore_target_not_empty(host, path);
		case "restore_disk_full":
			return e.restore_disk_full(host, path);
		case "restore_no_space":
			return e.restore_no_space(host, path);
		case "restore_outside_roots":
			return e.restore_outside_roots(host, path);
		case "restore_in_place_disabled":
			return e.restore_in_place_disabled(host);
		case "restore_data_missing":
			return e.restore_data_missing;
		case "restore_integrity":
			return e.restore_integrity;
		case "restore_access_denied":
			return e.restore_access_denied(host);
	}
	return e
		.restoreFailed(job.error_message?.trim() ?? "")
		.replace(/\s{2,}/g, " ");
}

/** Friendly text for a backup error code, or null when the code is unknown
 * or its details are missing. The jobs list has no `error_detail`. */
export function backupFailureCopy(
	job: Pick<JobDetail, "hostname" | "error_code"> & {
		error_detail?: JobDetail["error_detail"];
	},
): string | null {
	const host = job.hostname;
	const detail = job.error_detail ?? {};
	const e = copy.jobs.errors;
	const has = (...keys: string[]) => keys.every((key) => detail[key]);
	switch (job.error_code) {
		case "path_missing":
			if (has("path")) return e.path_missing(detail.path, host);
			break;
		case "pre_hook_failed":
			if (has("script", "code")) {
				return e.pre_hook_failed(detail.script, Number(detail.code));
			}
			break;
		case "hook_rejected":
			if (has("script")) return e.hook_rejected(detail.script, host);
			break;
		case "hook_missing":
			if (has("script")) return e.hook_missing(detail.script, host);
			break;
		case "inline_not_allowed":
			return e.inline_not_allowed(host);
		case "guest_plugin_missing":
			return e.guestPluginMissing(host);
		case "guest_not_local":
			return e.guestNotLocal(host);
		case "source_unknown":
			return e.sourceUnknown(host, sourceTypeNoun(detail.source_type ?? ""));
		case "ct_mode_mismatch":
			return e.ctModeMismatch;
		case "gc_agent_outdated":
			return e.gc_agent_outdated(host);
		case "source_agent_outdated": {
			const noun = sourceTypeNoun(detail.source_type ?? "");
			return noun
				? e.source_agent_outdated(host, noun)
				: e.source_agent_outdated_any(host);
		}
		case "source_not_found": {
			const noun = sourceTypeNoun(detail.source_type ?? "");
			return noun
				? e.source_not_found(host, noun)
				: e.source_not_found_any(host);
		}
		case "hook_timeout":
			if (has("script", "timeout")) {
				return e.hook_timeout(detail.script, detail.timeout);
			}
			break;
	}
	return null;
}

/** Short list form for failures whose full text opens with a generic lead. */
export function backupFailureShort(
	job: Pick<JobDetail, "error_code"> & {
		error_detail?: JobDetail["error_detail"];
	},
): string | null {
	const s = copy.jobs.errors.short;
	const noun = sourceTypeNoun(job.error_detail?.source_type ?? "");
	switch (job.error_code) {
		case "source_agent_outdated":
			return noun ? s.source_agent_outdated(noun) : s.source_agent_outdated_any;
		case "source_not_found":
			return noun ? s.source_not_found(noun) : s.source_not_found_any;
	}
	return null;
}

export function failureText(job: JobDetail) {
	if (job.kind === "restore") return restoreFailureText(job);
	return (
		backupFailureCopy(job) ??
		copy.jobs.errors
			.failed(job.error_message?.trim() ?? "")
			.replace(/\s{2,}/g, " ")
	);
}

function outcomeText(job: JobDetail) {
	const e = copy.jobs.errors;
	const kind = job.kind;
	switch (job.state) {
		case "failed":
			return failureText(job);
		case "interrupted":
			if (kind === "restore" && job.restore?.database) {
				return dbFailureText(job) ?? e.restoreInterrupted;
			}
			return kind === "download"
				? e.downloadInterrupted
				: kind === "restore"
					? e.restoreInterrupted
					: e.interrupted;
		case "not_started":
			return kind === "download"
				? e.downloadNotStarted
				: kind === "restore"
					? e.restoreNotStarted(job.hostname)
					: e.notStarted(job.hostname);
		case "cancelled":
			if (job.error_code === "coalesced") return e.coalesced;
			if (job.error_code === "author_lost_access") return e.authorLostAccess;
			return kind === "restore"
				? copy.jobs.otherStatusHint.cancelled
				: copy.jobs.statusHint.cancelled;
		default:
			return null;
	}
}

function ContainerResultCard({ job }: { job: JobDetail }) {
	const c = copy.jobs.cards;
	const info = job.restore?.guest;
	const vm = info?.kind === "vm";
	const e = vm ? c.vmEffects : c.containerEffects;
	const guest = job.restore_result?.guest;
	const vmid = guest?.vmid ?? info?.vmid ?? 0;
	const nets = guest?.new_mac_nets ?? [];
	const effects = [
		{
			Icon: Power,
			label:
				(guest?.replaced ?? info?.replace) ? e.replaced(vmid) : e.stopped(vmid),
		},
		...(nets.length > 0
			? [{ Icon: RefreshCw, label: e.newMacs(nets.join(", ")) }]
			: []),
		...(guest?.unprivileged && !vm
			? [
					{
						Icon: Lock,
						label: c.containerEffects.unprivileged(guest.root_host_uid),
					},
				]
			: []),
	];
	const network = guest?.network ?? [];
	return (
		<Card>
			<CardHeader>
				<CardTitle>
					<h2>{c.result}</h2>
				</CardTitle>
			</CardHeader>
			<CardContent className="flex flex-col gap-4">
				<ul className="flex flex-col divide-y">
					{effects.map(({ Icon, label }) => (
						<li key={label} className="flex items-center gap-2 py-2 text-sm">
							<Icon
								aria-hidden
								className="size-4 shrink-0 text-muted-foreground"
							/>
							{label}
						</li>
					))}
				</ul>
				{network.length > 0 && (
					<div className="flex flex-col gap-1">
						<h3 className="text-sm font-semibold">{c.networkKept}</h3>
						<KeyRows rows={network} icon={Network} />
					</div>
				)}
			</CardContent>
		</Card>
	);
}

function ContainerDroppedCard({ job }: { job: JobDetail }) {
	const c = copy.jobs.cards;
	const guest = job.restore_result?.guest;
	const dropped = guest?.dropped ?? [];
	if (dropped.length === 0) return null;
	const total = guest?.dropped_total ?? dropped.length;
	const vm = job.restore?.guest?.kind === "vm";
	return (
		<Card className="xl:col-span-2">
			<CardHeader>
				<CardTitle>
					<h2>{c.droppedTitle(total)}</h2>
				</CardTitle>
			</CardHeader>
			<CardContent className="flex flex-col gap-4">
				<DroppedKeys
					dropped={dropped}
					reasons={vm ? copy.restore.vm.reasons : undefined}
				/>
				{total > dropped.length && (
					<p className="text-sm text-muted-foreground">
						{c.droppedCut(dropped.length)}
					</p>
				)}
				<p className="text-sm text-muted-foreground">
					{c.droppedHint}{" "}
					<a
						href={vm ? c.vmDocsUrl : c.docsUrl}
						target="_blank"
						rel="noreferrer"
						className="rounded-sm text-primary-strong"
					>
						{c.docsLabel}
					</a>
				</p>
			</CardContent>
		</Card>
	);
}

function DbResultCard({ job }: { job: JobDetail }) {
	const c = copy.jobs.cards;
	const e = c.dbEffects;
	const info = job.restore?.database;
	const result = job.restore_result?.database;
	const done = job.state === "succeeded" || job.state === "warnings";
	const name = result?.database || info?.database || "";
	const roles = result?.roles_created ?? [];
	const total = result?.roles_created_total ?? roles.length;
	const events = result?.events_disabled ?? 0;
	const props = (result?.props_not_applied ?? []).map((p) => e.props[p] ?? p);
	const eventsIn = result?.before_name || name;
	const effects: { Icon: typeof Database; label: string }[] = [
		...(done
			? [
					{
						Icon: Database,
						label: info?.replace
							? e.replaced(name, job.hostname)
							: e.created(name, job.hostname),
					},
				]
			: []),
		...(result?.before_name
			? [{ Icon: Database, label: e.renamed(name, result.before_name) }]
			: []),
		...(total > 0
			? [
					{
						Icon: UserPlus,
						label:
							info?.engine === "postgres"
								? e.roles(total, roles)
								: e.lockedAccounts(total, roles),
					},
				]
			: []),
		...(events > 0
			? [{ Icon: CalendarOff, label: e.eventsOff(events, eventsIn) }]
			: []),
		...(props.length > 0
			? [{ Icon: Info, label: e.notApplied(name, props) }]
			: []),
	];
	if (effects.length === 0) return null;
	return (
		<Card>
			<CardHeader>
				<CardTitle>
					<h2>{c.result}</h2>
				</CardTitle>
			</CardHeader>
			<CardContent>
				<ul className="flex flex-col divide-y">
					{effects.map(({ Icon, label }) => (
						<li
							key={label}
							className="flex items-center gap-2 py-2 text-sm wrap-anywhere"
						>
							<Icon
								aria-hidden
								className="size-4 shrink-0 text-muted-foreground"
							/>
							{label}
						</li>
					))}
				</ul>
			</CardContent>
		</Card>
	);
}

function RestoreResultCard({ job }: { job: JobDetail }) {
	const c = copy.jobs.cards;
	if (job.restore?.guest) return <ContainerResultCard job={job} />;
	if (job.restore?.database) return <DbResultCard job={job} />;
	const result = job.restore_result;
	const count = (n?: number) => (result ? formatCount(n ?? 0) : null);
	return (
		<Facts
			title={c.result}
			facts={[
				[c.created, count(result?.created)],
				[c.overwritten, count(result?.overwritten)],
				[c.skipped, count(result?.skipped)],
				[c.warnings, formatCount(job.warnings_total)],
			]}
		/>
	);
}

function DownloadResultCard({ job }: { job: JobDetail }) {
	const c = copy.jobs.cards;
	return (
		<Facts
			title={c.result}
			facts={[[c.sent, formatBytes(job.download?.bytes_sent ?? 0)]]}
		/>
	);
}

const active = (job: JobDetail) =>
	job.state === "queued" || job.state === "running";

function resultCard(job: JobDetail) {
	const written = job.state === "succeeded" || job.state === "warnings";
	switch (job.kind) {
		case "restore":
			return written || (job.restore_result && !active(job)) ? (
				<RestoreResultCard job={job} />
			) : null;
		case "download":
			return written || job.state === "interrupted" ? (
				<DownloadResultCard job={job} />
			) : null;
		default:
			return written ? <ResultCard job={job} /> : null;
	}
}

function AgentUpdateCards({ job }: { job: JobDetail }) {
	const text = copy.jobs.agentUpdate;
	const info = job.agent_update;
	const reason = info?.reason?.trim() ?? "";
	const note =
		job.state === "failed"
			? text.reason(reason)
			: job.state === "cancelled" && reason
				? text.cancelledReason(reason)
				: null;
	return (
		<div className="grid gap-6 xl:grid-cols-2">
			<Facts
				title={text.cardTitle}
				facts={[
					[
						copy.jobs.cards.host,
						<HostLink id={job.host_id} name={job.hostname} />,
					],
					[text.from, info?.from_version],
					[text.to, info?.to_version],
					[text.queued, dateTime(job.queued_at)],
					[text.started, dateTime(job.started_at)],
					[text.finished, dateTime(job.finished_at)],
				]}
			/>
			{note !== null && (
				<Alert
					variant={job.state === "failed" ? "destructive" : "default"}
					role={job.state === "failed" ? "alert" : "note"}
					className="self-start wrap-anywhere"
				>
					<AlertDescription className="text-current">
						<TextWithPaths text={note} />
					</AlertDescription>
				</Alert>
			)}
		</div>
	);
}

/** A command breaks between words and after "/", never at a hyphen. */
function CommandText({ value }: { value: string }) {
	return value.split(" ").map((word, i) => (
		<Fragment key={i}>
			{i > 0 && " "}
			<PathText value={word} />
		</Fragment>
	));
}

type Command = { name: string; hint: string; value: string };

function CommandRow({ name, hint, value }: Command) {
	return (
		<li className="grid items-center gap-x-4 gap-y-2 border-t py-2 text-sm min-[680px]:grid-cols-[13rem_minmax(0,1fr)]">
			<div>
				<span className="block font-semibold">{name}</span>
				<span className="block text-muted-foreground">{hint}</span>
			</div>
			<div className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-2 rounded-md bg-muted py-2 pr-2 pl-4">
				{/* Smaller on a phone, so the name of the unit is not broken at a hyphen. */}
				<code className="font-mono max-[679px]:text-[0.8125rem]">
					<CommandText value={value} />
				</code>
				<Button
					type="button"
					variant="outline"
					size="icon-sm"
					className="bg-background"
					aria-label={copy.common.copy(copy.jobs.cards.pitr.copyName(name))}
					onClick={async (event) => {
						const code = event.currentTarget.previousElementSibling;
						if (await copyText(value, code as HTMLElement)) {
							toast.success(copy.common.copied);
						}
					}}
				>
					<Copy aria-hidden />
				</Button>
			</div>
		</li>
	);
}

// Refusals that come before the job makes the folder: it may not exist, or
// hold somebody else's files.
const NO_FOLDER = new Set([
	"pitr_port_in_use",
	"pitr_no_server_binaries",
	"pitr_no_account",
	"pitr_directory_not_allowed",
	"pitr_directory_not_empty",
]);

const succeeded = (job: JobDetail) =>
	job.state === "succeeded" || job.state === "warnings";

function pitrCommands(job: JobDetail, label?: string): Command[] {
	const c = copy.jobs.cards.pitr;
	const n = c.commands;
	const result = job.restore_result?.pitr;
	if (!result) return [];
	const done = succeeded(job);
	const { state, directory, port, stop_command: stop } = result;
	const psql = `psql -h ${directory}/run -p ${port}`;
	const live = done && state !== "stopped" && state !== "not_started" && !!port;
	const made =
		state !== "not_started" ||
		!NO_FOLDER.has(job.error_code ?? "") ||
		(job.restore_result?.files ?? 0) > 0;
	const rows: (Command | false)[] = [
		!!label && { name: n.label, hint: c.asRoot(job.hostname), value: label },
		live && {
			name: n.connect,
			hint: c.asRoot(job.hostname),
			value: `${psql} -U postgres`,
		},
		live &&
			state === "paused" && {
				name: n.promote,
				hint: n.promoteHint,
				value: `runuser -u postgres -- ${psql} -c 'SELECT pg_wal_replay_resume()'`,
			},
		!!stop && {
			name: done ? n.stop : n.stopFirst,
			hint: n.stopHint,
			value: stop,
		},
		made && {
			name: n.remove,
			hint: stop ? n.removeAfterStop : n.removeHint,
			value: result.remove_command,
		},
	];
	return rows.filter((row) => row !== false);
}

type Outcome = {
	title: string;
	text?: string;
	gap?: string | null;
	after?: string;
	label?: string;
};

/** What a finished job came to, and why. */
function pitrOutcome(job: JobDetail, info: PgPitrInfo): Outcome {
	const c = copy.jobs.cards.pitr;
	const result = job.restore_result?.pitr;
	const value = info.target_value ?? "";
	if (succeeded(job)) {
		// A time target is named by itself: the time PostgreSQL prints when it
		// stops is that of the first transaction it did not apply.
		// A headline that wraps keeps the month with its day.
		const headline = (at: string, form: "short" | "minute") =>
			moment(at, form).replace(" ", "\u00a0");
		const target =
			info.target_kind === "time"
				? headline(value, "short")
				: info.target_kind === "latest"
					? headline(info.end_time, "minute")
					: info.target_kind === "name"
						? value
						: pitrTarget(info);
		const states = {
			paused: c.paused,
			promoted: c.promoted,
			stopped: c.ended,
			running: c.running,
			not_started: c.notStarted,
		};
		return {
			title: c.restoredTo(info.accepted_gap ? c.beforeGap(target) : target),
			text: [
				info.target_kind === "name" &&
					result?.reached_time &&
					c.setAt(longTime(result.reached_time)),
				result && states[result.state],
			]
				.filter(Boolean)
				.join(" "),
			gap: info.accepted_gap,
		};
	}
	const after =
		result?.state === "stopped"
			? c.stopped(result.directory)
			: result?.state === "not_started"
				? c.notStarted
				: undefined;
	switch (job.state) {
		case "cancelled":
			return {
				title: c.cancelled,
				text:
					job.error_code === "author_lost_access"
						? copy.jobs.errors.authorLostAccess
						: undefined,
				after,
			};
		case "interrupted":
			return {
				title: c.interrupted,
				text: result
					? [
							job.error_code === "agent_restarted"
								? c.interruptedText
								: c.reportedLate,
							result.state === "paused" && c.paused,
							result.state === "promoted" && c.promoted,
						]
							.filter(Boolean)
							.join(" ")
					: c.unknownCopy(job.hostname, `lodestore-pitr-${job.id.slice(-12)}`),
				after,
			};
		case "not_started":
			return {
				title: c.didNotStart,
				text: copy.jobs.errors.restoreNotStarted(job.hostname),
				after,
			};
		default:
			return { ...pitrFailure(job), after };
	}
}

function PitrResultCard({ job }: { job: JobDetail }) {
	const c = copy.jobs.cards.pitr;
	const info = job.restore?.pitr;
	if (!info) return null;
	const done = succeeded(job);
	const { title, text, gap, after, label } = pitrOutcome(job, info);
	const commands = pitrCommands(job, label);
	const stillRuns = !done && !!job.restore_result?.pitr?.stop_command;
	const others = info.other_hosts;
	const Icon = done ? Check : CircleX;
	const tone = done
		? "text-success"
		: job.state === "failed"
			? "text-destructive"
			: "text-muted-foreground";
	return (
		<Card>
			<CardContent className="flex flex-col gap-4">
				<div className="flex items-start gap-4">
					<Icon aria-hidden className={cn("size-6 shrink-0", tone)} />
					<div className="flex min-w-0 flex-col gap-1 text-sm">
						<h2 className="text-2xl leading-tight font-semibold wrap-anywhere">
							{title}
						</h2>
						{(text || gap) && (
							<p className="wrap-anywhere">
								<TextWithPaths text={text ?? ""} />
								{gap && (
									<>
										{" "}
										{c.acceptedGap[0]}
										<span className="font-mono">{gap}</span>
										{c.acceptedGap[1]}
									</>
								)}
							</p>
						)}
						{after && (
							<p className="wrap-anywhere">
								<TextWithPaths text={after} />
							</p>
						)}
					</div>
				</div>
				{stillRuns && (
					<Alert>
						<TriangleAlert aria-hidden className="text-warning" />
						<AlertTitle>{c.stillRunning}</AlertTitle>
					</Alert>
				)}
				{commands.length > 0 && (
					<ul className="flex flex-col">
						{commands.map((command) => (
							<CommandRow key={command.name} {...command} />
						))}
					</ul>
				)}
				{others.length > 0 && (
					<p className="flex gap-2 border-t pt-4 text-sm">
						<Info
							aria-hidden
							className="size-4 shrink-0 translate-y-0.5 text-muted-foreground"
						/>
						<span className="wrap-anywhere">
							<b className="font-semibold">
								{others.map((host) => host.name).join(", ")}
							</b>{" "}
							{c.otherHosts(others.length)}{" "}
							<b className="font-semibold">{job.restore?.source_hostname}</b>.
						</span>
					</p>
				)}
			</CardContent>
		</Card>
	);
}

const LOG_LINES = 3;

function PitrLogCard({ log }: { log: string }) {
	const c = copy.jobs.cards.pitr;
	const [all, setAll] = useState(false);
	const lines = log.split("\n");
	return (
		<Card>
			<CardHeader>
				<CardTitle>
					<h2>{c.log}</h2>
				</CardTitle>
				{lines.length > LOG_LINES && (
					<CardAction>
						<Button
							type="button"
							variant="outline"
							size="sm"
							aria-expanded={all}
							onClick={() => setAll(!all)}
						>
							{all ? c.logLast(LOG_LINES) : c.logAll(lines.length)}
						</Button>
					</CardAction>
				)}
			</CardHeader>
			<CardContent>
				<pre className="m-0 rounded-md bg-muted p-4 font-mono text-sm wrap-anywhere whitespace-pre-wrap">
					{(all ? lines : lines.slice(-LOG_LINES)).join("\n")}
				</pre>
			</CardContent>
		</Card>
	);
}

/** A cluster restore reads in one column: what it came to, the log, the facts. */
function PitrCards({ job }: { job: JobDetail }) {
	const log = job.restore_result?.pitr?.log_tail.trimEnd();
	return (
		<div className="flex flex-col gap-6">
			{!active(job) && <PitrResultCard job={job} />}
			{log && <PitrLogCard log={log} />}
			<RestoreJobCard job={job} />
		</div>
	);
}

export function JobCards({ job }: { job: JobDetail }) {
	if (job.kind === "agent_update") return <AgentUpdateCards job={job} />;
	if (job.restore?.pitr) return <PitrCards job={job} />;
	const text = outcomeText(job);
	const result = resultCard(job);
	return (
		<div className="grid gap-6 xl:grid-cols-2">
			<JobCard job={job} />
			{result && (
				<div className="flex flex-col gap-4">
					{result}
					{job.incomplete && (
						<p className="text-sm text-muted-foreground">
							{copy.jobs.cards.incomplete}
						</p>
					)}
					{job.kind === "backup" &&
						job.snapshot_suspicious &&
						job.snapshot_id && (
							<p className="text-sm text-muted-foreground">
								{copy.jobs.cards.suspiciousNote}{" "}
								<Link
									to="/restore"
									search={{ host: job.host_id, snapshot: job.snapshot_id }}
									className="rounded-sm text-primary-strong"
								>
									{copy.jobs.cards.reviewSnapshot}
								</Link>
							</p>
						)}
				</div>
			)}
			{job.kind === "restore" && job.restore?.guest && (
				<ContainerDroppedCard job={job} />
			)}
			{text !== null && (
				<Alert
					variant={job.state === "failed" ? "destructive" : "default"}
					role={job.state === "failed" ? "alert" : "note"}
					className="self-start wrap-anywhere whitespace-pre-line"
				>
					<AlertDescription className="text-current">
						<TextWithPaths text={text} />
						{job.kind === "restore" && <DbFailureExtra job={job} />}
					</AlertDescription>
				</Alert>
			)}
		</div>
	);
}
