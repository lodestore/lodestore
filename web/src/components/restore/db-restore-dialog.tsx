import { useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "@tanstack/react-router";
import { TriangleAlert } from "lucide-react";
import { type FormEvent, useId, useState } from "react";
import {
	getCreateDbRestoreMutationKey,
	getListJobsQueryKey,
	useCreateDbRestore,
	useDbRestoreTargets,
} from "@/api/gen/endpoints";
import type {
	DbRestoreBody,
	DbRestoreTargets,
	DbSnapshotFacts,
	DbTargetServer,
	RestoreSnapshot,
} from "@/api/gen/model";
import {
	ConfirmCheckbox,
	FieldMessage,
	GuestRestoreDialog,
	RestoreAsChoice,
	Section,
	SubmitAlert,
} from "@/components/restore/guest-restore-parts";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { DialogFooter } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import {
	Select,
	SelectContent,
	SelectItem,
	SelectTrigger,
	SelectValue,
} from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import { copy } from "@/copy";
import type { Seg } from "@/copy.restore";
import { formatBytes, formatDateTime } from "@/lib/format";
import { shortId } from "@/lib/snapshot";
import { cn } from "@/lib/utils";

const text = copy.restore.db;
const common = copy.restore.container;
const dbText = copy.restore.snapshots.db;
const MANY_TARGETS = 6;

/** Refusals whose own message tells the user what to change; anything else reads as a failure to try again. */
const REFUSED = new Set([
	"validation",
	"forbidden",
	"restore_agent_outdated",
	"restore_unverified_in_place",
	"restore_unverified_not_confirmed",
	"db_server_unreachable",
	"db_target_incompatible",
	"db_replace_other_server",
	"db_not_found",
	"db_in_place_disabled",
	"db_name_too_long",
	"db_facts_stale",
	"db_target_changed",
]);
const RETRYABLE = new Set([
	"db_facts_stale",
	"db_server_unreachable",
	"db_target_changed",
]);

const pad = (n: number) => String(n).padStart(2, "0");
const ymd = (ms: number) => {
	const d = new Date(ms);
	return `${d.getUTCFullYear()}_${pad(d.getUTCMonth() + 1)}_${pad(d.getUTCDate())}`;
};

const targetKey = (t: DbTargetServer) => `${t.host_id}:${t.port}`;
const engineName = (t: DbTargetServer) => dbText.engines[t.engine] ?? t.engine;
const engineLine = (t: DbTargetServer) =>
	t.version
		? dbText.server(engineName(t), t.version.replace(/ \(.*$/, ""))
		: "";

function reasonText(reason: string | null | undefined, host: string) {
	if (reason === "unreachable") return text.unreachable;
	if (reason === "agent_outdated") return text.agentTooOld(host);
	return text.olderThanDump;
}

function detailOf(t: DbTargetServer) {
	const line = engineLine(t);
	if (t.compatible) {
		return t.is_source ? `${line} · ${text.whereFrom}` : line;
	}
	return text.unavailableLine(
		reasonText(t.reason, t.hostname) === text.olderThanDump ? line : "",
		reasonText(t.reason, t.hostname),
	);
}

function Rich({ parts }: { parts: Seg[] | string }) {
	if (typeof parts === "string") return <>{parts}</>;
	return (
		<>
			{parts.map((part, i) => {
				if (typeof part === "string") return part;
				if ("mono" in part) {
					return (
						<span key={`${i}-${part.mono}`} className="font-mono wrap-anywhere">
							{part.mono}
						</span>
					);
				}
				return (
					<strong key={`${i}-${part.strong}`} className="font-semibold">
						{part.strong}
					</strong>
				);
			})}
		</>
	);
}

type Step = { key: string; parts: Seg[] | string; pnr?: boolean };

function Steps({ steps }: { steps: Step[] }) {
	return (
		<Section title={text.stepsTitle}>
			<ol className="flex list-none flex-col divide-y">
				{steps.map((step, i) => (
					<li
						key={step.key}
						className="grid grid-cols-[1.5rem_minmax(0,1fr)] gap-2 py-2 text-sm first:pt-0"
					>
						<span
							aria-hidden
							className={cn(
								"grid size-6 place-items-center rounded-full border font-semibold",
								step.pnr ? "border-warning text-warning" : "border-input",
							)}
						>
							{i + 1}
						</span>
						<span className="min-w-0 wrap-anywhere">
							<Rich parts={step.parts} />
						</span>
					</li>
				))}
			</ol>
		</Section>
	);
}

function ServerOption({
	id,
	target,
	disabled,
}: {
	id: string;
	target: DbTargetServer;
	disabled: boolean;
}) {
	return (
		<Label
			htmlFor={id}
			className={cn(
				"grid grid-cols-[1rem_minmax(0,1fr)] items-start gap-x-4 rounded-lg border px-4 py-2 leading-normal font-normal has-[:focus-visible]:ring-2 has-[:focus-visible]:ring-ring",
				disabled
					? "cursor-not-allowed text-muted-foreground"
					: "cursor-pointer has-[[data-state=checked]]:border-primary-strong has-[[data-state=checked]]:bg-primary-subtle",
			)}
		>
			<RadioGroupItem
				value={targetKey(target)}
				id={id}
				disabled={disabled}
				className="mt-1"
			/>
			<span className="flex min-w-0 flex-col">
				<span className="font-semibold wrap-anywhere">
					{text.serverTitle(target.hostname, target.port)}
				</span>
				<span
					className={cn("wrap-anywhere", !disabled && "text-muted-foreground")}
				>
					{detailOf(target)}
				</span>
			</span>
		</Label>
	);
}

function ServerChoice({
	label,
	targets,
	selected,
	onChange,
	engine,
}: {
	label: string | undefined;
	targets: DbTargetServer[];
	selected: DbTargetServer | undefined;
	onChange: (key: string) => void;
	engine: string;
}) {
	const id = useId();
	const none = targets.every((t) => !t.compatible);
	const select = targets.length > MANY_TARGETS;
	return (
		<div className="flex flex-col gap-2">
			{label && <Label id={`${id}-label`}>{label}</Label>}
			{select ? (
				<Select
					value={selected ? targetKey(selected) : ""}
					onValueChange={onChange}
				>
					<SelectTrigger
						aria-labelledby={`${id}-label`}
						className="h-10 w-full"
					>
						<SelectValue placeholder={text.manyTargets} />
					</SelectTrigger>
					<SelectContent>
						{targets.map((t) => (
							<SelectItem
								key={targetKey(t)}
								value={targetKey(t)}
								disabled={!t.compatible}
							>
								{`${text.serverTitle(t.hostname, t.port)} · ${detailOf(t)}`}
							</SelectItem>
						))}
					</SelectContent>
				</Select>
			) : (
				<RadioGroup
					aria-labelledby={label ? `${id}-label` : undefined}
					value={selected ? targetKey(selected) : ""}
					onValueChange={onChange}
					className="gap-2"
				>
					{targets.map((t) => (
						<ServerOption
							key={targetKey(t)}
							id={`${id}-${targetKey(t)}`}
							target={t}
							disabled={!t.compatible}
						/>
					))}
				</RadioGroup>
			)}
			{none && (
				<p className="text-sm text-muted-foreground">
					{text.noTarget}{" "}
					<a
						href={text.noTargetUrl(engine)}
						target="_blank"
						rel="noreferrer"
						className="rounded-sm text-primary-strong"
					>
						{text.noTargetLink}
					</a>
				</p>
			)}
		</div>
	);
}

function replaceHelp(
	row: DbTargetServer | undefined,
	db: string,
	engine: string,
	unverified: boolean,
) {
	if (unverified) return text.replaceUnsigned;
	if (!row) return text.replaceNoServer;
	if (row.replace_allowed) return undefined;
	switch (row.replace_reason) {
		case "disabled":
			return (
				<>
					{text.replaceOffHead(row.hostname)}{" "}
					<code className="font-mono">{text.replaceOffCommand}</code>{" "}
					{text.replaceOffIn}{" "}
					<span className="font-mono">{text.replaceOffFile}</span>{" "}
					<a
						href={text.replaceOffUrl(engine)}
						target="_blank"
						rel="noreferrer"
						className="rounded-sm text-primary-strong"
					>
						{text.replaceOffHow}
					</a>
				</>
			);
		case "missing":
			return text.replaceMissing(db);
		default:
			return reasonText(row.replace_reason, row.hostname);
	}
}

function Form({
	snapshot,
	facts,
	targets,
	stamp,
	reload,
	onDone,
}: {
	snapshot: RestoreSnapshot;
	facts: DbSnapshotFacts | undefined;
	targets: DbRestoreTargets;
	stamp: number;
	reload: () => void;
	onDone: () => void;
}) {
	const id = useId();
	const navigate = useNavigate();
	const queryClient = useQueryClient();
	const create = useCreateDbRestore();
	const [takenByServer, setTaken] = useState<string[]>([]);

	const db = targets.source.database;
	const engine = targets.engine;
	const postgres = engine === "postgres";
	const unverified = snapshot.verified_by == null;
	const [acceptUnverified, setAcceptUnverified] = useState(false);

	const servers = [...targets.targets].sort(
		(a, b) => Number(b.is_source) - Number(a.is_source),
	);
	const sourceRow = servers.find((t) => t.is_source);
	const help = replaceHelp(sourceRow, db, engine, unverified);
	const [wantReplace, setWantReplace] = useState(false);
	const replacing = wantReplace && help === undefined && sourceRow != null;

	const [picked, setPicked] = useState<string>();
	const compatible = servers.filter((t) => t.compatible);
	const target = replacing
		? sourceRow
		: (compatible.find((t) => targetKey(t) === picked) ?? compatible[0]);

	const [edited, setEdited] = useState<string>();
	const name = edited ?? `${db}_restored_${ymd(snapshot.time)}`;
	const maxName = postgres ? 63 : 64;
	const nameSize = postgres
		? new TextEncoder().encode(name).length
		: [...name].length;
	const nameEmpty = name.trim() === "";
	const nameTooLong = nameSize > maxName;
	const nameTaken =
		target !== undefined &&
		(target.databases.includes(name) || takenByServer.includes(name));
	const nameError = nameEmpty || nameTooLong || nameTaken;

	const [confirmedFor, setConfirmedFor] = useState<string>();
	const confirmKey = target && `${targetKey(target)}@${stamp}`;
	const error = create.error;
	const refused = error !== null && error.code !== "step_up_required";
	const confirmed =
		confirmKey !== undefined && confirmedFor === confirmKey && !refused;

	const canStart = replacing
		? target !== undefined && confirmed
		: target !== undefined && !nameError && (!unverified || acceptUnverified);
	const sending = create.isPending;

	function start(event: FormEvent) {
		event.preventDefault();
		if (!target || !canStart || sending) return;
		const base = {
			snapshot_id: snapshot.id,
			target_host_id: target.host_id,
			server_id: target.server_id,
		};
		const data: DbRestoreBody = replacing
			? {
					...base,
					mode: "replace",
					...(postgres && { expected_oid: target.replace_database?.oid }),
				}
			: {
					...base,
					mode: "new",
					name,
					...(unverified && { accept_unverified: true }),
				};
		create.mutate(
			{ data },
			{
				onSuccess: ({ job_id }) => {
					void queryClient.invalidateQueries({
						queryKey: getListJobsQueryKey(),
					});
					onDone();
					void navigate({ to: "/jobs/$id", params: { id: job_id } });
				},
				onError: (e) => {
					if (e.code === "db_exists") setTaken((list) => [...list, name]);
				},
			},
		);
	}

	function retry() {
		create.reset();
		setConfirmedFor(undefined);
		reload();
	}

	const submitAlert =
		error === null ||
		error.code === "db_exists" ||
		error.code === "step_up_required"
			? undefined
			: (REFUSED.has(error.code) ? copy.errors.refused : copy.errors.submit)(
					text.failed,
					error.message,
				);

	const host = target?.hostname ?? "";
	const size = formatBytes(facts?.dump_size ?? snapshot.stats.bytes_total);
	const foreign =
		target !== undefined && target.host_id !== targets.source.host_id;
	const before = `${db}_before_restore_${ymd(Date.now())}`;

	const steps: Step[] = replacing
		? [
				{
					key: "temp",
					parts: text.steps.tempNoSize(postgres ? "database" : "schema", host),
				},
				{ key: "stop", parts: text.steps.stopOnFail(db) },
				postgres
					? { key: "swap", parts: text.steps.renameLive(db, before), pnr: true }
					: {
							key: "swap",
							parts: text.steps.moveTables(db, before),
							pnr: true,
						},
				postgres
					? { key: "done", parts: text.steps.renameTemp(db) }
					: { key: "done", parts: text.steps.nothingDeleted },
			]
		: [
				{ key: "create", parts: text.steps.create(name, host) },
				postgres
					? { key: "roles", parts: text.steps.rolesGeneric }
					: { key: "roles", parts: text.steps.grantsKept },
				{ key: "stream", parts: text.steps.stream(size, db) },
				...(foreign
					? [
							{
								key: "foreign",
								parts: text.steps.foreignSql(targets.source.hostname, host),
							},
						]
					: []),
			];

	return (
		<form onSubmit={start} className="flex min-h-0 flex-col gap-6">
			<div className="-mx-6 -my-1 flex min-h-0 flex-col gap-6 overflow-y-auto px-6 py-1">
				<div className="flex flex-col gap-4">
					{unverified && !replacing && (
						<ConfirmCheckbox
							checked={acceptUnverified}
							onChange={setAcceptUnverified}
							label={text.unverifiedConfirm}
						/>
					)}
					<div className="flex flex-col gap-2">
						<Label>{common.from}</Label>
						<p className="text-sm wrap-anywhere">
							{common.fromValue(
								targets.source.hostname,
								shortId(snapshot.id),
								formatDateTime(snapshot.time),
								size,
							)}
						</p>
					</div>

					<RestoreAsChoice
						replacing={replacing}
						onChange={(replace) => {
							setWantReplace(replace);
							setConfirmedFor(undefined);
							create.reset();
						}}
						newLabel={text.asNew}
						replaceLabel={text.asReplace(db)}
						help={help}
						note={
							sourceRow?.replaced_since ? text.replacedSince(db) : undefined
						}
					/>

					{replacing ? (
						<ServerChoice
							label={undefined}
							targets={sourceRow ? [sourceRow] : []}
							selected={sourceRow}
							onChange={() => {}}
							engine={engine}
						/>
					) : (
						<ServerChoice
							label={text.server}
							targets={servers}
							selected={target}
							onChange={(value) => {
								setPicked(value);
								create.reset();
							}}
							engine={engine}
						/>
					)}

					{!replacing && (
						<div className="flex flex-col gap-2">
							<Label htmlFor={`${id}-name`}>{text.name}</Label>
							<Input
								id={`${id}-name`}
								className="h-10 font-mono"
								value={name}
								spellCheck={false}
								autoComplete="off"
								aria-invalid={nameError}
								aria-describedby={nameError ? `${id}-name-error` : undefined}
								onChange={(event) => {
									setEdited(event.target.value);
									create.reset();
								}}
							/>
							{nameEmpty ? (
								<FieldMessage id={`${id}-name-error`}>
									{text.nameEmpty}
								</FieldMessage>
							) : nameTooLong ? (
								<FieldMessage id={`${id}-name-error`}>
									{text.nameTooLong(maxName, postgres ? "bytes" : "characters")}
								</FieldMessage>
							) : nameTaken ? (
								<FieldMessage id={`${id}-name-error`}>
									{text.nameTaken(name, host)}
								</FieldMessage>
							) : null}
						</div>
					)}
				</div>

				{target && <Steps steps={steps} />}

				{replacing && !postgres && target && (
					<Alert role="status">
						<TriangleAlert aria-hidden className="text-warning" />
						<AlertTitle>{text.notAtomic.title}</AlertTitle>
						<AlertDescription className="flex flex-col gap-1 [&_p:not(:last-child)]:mb-0">
							<p>{text.notAtomic.body}</p>
							<p>{text.notAtomic.objects(before)}</p>
						</AlertDescription>
					</Alert>
				)}

				{replacing && target && (
					<ConfirmCheckbox
						checked={confirmed}
						onChange={(value) => {
							create.reset();
							setConfirmedFor(value ? confirmKey : undefined);
						}}
						label={text.replaceConfirm(db, target.hostname)}
					/>
				)}
			</div>

			{submitAlert && (
				<SubmitAlert
					message={submitAlert}
					onRetry={error && RETRYABLE.has(error.code) ? retry : undefined}
				/>
			)}

			<DialogFooter>
				<Button
					type="button"
					variant="outline"
					disabled={sending}
					onClick={onDone}
				>
					{text.dismiss}
				</Button>
				<Button
					type="submit"
					variant={replacing ? "destructive" : "default"}
					disabled={!canStart || sending}
				>
					{sending && <Spinner />}
					{replacing ? text.replaceButton(db) : text.restore}
				</Button>
			</DialogFooter>
		</form>
	);
}

function Loader({
	snapshot,
	facts,
	onDone,
}: {
	snapshot: RestoreSnapshot;
	facts: DbSnapshotFacts | undefined;
	onDone: () => void;
}) {
	const targets = useDbRestoreTargets(snapshot.id);
	if (targets.isError) {
		return (
			<div className="flex flex-col gap-6">
				<SubmitAlert
					message={text.loadFailed}
					onRetry={() => void targets.refetch()}
				/>
				<DialogFooter>
					<Button type="button" variant="outline" onClick={onDone}>
						{text.dismiss}
					</Button>
				</DialogFooter>
			</div>
		);
	}
	if (targets.data === undefined) {
		return (
			<div className="flex flex-col gap-6">
				<div aria-hidden className="flex flex-col gap-4">
					<Skeleton className="h-10 w-full" />
					<Skeleton className="h-10 w-full" />
					<Skeleton className="h-10 w-full" />
				</div>
				<DialogFooter>
					<Button type="button" variant="outline" onClick={onDone}>
						{text.dismiss}
					</Button>
					<Button type="submit" disabled>
						{text.restore}
					</Button>
				</DialogFooter>
			</div>
		);
	}
	return (
		<Form
			snapshot={snapshot}
			facts={facts}
			targets={targets.data}
			stamp={targets.dataUpdatedAt}
			reload={() => void targets.refetch()}
			onDone={onDone}
		/>
	);
}

export function DbRestoreDialog({
	open,
	onOpenChange,
	snapshot,
	facts,
	onCloseAutoFocus,
}: {
	open: boolean;
	onOpenChange: (open: boolean) => void;
	snapshot: RestoreSnapshot;
	facts: DbSnapshotFacts | undefined;
	onCloseAutoFocus: (event: Event) => void;
}) {
	return (
		<GuestRestoreDialog
			open={open}
			onOpenChange={onOpenChange}
			title={text.title(facts?.database)}
			onCloseAutoFocus={onCloseAutoFocus}
			mutationKey={getCreateDbRestoreMutationKey()}
		>
			<Loader
				snapshot={snapshot}
				facts={facts}
				onDone={() => onOpenChange(false)}
			/>
		</GuestRestoreDialog>
	);
}
