import { useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "@tanstack/react-router";
import { TriangleAlert } from "lucide-react";
import { type FormEvent, useId, useState } from "react";
import {
	getCreatePgPitrMutationKey,
	getListJobsQueryKey,
	useCreatePgPitr,
	useListRestoreHosts,
	useRecoveryWindow,
} from "@/api/gen/endpoints";
import type {
	HostDetail,
	PgPitrActionDto,
	PgPitrBody,
	SourceGroup,
} from "@/api/gen/model";
import { OptionRow } from "@/components/option-row";
import { TextWithPaths } from "@/components/path-text";
import {
	ConfirmCheckbox,
	FieldMessage,
	GuestRestoreDialog,
	type Step,
	Steps,
	SubmitAlert,
	submitMessage,
} from "@/components/restore/guest-restore-parts";
import { HostPicker, isRestoreTarget } from "@/components/restore/host-picker";
import { RecoveryRanges } from "@/components/restore/recovery-ranges";
import { Rich } from "@/components/rich-text";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { DialogFooter } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { RadioGroup } from "@/components/ui/radio-group";
import {
	Select,
	SelectContent,
	SelectItem,
	SelectTrigger,
	SelectValue,
} from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { copy } from "@/copy";
import type { Seg } from "@/copy.restore";
import { formatDuration, formatMoment } from "@/lib/format";
import {
	baseFor,
	browserOffset,
	lastInterval,
	latestGap,
	locate,
	OFFSETS,
	ranges,
	toRfc3339,
} from "@/lib/pitr";

const pitr = copy.restore.pitr;
const MINUTE = 60_000;

/** Where a cluster is restored when no folder is given. */
const PITR_ROOT = "/var/lib/lodestore-pitr";
/** The longest folder whose unix socket still fits the address of one. */
const MAX_DIRECTORY = 88;

type StepName = "target" | "destination" | "confirm";
const STEP_NUMBER = { target: 1, destination: 2, confirm: 3 } as const;

/** What the date and time fields hold; `offset` is the one a default came with. */
type Moment = {
	date: string;
	time: string;
	offset?: string;
	typed: boolean;
};

/** The browser's wall clock at `ms`. */
function momentAt(ms: number): Moment {
	const at = new Date(ms);
	const two = (n: number) => String(n).padStart(2, "0");
	return {
		date: `${at.getFullYear()}-${two(at.getMonth() + 1)}-${two(at.getDate())}`,
		time: `${two(at.getHours())}:${two(at.getMinutes())}:${two(at.getSeconds())}`,
		offset: browserOffset(at),
		typed: false,
	};
}

/** The first whole minute a range that starts at `ms` can be restored to. */
const firstMinuteAfter = (ms: number) =>
	Math.ceil((ms + 1000) / MINUTE) * MINUTE;

function gapReason(reason: string) {
	if (reason === "conflict") return pitr.range.conflict;
	if (reason === "timeline_mismatch") return pitr.range.mismatch;
	return pitr.range.missing;
}

function offsetOf({ date, time }: Moment) {
	const local = new Date(`${date}T${time}`);
	return browserOffset(Number.isNaN(local.getTime()) ? new Date() : local);
}

/** Why the server would refuse `directory` on a host that allows `roots`. */
function directoryProblem(directory: string, roots: string[]) {
	const bare = roots.map((root) => root.replace(/\/+$/, ""));
	const inside = (path: string) =>
		bare.some((root) => path.startsWith(`${root}/`));
	if (directory === "") {
		// The default is a new folder under PITR_ROOT.
		return inside(`${PITR_ROOT}/new`)
			? undefined
			: pitr.directoryRequired(roots);
	}
	if (!directory.startsWith("/")) return pitr.directoryInvalid;
	const spelled =
		directory.length <= MAX_DIRECTORY &&
		/^[A-Za-z0-9._/-]+$/.test(directory) &&
		directory
			.slice(1)
			.split("/")
			.every((part) => part !== "" && part !== "." && part !== "..");
	if (!spelled) return pitr.directorySpelling;
	return inside(directory) && !bare.includes(directory)
		? undefined
		: pitr.directoryOutside(roots);
}

/** A field described by what is wrong with it, or else by its hint. */
function TextField({
	label,
	value,
	onChange,
	hint,
	problem,
	numeric,
}: {
	label: string;
	value: string;
	onChange: (value: string) => void;
	hint?: string;
	problem?: string;
	numeric?: boolean;
}) {
	const id = useId();
	return (
		<div className="flex flex-col gap-2">
			<Label htmlFor={id}>{label}</Label>
			<Input
				id={id}
				inputMode={numeric ? "numeric" : undefined}
				autoComplete="off"
				spellCheck={false}
				className="h-10 font-mono"
				value={value}
				aria-invalid={problem !== undefined}
				aria-describedby={`${id}-note`}
				onChange={(event) => onChange(event.target.value)}
			/>
			{problem !== undefined ? (
				<FieldMessage id={`${id}-note`}>
					<TextWithPaths text={problem} />
				</FieldMessage>
			) : (
				hint !== undefined && (
					<p id={`${id}-note`} className="text-sm text-muted-foreground">
						<TextWithPaths text={hint} />
					</p>
				)
			)}
		</div>
	);
}

function TimelineSelect({
	options,
	value,
	onChange,
}: {
	options: number[];
	value: number | undefined;
	onChange: (tli: number) => void;
}) {
	const id = useId();
	return (
		<div className="flex flex-col gap-2">
			<Label htmlFor={id}>{pitr.timeline}</Label>
			<Select
				value={value === undefined ? "" : String(value)}
				onValueChange={(next) => onChange(Number(next))}
			>
				<SelectTrigger
					id={id}
					aria-describedby={`${id}-hint`}
					className="h-10 w-full"
				>
					<SelectValue />
				</SelectTrigger>
				<SelectContent>
					{options.map((tli) => (
						<SelectItem key={tli} value={String(tli)}>
							{tli}
						</SelectItem>
					))}
				</SelectContent>
			</Select>
			<p id={`${id}-hint`} className="text-sm text-muted-foreground">
				{pitr.chooseTimeline}
			</p>
		</div>
	);
}

function Form({
	host,
	group,
	onDone,
}: {
	host: HostDetail;
	group: SourceGroup;
	onDone: () => void;
}) {
	const id = useId();
	const navigate = useNavigate();
	const queryClient = useQueryClient();
	const create = useCreatePgPitr();
	const sysid = group.server_id ?? "";
	const query = useRecoveryWindow(host.id, sysid);
	const recovery = query.data;
	const [chosen, setChosen] = useState<number>();
	const forks = recovery?.ambiguous_timeline ? recovery.leaves : [];
	// A choice lasts as long as it is on offer.
	if (recovery && chosen !== undefined && !forks.includes(chosen)) {
		setChosen(undefined);
	}
	// The window as seen from the chosen timeline; unchosen, its own.
	const view =
		recovery && chosen !== undefined
			? { ...recovery, timeline: chosen }
			: recovery;
	const decided =
		view !== undefined && (forks.length === 0 || chosen !== undefined);
	const hosts = useListRestoreHosts().data ?? [];

	const [step, setStep] = useState<StepName>("target");
	const [kind, setKind] = useState<"latest" | "time">("time");
	const [moment, setMoment] = useState<Moment>();
	const [zone, setZone] = useState<string>();
	const [action, setAction] = useState<PgPitrActionDto>("pause");
	const [picked, setPicked] = useState<string>();
	const [directory, setDirectory] = useState("");
	const [port, setPort] = useState("");
	// The name of the missing file the user agreed to stop before, not a yes.
	const [accepted, setAccepted] = useState<string>();

	const last = view && lastInterval(view);
	const shown: Moment =
		moment ??
		(last
			? momentAt(Math.floor(Date.parse(last.end_time) / MINUTE) * MINUTE)
			: { date: "", time: "", typed: false });
	const offset = zone ?? shown.offset ?? offsetOf(shown);
	const time = toRfc3339(shown.date, shown.time, offset);
	const now = Date.now();
	const list = decided ? ranges(view, now) : [];
	const place =
		decided && kind === "time" && time
			? locate(view, Date.parse(time), now)
			: undefined;
	const cut = decided && kind === "latest" ? latestGap(view) : undefined;
	const consented = cut !== undefined && accepted === cut.gap.name;
	const targetOk =
		decided &&
		last !== undefined &&
		(kind === "latest"
			? cut === undefined || consented
			: place?.kind === "inside");
	// The window was read again and the target no longer holds: show why.
	if (step !== "target" && recovery && !targetOk) setStep("target");

	const targetMs =
		kind === "latest"
			? last && Date.parse(last.end_time)
			: time === undefined
				? undefined
				: Date.parse(time);
	const base =
		decided && targetMs !== undefined ? baseFor(view, targetMs) : undefined;
	const selected =
		kind === "latest"
			? list.find((r) => r.kind === "ok")
			: place && "range" in place
				? place.range
				: undefined;
	const problem =
		place?.kind === "gap"
			? pitr.inGap(
					formatMoment(place.before),
					place.after === undefined
						? undefined
						: formatMoment(firstMinuteAfter(place.after)),
				)
			: place?.kind === "outside"
				? pitr.outside(formatMoment(place.from), formatMoment(place.to))
				: undefined;
	const describedBy = problem ? `${id}-problem` : undefined;

	const source = hosts.find((h) => h.host_id === host.id);
	const sourceKey = source && isRestoreTarget(source) ? source.key : undefined;
	const targetKey = picked ?? sourceKey;
	const destination = hosts.find((h) => h.key === targetKey);
	const roots = destination?.pitr_roots;
	const hostProblem =
		destination === undefined
			? undefined
			: destination.repository_id !== host.repository_id
				? pitr.otherRepository(destination.hostname)
				: roots == null
					? pitr.agentTooOld(destination.hostname)
					: roots.length === 0
						? pitr.noRoots(destination.hostname)
						: undefined;
	// The folders to check against, once the host takes a restore at all.
	const folders = hostProblem === undefined ? (roots ?? []) : [];
	const folderProblem =
		folders.length > 0 ? directoryProblem(directory, folders) : undefined;
	const portProblem =
		port === "" ||
		(/^\d+$/.test(port) && Number(port) >= 1024 && Number(port) <= 65535)
			? undefined
			: pitr.portInvalid;
	const destinationOk =
		destination !== undefined &&
		hostProblem === undefined &&
		folderProblem === undefined &&
		portProblem === undefined;
	// The hosts were read again and the destination no longer holds.
	if (step === "confirm" && !destinationOk) setStep("destination");

	const sending = create.isPending;
	const ready = targetOk && (step === "target" || destinationOk);
	const failure =
		create.error?.code === "step_up_required"
			? undefined
			: submitMessage(create.error, pitr.failed);

	function type(part: Partial<Moment>) {
		setMoment({ ...shown, ...part, offset: undefined, typed: true });
	}

	function choose(tli: number) {
		setChosen(tli);
		// The default is the end of a timeline; what the user typed stays.
		if (!moment?.typed) setMoment(undefined);
	}

	function submit(event: FormEvent) {
		event.preventDefault();
		if (!ready || sending) return;
		if (step === "target") {
			// The end of a live window moves on; what was seen is what is sent.
			setMoment(shown);
			setStep("destination");
			return;
		}
		if (step === "destination") {
			setStep("confirm");
			return;
		}
		const data: PgPitrBody = {
			host_id: host.id,
			sysid,
			target: {
				...(kind === "latest"
					? { kind, ...(cut && { accept_gap: cut.gap.name }) }
					: { kind, time }),
				...(chosen !== undefined && { timeline: chosen }),
			},
			...(kind === "time" && { action }),
			target_host_id: destination?.host_id,
			...(directory !== "" && { directory }),
			...(port !== "" && { port: Number(port) }),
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
			},
		);
	}

	const where = destination?.hostname ?? "";
	const into: Seg[] = directory ? [{ path: directory }] : pitr.defaultDirectory;
	const steps: Step[] = [
		{
			key: "base",
			parts: base
				? pitr.steps.base(formatMoment(Date.parse(base.time)), into, where)
				: pitr.steps.baseChosen(into, where),
		},
		{
			key: "replay",
			parts:
				kind === "latest" && last
					? pitr.steps.replayLatest(
							formatMoment(Date.parse(last.end_time)),
							last.end_lsn,
						)
					: pitr.steps.replay(
							pitr.targetTime(shown.date, time?.slice(11, 19) ?? "", offset),
						),
		},
		{
			key: "start",
			parts: pitr.steps.start(
				port ? [pitr.portValue(port)] : pitr.defaultPort,
				kind === "latest" || action === "promote",
			),
		},
	];
	const others = recovery?.other_hosts ?? [];

	return (
		<form onSubmit={submit} noValidate className="flex min-h-0 flex-col gap-6">
			<p className="-mt-4 text-sm text-muted-foreground">
				{pitr.step(STEP_NUMBER[step], pitr.stepNames[step])}
			</p>
			<div className="-mx-6 -my-1 flex min-h-0 flex-col gap-4 overflow-y-auto px-6 py-1">
				{step === "target" && recovery === undefined && query.isError && (
					<SubmitAlert
						message={pitr.loadFailed}
						onRetry={() => void query.refetch()}
					/>
				)}
				{step === "target" && !(recovery === undefined && query.isError) && (
					<>
						{forks.length > 0 && (
							<TimelineSelect
								options={forks}
								value={chosen}
								onChange={choose}
							/>
						)}
						<div className="flex flex-col gap-2">
							<Label id={`${id}-to`}>{pitr.restoreTo}</Label>
							<ToggleGroup
								type="single"
								variant="outline"
								size="lg"
								spacing={0}
								aria-labelledby={`${id}-to`}
								value={kind}
								onValueChange={(next) => next && setKind(next as typeof kind)}
							>
								{(["latest", "time"] as const).map((value) => (
									<ToggleGroupItem
										key={value}
										value={value}
										className="px-4 font-normal data-[state=on]:bg-primary-subtle data-[state=on]:font-semibold data-[state=on]:text-primary-strong"
									>
										{pitr.target[value]}
									</ToggleGroupItem>
								))}
							</ToggleGroup>
						</div>
						{kind === "time" && (
							<div className="grid gap-4 min-[680px]:grid-cols-3">
								<div className="flex flex-col gap-2">
									<Label htmlFor={`${id}-date`}>{pitr.date}</Label>
									<Input
										id={`${id}-date`}
										type="date"
										className="h-10"
										value={shown.date}
										aria-describedby={describedBy}
										onChange={(event) => type({ date: event.target.value })}
									/>
								</div>
								<div className="flex flex-col gap-2">
									<Label htmlFor={`${id}-time`}>{pitr.time}</Label>
									<Input
										id={`${id}-time`}
										type="time"
										step={1}
										className="h-10"
										value={shown.time}
										aria-invalid={problem !== undefined}
										aria-describedby={describedBy}
										onChange={(event) => type({ time: event.target.value })}
									/>
								</div>
								<div className="flex flex-col gap-2">
									<Label htmlFor={`${id}-zone`}>{pitr.zone}</Label>
									<Select value={offset} onValueChange={setZone}>
										<SelectTrigger id={`${id}-zone`} className="h-10 w-full">
											<SelectValue />
										</SelectTrigger>
										<SelectContent>
											{OFFSETS.map((value) => (
												<SelectItem key={value} value={value}>
													{pitr.zoneValue(value)}
												</SelectItem>
											))}
										</SelectContent>
									</Select>
								</div>
							</div>
						)}
						{problem && (
							<FieldMessage id={`${id}-problem`}>{problem}</FieldMessage>
						)}
						{recovery === undefined ? (
							<div aria-hidden className="flex flex-col gap-4">
								<Skeleton className="h-10 w-full" />
								<Skeleton className="h-10 w-full" />
								<Skeleton className="h-10 w-full" />
							</div>
						) : last === undefined ? (
							<p className="text-sm text-muted-foreground">{pitr.nothingYet}</p>
						) : !decided ? null : (
							<RecoveryRanges
								ranges={list}
								selected={selected}
								detail={
									selected?.kind === "gap" ? (
										<Rich
											parts={gapReason(selected.gap.reason)(selected.gap.name)}
										/>
									) : (
										base &&
										targetMs !== undefined &&
										pitr.range.replay(
											formatMoment(Date.parse(base.time)),
											formatDuration(targetMs - Date.parse(base.time)),
										)
									)
								}
							/>
						)}
						{cut && (
							<div className="flex flex-col gap-2">
								<Alert role="status">
									<TriangleAlert aria-hidden className="text-warning" />
									<AlertDescription className="text-foreground">
										{pitr.gapAfter(formatMoment(cut.from))}
									</AlertDescription>
								</Alert>
								<ConfirmCheckbox
									checked={consented}
									onChange={(value) =>
										setAccepted(value ? cut.gap.name : undefined)
									}
									label={pitr.acceptGap(formatMoment(cut.from))}
								/>
							</div>
						)}
						{kind === "time" ? (
							<div className="flex flex-col gap-2">
								<Label id={`${id}-reach`}>{pitr.onReach}</Label>
								<RadioGroup
									aria-labelledby={`${id}-reach`}
									value={action}
									onValueChange={(next) => setAction(next as PgPitrActionDto)}
									className="gap-2"
								>
									<OptionRow
										id={`${id}-pause`}
										value="pause"
										title={pitr.pause}
										hint={pitr.pauseHint}
									/>
									<OptionRow
										id={`${id}-promote`}
										value="promote"
										title={pitr.promote}
										hint={pitr.opensNow}
									/>
								</RadioGroup>
							</div>
						) : (
							<p className="text-sm text-muted-foreground">{pitr.opensNow}</p>
						)}
					</>
				)}
				{step === "destination" && (
					<>
						<div className="flex flex-col gap-2">
							<Label>{pitr.host}</Label>
							<HostPicker
								mode="target"
								value={targetKey}
								sourceKey={sourceKey}
								onChange={setPicked}
								invalid={hostProblem !== undefined}
								describedBy={hostProblem ? `${id}-host` : undefined}
							/>
							{hostProblem && (
								<FieldMessage id={`${id}-host`}>{hostProblem}</FieldMessage>
							)}
						</div>
						<TextField
							label={pitr.directory}
							value={directory}
							onChange={setDirectory}
							problem={folderProblem}
							hint={
								folders.length > 0
									? pitr.directoryHint(PITR_ROOT, folders)
									: undefined
							}
						/>
						<TextField
							label={pitr.port}
							value={port}
							onChange={setPort}
							hint={pitr.portHint}
							problem={portProblem}
							numeric
						/>
					</>
				)}
				{step === "confirm" && (
					<>
						<Steps title={copy.restore.db.stepsTitle} steps={steps} />
						{others.length > 0 && (
							<Alert role="status">
								<TriangleAlert aria-hidden className="text-warning" />
								<AlertDescription>
									{pitr.otherHosts(
										others.map((other) => other.name),
										host.hostname,
									)}
								</AlertDescription>
							</Alert>
						)}
						<p className="text-sm text-muted-foreground">
							{pitr.backupsWait(where)}
						</p>
					</>
				)}
			</div>

			{failure && <SubmitAlert message={failure} />}

			<DialogFooter>
				<Button
					type="button"
					variant="outline"
					disabled={sending}
					onClick={onDone}
				>
					{pitr.cancel}
				</Button>
				{step !== "target" && (
					<Button
						type="button"
						variant="outline"
						disabled={sending}
						onClick={() => {
							create.reset();
							setStep(step === "confirm" ? "destination" : "target");
						}}
					>
						{pitr.back}
					</Button>
				)}
				<Button type="submit" disabled={!ready || sending}>
					{sending && <Spinner />}
					{step === "confirm" ? pitr.start : pitr.next}
				</Button>
			</DialogFooter>
		</form>
	);
}

export function PgPitrDialog({
	host,
	group,
	open,
	onOpenChange,
	onCloseAutoFocus,
}: {
	host: HostDetail;
	group: SourceGroup;
	open: boolean;
	onOpenChange: (open: boolean) => void;
	onCloseAutoFocus: (event: Event) => void;
}) {
	return (
		<GuestRestoreDialog
			open={open}
			onOpenChange={onOpenChange}
			title={pitr.title(host.hostname, group.port)}
			onCloseAutoFocus={onCloseAutoFocus}
			mutationKey={getCreatePgPitrMutationKey()}
		>
			<Form host={host} group={group} onDone={() => onOpenChange(false)} />
		</GuestRestoreDialog>
	);
}
