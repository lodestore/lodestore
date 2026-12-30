import { useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "@tanstack/react-router";
import { TriangleAlert } from "lucide-react";
import { type FormEvent, useId, useState } from "react";
import type { ApiError } from "@/api/fetcher";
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
	PgPitrTargetBody,
	RecoveryWindowDto,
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
import { failure } from "@/lib/failure";
import { formatDuration, formatMoment } from "@/lib/format";
import {
	baseFor,
	browserOffset,
	isLsn,
	lastInterval,
	latestGap,
	locate,
	locateLsn,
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
/** The longest name PostgreSQL gives a restore point, in bytes. */
const MAX_POINT_NAME = 63;

type Variant = "lsn" | "name" | "immediate";

/** Whether the window says what can be restored on `tli`: its own or a leaf of a fork. */
const describes = (window: RecoveryWindowDto, tli: number) =>
	tli === window.timeline ||
	(window.ambiguous_timeline && window.leaves.includes(tli));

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

/** What a refused restore says; `moment` is what the field says of it by now. */
function refusalText(error: ApiError, moment?: string) {
	const { code, message, status } = error;
	// These name files, timelines and times only the server knows.
	if (code === "pitr_timeline_ambiguous" || code === "pitr_latest_before_gap") {
		return message;
	}
	if (
		moment &&
		(code === "pitr_target_in_gap" || code === "pitr_target_outside_window")
	) {
		return moment;
	}
	return (
		pitr.errors[code] ??
		failure(
			error,
			(status >= 500 ? copy.errors.submit : copy.errors.refused)(
				pitr.failed,
				message,
			),
		)
	);
}

/** A field described by what is wrong with it, or else by its hint. */
function TextField({
	label,
	value,
	onChange,
	hint,
	problem,
	numeric,
	unlabelled,
}: {
	label: string;
	value: string;
	onChange: (value: string) => void;
	hint?: string;
	problem?: string;
	numeric?: boolean;
	/** The row above already shows the label. */
	unlabelled?: boolean;
}) {
	const id = useId();
	return (
		<div className="flex flex-col gap-2">
			{!unlabelled && <Label htmlFor={id}>{label}</Label>}
			<Input
				id={id}
				aria-label={unlabelled ? label : undefined}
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
	hint,
	auto,
	announced,
}: {
	options: number[];
	value: number | undefined;
	onChange: (tli: number | undefined) => void;
	hint?: string;
	/** An entry, chosen by default, that leaves the timeline to the server. */
	auto?: string;
	/** The hint arrived as the answer to a request. */
	announced?: boolean;
}) {
	const id = useId();
	return (
		<div className="flex flex-col gap-2">
			<Label htmlFor={id}>{pitr.timeline}</Label>
			<Select
				value={value !== undefined ? String(value) : auto ? "auto" : ""}
				onValueChange={(next) =>
					onChange(next === "auto" ? undefined : Number(next))
				}
			>
				<SelectTrigger
					id={id}
					aria-describedby={hint ? `${id}-hint` : undefined}
					className="h-10 w-full"
				>
					<SelectValue />
				</SelectTrigger>
				<SelectContent>
					{auto && <SelectItem value="auto">{auto}</SelectItem>}
					{options.map((tli) => (
						<SelectItem key={tli} value={String(tli)}>
							{tli}
						</SelectItem>
					))}
				</SelectContent>
			</Select>
			{hint && (
				<p
					id={`${id}-hint`}
					role={announced ? "alert" : undefined}
					className="text-sm text-muted-foreground"
				>
					<TextWithPaths text={hint} />
				</p>
			)}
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
	// What a refusal asked for instead; both last until the dialog closes.
	const [asked, setAsked] = useState<{
		timelines: number[];
		message: string;
	}>();
	// The hole the server found, which the window may not know of.
	const [found, setFound] = useState<{
		name: string;
		time: number;
		lsn: string;
		timeline: number | undefined;
	}>();
	// The timelines one of which has to be chosen.
	const offered =
		asked?.timelines ?? (recovery?.ambiguous_timeline ? recovery.leaves : []);
	const required = offered.length > 0;
	// A choice lasts as long as it is on offer.
	if (recovery && chosen !== undefined && !offered.includes(chosen)) {
		setChosen(undefined);
	}
	const hosts = useListRestoreHosts().data ?? [];

	const [step, setStep] = useState<StepName>("target");
	const [kind, setKind] = useState<"latest" | "time" | "advanced">("time");
	const [variant, setVariant] = useState<Variant>("lsn");
	const [lsn, setLsn] = useState("");
	// Absent until something is typed: an untouched field has nothing to refuse.
	const [name, setName] = useState<string>();
	// The timeline picked in Advanced; it counts only while that select shows.
	const [manual, setManual] = useState<number>();
	const [moment, setMoment] = useState<Moment>();
	const [zone, setZone] = useState<string>();
	const [action, setAction] = useState<PgPitrActionDto>("pause");
	const [picked, setPicked] = useState<string>();
	const [directory, setDirectory] = useState("");
	const [port, setPort] = useState("");
	// The name of the missing file the user agreed to stop before, not a yes.
	const [accepted, setAccepted] = useState<string>();

	const usable = (recovery?.timelines ?? [])
		.filter((t) => t.usable)
		.map((t) => t.tli);
	if (recovery && manual !== undefined && !usable.includes(manual)) {
		setManual(undefined);
	}
	const optional =
		!required && kind === "advanced" && (recovery?.timelines.length ?? 0) > 1;
	// The timeline the request names: never one whose select is off screen.
	const timeline = required ? chosen : optional ? manual : undefined;
	const decided = recovery !== undefined && (!required || chosen !== undefined);
	// The window from the timeline to be restored, if it describes that one;
	// without it the target is the server's to check.
	const seen =
		decided && (timeline === undefined || describes(recovery, timeline))
			? { ...recovery, timeline: timeline ?? recovery.timeline }
			: undefined;
	const view = seen ?? recovery;

	const last = view && lastInterval(view);
	const shown: Moment =
		moment ??
		(last
			? momentAt(Math.floor(Date.parse(last.end_time) / MINUTE) * MINUTE)
			: { date: "", time: "", typed: false });
	const offset = zone ?? shown.offset ?? offsetOf(shown);
	const time = toRfc3339(shown.date, shown.time, offset);
	const now = Date.now();
	const list = seen ? ranges(seen, now) : [];
	const place =
		seen && kind === "time" && time
			? locate(seen, Date.parse(time), now)
			: undefined;
	const server = found && found.timeline === timeline ? found : undefined;
	const hole = seen && latestGap(seen);
	const cut =
		kind === "latest" && decided
			? (server ?? (hole && { name: hole.gap.name, time: hole.from }))
			: undefined;
	const consented = cut !== undefined && accepted === cut.name;
	const lsnPlace = seen && isLsn(lsn) ? locateLsn(seen, lsn) : undefined;
	const lsnProblem =
		lsn === ""
			? undefined
			: !isLsn(lsn)
				? pitr.lsnInvalid
				: lsnPlace === "gap"
					? pitr.errors.pitr_target_in_gap
					: lsnPlace === "outside"
						? pitr.lsnOutside
						: undefined;
	const nameProblem =
		name === "" || new TextEncoder().encode(name).length > MAX_POINT_NAME
			? pitr.nameInvalid
			: undefined;
	const advancedOk =
		variant === "lsn"
			? lsn !== "" && lsnProblem === undefined
			: variant === "name"
				? name !== undefined && nameProblem === undefined
				: true;
	const targetOk =
		decided &&
		last !== undefined &&
		(kind === "latest"
			? cut === undefined || consented
			: kind === "advanced"
				? advancedOk
				: seen
					? place?.kind === "inside"
					: time !== undefined);
	// The window was read again and the target no longer holds: show why.
	if (step !== "target" && recovery && !targetOk) setStep("target");

	// Where Latest ends, as far as the window tells.
	const end =
		server ??
		(seen && last
			? { time: Date.parse(last.end_time), lsn: last.end_lsn }
			: undefined);
	const targetMs =
		kind === "latest"
			? end?.time
			: kind === "time" && time !== undefined
				? Date.parse(time)
				: undefined;
	const base =
		seen && targetMs !== undefined ? baseFor(seen, targetMs) : undefined;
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
	const error = create.error;
	const refusal =
		error === null ||
		error.code === "step_up_required" ||
		// The Timeline select says this one.
		(error.code === "pitr_timeline_ambiguous" && error.timelines?.length)
			? undefined
			: refusalText(error, problem);

	/** A refusal is about what was sent: a change takes its message away. */
	function forget() {
		// Never while it runs: that would allow a second job.
		if (!sending) create.reset();
	}

	function edit<T>(set: (value: T) => void) {
		return (value: T) => {
			forget();
			set(value);
		};
	}

	function type(part: Partial<Moment>) {
		forget();
		setMoment({ ...shown, ...part, offset: undefined, typed: true });
	}

	function choose(tli: number | undefined) {
		forget();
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
		const goal: PgPitrTargetBody =
			kind === "latest"
				? { kind, ...(cut && { accept_gap: cut.name }) }
				: kind === "time"
					? { kind, time }
					: variant === "lsn"
						? { kind: variant, lsn }
						: variant === "name"
							? { kind: variant, name }
							: { kind: variant };
		const data: PgPitrBody = {
			host_id: host.id,
			sysid,
			target: { ...goal, ...(timeline !== undefined && { timeline }) },
			...(kind !== "latest" && { action }),
			target_host_id: destination?.host_id,
			...(directory !== "" && { directory }),
			...(port !== "" && { port: Number(port) }),
		};
		create.mutate(
			{ data },
			{
				onError: ({ code, message, gap, timelines }) => {
					if (code === "pitr_timeline_ambiguous") {
						if (timelines?.length) setAsked({ timelines, message });
						void query.refetch();
						setStep("target");
					}
					if (code === "pitr_latest_before_gap" && gap) {
						setFound({
							name: gap.name,
							time: Date.parse(gap.from_time),
							lsn: gap.after_lsn,
							timeline,
						});
						setKind("latest");
						// Consent is to a hole as it was shown.
						setAccepted(undefined);
						setStep("target");
					}
				},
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
	const goalText =
		kind === "latest"
			? pitr.targetText.latest
			: kind === "time"
				? pitr.targetTime(shown.date, time?.slice(11, 19) ?? "", offset)
				: variant === "lsn"
					? pitr.targetText.lsn(lsn)
					: variant === "name"
						? pitr.targetText.name(name ?? "")
						: pitr.targetText.immediate;
	const replay =
		kind === "latest" && end
			? pitr.steps.replayLatest(formatMoment(end.time), end.lsn)
			: pitr.steps.replay(goalText);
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
				timeline === undefined
					? replay
					: [...replay, pitr.steps.onTimeline(timeline)],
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
						{required && (
							<TimelineSelect
								options={offered}
								value={chosen}
								onChange={choose}
								hint={asked?.message ?? pitr.chooseTimeline}
								announced={asked !== undefined}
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
								onValueChange={(next) =>
									next && edit(setKind)(next as typeof kind)
								}
							>
								{(["latest", "time", "advanced"] as const).map((value) => (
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
									<Select value={offset} onValueChange={edit(setZone)}>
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
						{kind === "advanced" && (
							<RadioGroup
								aria-label={pitr.target.kindLabel}
								value={variant}
								onValueChange={(next) => edit(setVariant)(next as Variant)}
								className="gap-2"
							>
								<OptionRow
									id={`${id}-lsn`}
									value="lsn"
									title={pitr.target.lsn}
								/>
								{variant === "lsn" && (
									<TextField
										unlabelled
										label={pitr.target.lsn}
										value={lsn}
										onChange={(value) => edit(setLsn)(value.trim())}
										problem={lsnProblem}
									/>
								)}
								<OptionRow
									id={`${id}-name`}
									value="name"
									title={pitr.target.name}
								/>
								{variant === "name" && (
									<TextField
										unlabelled
										label={pitr.target.name}
										value={name ?? ""}
										onChange={edit(setName)}
										hint={pitr.nameHint}
										problem={nameProblem}
									/>
								)}
								<OptionRow
									id={`${id}-immediate`}
									value="immediate"
									title={pitr.target.immediate}
								/>
							</RadioGroup>
						)}
						{optional && (
							<TimelineSelect
								options={usable}
								value={manual}
								onChange={edit(setManual)}
								auto={pitr.serverLine}
							/>
						)}
						{recovery === undefined ? (
							<div aria-hidden className="flex flex-col gap-4">
								<Skeleton className="h-10 w-full" />
								<Skeleton className="h-10 w-full" />
								<Skeleton className="h-10 w-full" />
							</div>
						) : last === undefined ? (
							<p className="text-sm text-muted-foreground">{pitr.nothingYet}</p>
						) : !seen ? null : (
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
										{pitr.gapAfter(formatMoment(cut.time))}
									</AlertDescription>
								</Alert>
								<ConfirmCheckbox
									checked={consented}
									onChange={(value) =>
										edit(setAccepted)(value ? cut.name : undefined)
									}
									label={pitr.acceptGap(formatMoment(cut.time))}
								/>
							</div>
						)}
						{kind !== "latest" ? (
							<div className="flex flex-col gap-2">
								<Label id={`${id}-reach`}>{pitr.onReach}</Label>
								<RadioGroup
									aria-labelledby={`${id}-reach`}
									value={action}
									onValueChange={(next) =>
										edit(setAction)(next as PgPitrActionDto)
									}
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
								onChange={edit(setPicked)}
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
							onChange={edit(setDirectory)}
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
							onChange={edit(setPort)}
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

			{refusal && <SubmitAlert message={refusal} />}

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
				{/* A new button per step: focus kept on one would let a second Enter
				    start the restore before Confirm is read. */}
				<Button key={step} type="submit" disabled={!ready || sending}>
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
