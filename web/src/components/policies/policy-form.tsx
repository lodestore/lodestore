import { ArrowDown, ArrowUp, ChevronDown, Plus, Search, X } from "lucide-react";
import { type ReactNode, useId, useState } from "react";
import { useListHosts } from "@/api/gen/endpoints";
import type {
	BackupPolicy,
	Hook,
	NonTransactional,
	RepositorySummary,
	Retention,
	ScheduleInfo,
	Selector,
	Source,
	SourceAvailability,
} from "@/api/gen/model";
import { LabelsEditor } from "@/components/labels-editor";
import { OptionRow } from "@/components/option-row";
import { PathText } from "@/components/path-text";
import {
	ErrorText,
	type FieldProblems,
	RowField,
} from "@/components/policies/form-field";
import { LimitsPanel } from "@/components/policies/limits-panel";
import { RetentionPanel } from "@/components/policies/retention-panel";
import { SchedulePanel } from "@/components/policies/schedule-panel";
import { SourcePicker } from "@/components/policies/source-picker";
import {
	SourceTypeCards,
	type SourceTypeState,
} from "@/components/policies/source-type-cards";
import { StatusBadge } from "@/components/status-badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
	Collapsible,
	CollapsibleContent,
	CollapsibleTrigger,
} from "@/components/ui/collapsible";
import {
	Field,
	FieldDescription,
	FieldGroup,
	FieldLabel,
	FieldLegend,
	FieldSet,
} from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { RadioGroup } from "@/components/ui/radio-group";
import {
	Select,
	SelectContent,
	SelectItem,
	SelectTrigger,
	SelectValue,
} from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { copy } from "@/copy";
import type { LabelRow } from "@/lib/labels";
import { useCan } from "@/lib/session";
import type { SourceType } from "@/lib/source-type";

const API_VERSION = "lodestore.io/v1alpha1";
const API_VERSION_SOURCES = "lodestore.io/v1alpha2";
const KIND = "BackupPolicy";
const HOSTS_LISTED = 10;
export const BLANK_LABEL: LabelRow = { key: "", value: "" };

export type HookDraft = {
	key: number;
	script: string;
	args: string;
	timeout: string;
	command: string | null;
	rawArgs?: string[];
};

export type ScheduleDraft = {
	cron: string;
	timezone: string;
	jitter: string;
	catchUpWindow: string;
	maxAge: string;
};

export type LimitsDraft = {
	uploadRate: string;
	maxRuntime: string;
	nice: string;
	ioniceClass: "" | "best-effort" | "idle";
	ioniceLevel: string;
};

export type RetentionDraft = {
	keepLast: string;
	keepWithin: string;
	keepDaily: string;
	keepWeekly: string;
	keepMonthly: string;
	includeStdin: boolean;
};

export const BLANK_RETENTION: RetentionDraft = {
	keepLast: "",
	keepWithin: "",
	keepDaily: "",
	keepWeekly: "",
	keepMonthly: "",
	includeStdin: false,
};

export const BLANK_SCHEDULE: ScheduleDraft = {
	cron: "",
	timezone: "UTC",
	jitter: "",
	catchUpWindow: "",
	maxAge: "",
};

export const BLANK_LIMITS: LimitsDraft = {
	uploadRate: "",
	maxRuntime: "",
	nice: "",
	ioniceClass: "",
	ioniceLevel: "",
};

export type SourceDraft = {
	type: SourceType;
	guests: {
		mode: "pick" | "pool" | "tags";
		vmids: number[];
		pool: string;
		tags: string[];
	};
	databases: {
		mode: "all" | "pick" | "except";
		pick: string[];
		except: string[];
	};
	nonTransactional?: NonTransactional | null;
	pgMode: "dump" | "physical";
	mixed: Source | null;
};

export const BLANK_SOURCE: SourceDraft = {
	type: "files",
	guests: { mode: "pick", vmids: [], pool: "", tags: [] },
	databases: { mode: "all", pick: [], except: [] },
	pgMode: "dump",
	mixed: null,
};

const byNumber = (a: number, b: number) => a - b;

export function sourceFromDraft(draft: SourceDraft): Source | undefined {
	const { type } = draft;
	if (type === "files") return undefined;
	if (draft.mixed?.type === type) return draft.mixed;
	if (type === "proxmox-vm" || type === "proxmox-ct") {
		const { mode, vmids, pool, tags } = draft.guests;
		if (mode === "pick") {
			return vmids.length > 0
				? { type, vmids: [...vmids].sort(byNumber) }
				: undefined;
		}
		if (mode === "pool") {
			return pool.trim() !== "" ? { type, pool: pool.trim() } : undefined;
		}
		return tags.length > 0 ? { type, tags: [...tags].sort() } : undefined;
	}
	if (type === "postgres" && draft.pgMode === "physical") {
		return { type, mode: "physical" };
	}
	const { mode, pick, except } = draft.databases;
	const extra =
		type === "mysql" && draft.nonTransactional
			? { nonTransactional: draft.nonTransactional }
			: {};
	if (mode === "pick") {
		return pick.length > 0
			? { type, databases: [...pick].sort(), ...extra }
			: undefined;
	}
	if (mode === "except" && except.length > 0) {
		return { type, excludeDatabases: [...except].sort(), ...extra };
	}
	return { type, ...extra };
}

export function sourceToDraft(source?: Source | null): SourceDraft {
	if (!source || source.type === "files") return BLANK_SOURCE;
	if (source.type === "proxmox-vm" || source.type === "proxmox-ct") {
		const vmids = source.vmids ?? [];
		const pool = source.pool ?? "";
		const tags = source.tags ?? [];
		const used = [vmids.length > 0, pool !== "", tags.length > 0].filter(
			Boolean,
		).length;
		const mode = vmids.length > 0 ? "pick" : pool !== "" ? "pool" : "tags";
		return {
			...BLANK_SOURCE,
			type: source.type,
			guests: { mode, vmids, pool, tags },
			mixed: used > 1 ? source : null,
		};
	}
	const pick = source.databases ?? [];
	const except = source.excludeDatabases ?? [];
	return {
		...BLANK_SOURCE,
		type: source.type,
		databases: {
			mode: pick.length > 0 ? "pick" : except.length > 0 ? "except" : "all",
			pick,
			except,
		},
		nonTransactional:
			source.type === "mysql" ? source.nonTransactional : undefined,
		pgMode:
			source.type === "postgres" && source.mode === "physical"
				? "physical"
				: "dump",
		mixed: pick.length > 0 && except.length > 0 ? source : null,
	};
}

export type PolicyDraft = {
	name: string;
	repository: string;
	hostMode: "labels" | "list";
	labels: LabelRow[];
	hosts: string[];
	paths: string[];
	exclude: string;
	oneFileSystem: boolean;
	excludeCaches: boolean;
	source: SourceDraft;
	schedule: ScheduleDraft;
	retention: RetentionDraft;
	limits: LimitsDraft;
	before: HookDraft[];
	after: HookDraft[];
};

export function sourcePickNoun(type: SourceType) {
	if (type === "proxmox-vm" || type === "proxmox-ct") return "guest";
	if (type === "postgres") return "database";
	if (type === "mysql") return "schema";
	return undefined;
}

let hookKeys = 0;

const blankHook = (): HookDraft => ({
	key: ++hookKeys,
	script: "",
	args: "",
	timeout: "",
	command: null,
});

const lossyArg = (arg: string) => arg.trim() === "" || /[\r\n]/.test(arg);

const hookToDraft = (hook: Hook): HookDraft => ({
	key: ++hookKeys,
	script: hook.script ?? "",
	args: (hook.args ?? []).join("\n"),
	timeout: hook.timeout ?? "",
	command: hook.command ?? null,
	...(hook.args?.some(lossyArg) && { rawArgs: hook.args }),
});

const countToDraft = (value?: number | null) =>
	value == null ? "" : String(value);

export function draftFromPolicy(policy: BackupPolicy): PolicyDraft {
	const { spec } = policy;
	const labels = Object.entries(spec.selector?.matchLabels ?? {}).map(
		([key, value]) => ({ key, value }),
	);
	const hosts = spec.selector?.hosts ?? [];
	return {
		name: policy.metadata.name,
		repository: spec.repository,
		hostMode: hosts.length > 0 ? "list" : "labels",
		labels: labels.length > 0 ? labels : [BLANK_LABEL],
		hosts,
		paths: spec.paths ?? [],
		exclude: (spec.exclude ?? []).join("\n"),
		oneFileSystem: spec.oneFileSystem ?? false,
		excludeCaches: spec.excludeCaches ?? false,
		source: sourceToDraft(spec.source),
		schedule: {
			cron: spec.schedule?.cron ?? "",
			timezone: spec.schedule?.timezone || "UTC",
			jitter: spec.schedule?.jitter ?? "",
			catchUpWindow: spec.schedule?.catchUpWindow ?? "",
			maxAge: spec.alerts?.maxAge ?? "",
		},
		retention: {
			keepLast: countToDraft(spec.retention?.keepLast),
			keepWithin: spec.retention?.keepWithin ?? "",
			keepDaily: countToDraft(spec.retention?.keepDaily),
			keepWeekly: countToDraft(spec.retention?.keepWeekly),
			keepMonthly: countToDraft(spec.retention?.keepMonthly),
			includeStdin: spec.retention?.includeStdin ?? false,
		},
		limits: {
			uploadRate: spec.limits?.uploadRate ?? "",
			maxRuntime: spec.limits?.maxRuntime ?? "",
			nice: spec.limits?.nice == null ? "" : String(spec.limits.nice),
			ioniceClass: spec.limits?.ioniceClass ?? "",
			ioniceLevel:
				spec.limits?.ioniceLevel == null ? "" : String(spec.limits.ioniceLevel),
		},
		before: (spec.hooks?.before ?? []).map(hookToDraft),
		after: (spec.hooks?.after ?? []).map(hookToDraft),
	};
}

const lines = (text: string) =>
	text.split(/\r?\n/).filter((line) => line.trim() !== "");

function hookFromDraft(hook: HookDraft): Hook {
	const args = hook.rawArgs ?? lines(hook.args);
	const timeout = hook.timeout.trim();
	return {
		...(hook.command === null
			? { script: hook.script.trim() }
			: { command: hook.command }),
		...(args.length > 0 && { args }),
		...(timeout !== "" && { timeout }),
	};
}

function scheduleFromDraft({
	cron,
	timezone,
	jitter,
	catchUpWindow,
}: ScheduleDraft): BackupPolicy["spec"]["schedule"] {
	if (cron.trim() === "") return undefined;
	return {
		cron: cron.trim(),
		...(timezone.trim() !== "" &&
			timezone !== "UTC" && { timezone: timezone.trim() }),
		...(jitter.trim() !== "" && { jitter: jitter.trim() }),
		...(catchUpWindow.trim() !== "" && {
			catchUpWindow: catchUpWindow.trim(),
		}),
	};
}

function alertsFromDraft({
	maxAge,
}: ScheduleDraft): BackupPolicy["spec"]["alerts"] {
	return maxAge.trim() === "" ? undefined : { maxAge: maxAge.trim() };
}

export function retentionFromDraft(
	draft: RetentionDraft,
): Retention | undefined {
	const within = draft.keepWithin.trim();
	const count = (value: string) => (value === "" ? undefined : Number(value));
	const rules = {
		...(draft.keepLast !== "" && { keepLast: count(draft.keepLast) }),
		...(within !== "" && { keepWithin: within }),
		...(draft.keepDaily !== "" && { keepDaily: count(draft.keepDaily) }),
		...(draft.keepWeekly !== "" && { keepWeekly: count(draft.keepWeekly) }),
		...(draft.keepMonthly !== "" && { keepMonthly: count(draft.keepMonthly) }),
	};
	if (Object.keys(rules).length === 0) return undefined;
	return draft.includeStdin ? { ...rules, includeStdin: true } : rules;
}

function limitsFromDraft(draft: LimitsDraft): BackupPolicy["spec"]["limits"] {
	const uploadRate = draft.uploadRate.trim();
	const maxRuntime = draft.maxRuntime.trim();
	const bestEffort = draft.ioniceClass === "best-effort";
	const limits = {
		...(uploadRate !== "" && { uploadRate }),
		...(maxRuntime !== "" && { maxRuntime }),
		...(draft.nice !== "" && { nice: Number(draft.nice) }),
		...(draft.ioniceClass !== "" && { ioniceClass: draft.ioniceClass }),
		...(bestEffort &&
			draft.ioniceLevel !== "" && { ioniceLevel: Number(draft.ioniceLevel) }),
	};
	return Object.keys(limits).length > 0 ? limits : undefined;
}

export function selectorFromDraft(draft: PolicyDraft): Selector {
	return draft.hostMode === "list"
		? { matchLabels: {}, hosts: draft.hosts }
		: {
				matchLabels: Object.fromEntries(
					draft.labels.filter((l) => l.key !== "").map((l) => [l.key, l.value]),
				),
			};
}

export function policyFromDraft(draft: PolicyDraft): BackupPolicy {
	const source = sourceFromDraft(draft.source);
	const files = source === undefined;
	return {
		apiVersion: files ? API_VERSION : API_VERSION_SOURCES,
		kind: KIND,
		metadata: { name: draft.name.trim() },
		spec: {
			repository: draft.repository,
			selector: selectorFromDraft(draft),
			...(source && { source }),
			paths: files ? draft.paths : [],
			exclude: files ? lines(draft.exclude) : [],
			oneFileSystem: files && draft.oneFileSystem,
			excludeCaches: files && draft.excludeCaches,
			schedule: scheduleFromDraft(draft.schedule),
			alerts: alertsFromDraft(draft.schedule),
			retention: retentionFromDraft(draft.retention),
			limits: limitsFromDraft(draft.limits),
			hooks: {
				before: draft.before.map(hookFromDraft),
				after: draft.after.map(hookFromDraft),
			},
		},
	};
}

function HookRow({
	hook,
	index,
	count,
	at,
	problems,
	onChange,
	onRemove,
	onMove,
}: {
	hook: HookDraft;
	index: number;
	count: number;
	at: string;
	problems: FieldProblems;
	onChange: (hook: HookDraft) => void;
	onRemove: () => void;
	onMove: (by: -1 | 1) => void;
}) {
	const form = copy.policies.form;
	const [touched, setTouched] = useState(
		() => hook.script !== "" || (hook.command ?? "") !== "",
	);
	const set = (patch: Partial<HookDraft>) => onChange({ ...hook, ...patch });
	const shown = (message?: string) => (touched ? message : undefined);
	const isCommand = hook.command !== null;
	return (
		<li
			data-hook={hook.key}
			className="flex flex-col gap-4 rounded-lg border p-4"
		>
			<div className="flex items-center gap-2">
				<span className="text-sm font-semibold tabular-nums">
					{form.step(index + 1)}
				</span>
				<ToggleGroup
					type="single"
					variant="outline"
					size="sm"
					spacing={0}
					aria-label={form.hookType}
					value={isCommand ? "command" : "script"}
					onValueChange={(value) => {
						if (value === "command" && !isCommand) set({ command: "" });
						if (value === "script" && isCommand) set({ command: null });
					}}
				>
					<ToggleGroupItem
						value="script"
						className="px-4 data-[state=on]:bg-primary-subtle data-[state=on]:text-primary-strong"
					>
						{form.script}
					</ToggleGroupItem>
					<ToggleGroupItem
						value="command"
						className="px-4 data-[state=on]:bg-primary-subtle data-[state=on]:text-primary-strong"
					>
						{form.command}
					</ToggleGroupItem>
				</ToggleGroup>
				<div className="ml-auto flex items-center">
					<Button
						type="button"
						variant="ghost"
						size="icon"
						data-move="up"
						aria-label={form.moveUp(index + 1)}
						disabled={index === 0}
						onClick={() => onMove(-1)}
					>
						<ArrowUp aria-hidden />
					</Button>
					<Button
						type="button"
						variant="ghost"
						size="icon"
						data-move="down"
						aria-label={form.moveDown(index + 1)}
						disabled={index === count - 1}
						onClick={() => onMove(1)}
					>
						<ArrowDown aria-hidden />
					</Button>
					<Button
						type="button"
						variant="outline"
						size="icon"
						aria-label={form.removeHook}
						onClick={onRemove}
					>
						<X aria-hidden />
					</Button>
				</div>
			</div>
			{isCommand ? (
				<RowField
					label={form.command}
					helper={form.commandHelper}
					error={shown(problems.get(`${at}.command`) ?? problems.get(at))}
				>
					{(a11y) => (
						<Textarea
							{...a11y}
							className="min-h-[2lh] font-mono"
							rows={2}
							spellCheck={false}
							autoCapitalize="off"
							placeholder={form.commandPlaceholder}
							value={hook.command ?? ""}
							onChange={(e) => set({ command: e.target.value })}
							onBlur={() => setTouched(true)}
						/>
					)}
				</RowField>
			) : (
				<RowField
					label={form.script}
					helper={form.scriptHelper}
					error={shown(problems.get(`${at}.script`) ?? problems.get(at))}
				>
					{(a11y) => (
						<Input
							{...a11y}
							className="font-mono"
							autoComplete="off"
							spellCheck={false}
							placeholder={form.scriptPlaceholder}
							value={hook.script}
							onChange={(e) => set({ script: e.target.value })}
							onBlur={() => setTouched(true)}
						/>
					)}
				</RowField>
			)}
			<RowField
				label={form.arguments}
				helper={
					hook.rawArgs
						? form.argsInYaml
						: isCommand
							? form.commandArgsHelper
							: undefined
				}
				error={problems.get(`${at}.args`)}
			>
				{(a11y) => (
					<Textarea
						{...a11y}
						className="min-h-[2lh] font-mono"
						rows={2}
						spellCheck={false}
						autoCapitalize="off"
						value={hook.args}
						disabled={hook.rawArgs !== undefined}
						onChange={(e) => set({ args: e.target.value })}
					/>
				)}
			</RowField>
			<RowField
				label={form.timeout}
				helper={form.timeoutHelper}
				error={problems.get(`${at}.timeout`)}
			>
				{(a11y) => (
					<Input
						{...a11y}
						className="font-mono"
						autoComplete="off"
						spellCheck={false}
						placeholder={form.timeoutPlaceholder}
						value={hook.timeout}
						onChange={(e) => set({ timeout: e.target.value })}
					/>
				)}
			</RowField>
		</li>
	);
}

function HookGroup({
	kind,
	hooks,
	problems,
	onChange,
}: {
	kind: "before" | "after";
	hooks: HookDraft[];
	problems: FieldProblems;
	onChange: (hooks: HookDraft[]) => void;
}) {
	const form = copy.policies.form;
	const move = (i: number, by: -1 | 1) => {
		const next = [...hooks];
		[next[i], next[i + by]] = [next[i + by], next[i]];
		onChange(next);
		const key = hooks[i].key;
		setTimeout(() => {
			const row = document.querySelector(`[data-hook="${key}"]`);
			const button =
				row?.querySelector<HTMLButtonElement>(
					`[data-move="${by < 0 ? "up" : "down"}"]:not(:disabled)`,
				) ??
				row?.querySelector<HTMLButtonElement>("[data-move]:not(:disabled)");
			button?.focus();
		}, 0);
	};
	return (
		<section className="flex flex-col gap-2">
			<h4 className="text-sm font-semibold">
				{kind === "before" ? form.before : form.after}
			</h4>
			<p className="text-sm text-muted-foreground">
				{kind === "before" ? form.beforeHelper : form.afterHelper}
			</p>
			{hooks.length > 0 && (
				<ol className="flex flex-col gap-2">
					{hooks.map((hook, i) => (
						<HookRow
							key={hook.key}
							hook={hook}
							index={i}
							count={hooks.length}
							at={`spec.hooks.${kind}[${i}]`}
							problems={problems}
							onChange={(next) =>
								onChange(hooks.map((h, j) => (j === i ? next : h)))
							}
							onRemove={() => onChange(hooks.filter((_, j) => j !== i))}
							onMove={(by) => move(i, by)}
						/>
					))}
				</ol>
			)}
			<Button
				type="button"
				variant="outline"
				size="sm"
				className="self-start"
				onClick={() => onChange([...hooks, blankHook()])}
			>
				<Plus aria-hidden />
				{kind === "before" ? form.addBefore : form.addAfter}
			</Button>
		</section>
	);
}

function HookList({
	kind,
	hooks,
}: {
	kind: "before" | "after";
	hooks: HookDraft[];
}) {
	const form = copy.policies.form;
	if (hooks.length === 0) return null;
	return (
		<section className="flex flex-col gap-2">
			<h4 className="text-sm font-semibold">
				{kind === "before" ? form.before : form.after}
			</h4>
			<p className="text-sm text-muted-foreground">
				{kind === "before" ? form.beforeHelper : form.afterHelper}
			</p>
			<ol className="flex flex-col gap-2">
				{hooks.map((hook, i) => {
					const { script, command, args, timeout } = hookFromDraft(hook);
					return (
						<li
							key={hook.key}
							className="flex gap-2 rounded-lg border p-4 text-sm"
						>
							<span className="font-semibold tabular-nums">
								{form.step(i + 1)}
							</span>
							<dl className="flex min-w-0 flex-col gap-2 [&_dd]:font-mono [&_dd]:wrap-anywhere [&_dd]:whitespace-pre-wrap [&_dt]:text-muted-foreground">
								<div>
									<dt>{command == null ? form.script : form.command}</dt>
									<dd>{command ?? <PathText value={script ?? ""} />}</dd>
								</div>
								{args && (
									<div>
										<dt>{form.arguments}</dt>
										<dd>{args.join("\n")}</dd>
									</div>
								)}
								{timeout && (
									<div>
										<dt>{form.timeout}</dt>
										<dd>{timeout}</dd>
									</div>
								)}
							</dl>
						</li>
					);
				})}
			</ol>
		</section>
	);
}

function HostPicker({
	repositoryId,
	value,
	onChange,
	readOnly,
}: {
	repositoryId?: string;
	value: string[];
	onChange: (hosts: string[]) => void;
	readOnly?: boolean;
}) {
	const form = copy.policies.form;
	const hosts = useListHosts();
	const [query, setQuery] = useState("");
	const [all, setAll] = useState(false);
	const inRepo = (hosts.data ?? []).filter(
		(h) => h.status !== "revoked" && h.repository_id === repositoryId,
	);
	const known = new Set(inRepo.map((h) => h.id));
	const elsewhere = new Map(
		(hosts.data ?? [])
			.filter((h) => h.status !== "revoked")
			.map((h) => [h.id, h.hostname]),
	);
	const unknown = value.filter((id) => !known.has(id));
	const pickedHere = value.filter((id) => known.has(id)).length;
	const needle = query.trim().toLowerCase();
	const shown = inRepo.filter(
		(h) =>
			needle === "" ||
			h.hostname.toLowerCase().includes(needle) ||
			h.labels.some((l) =>
				`${l.key}=${l.value}`.toLowerCase().includes(needle),
			),
	);
	const listed =
		readOnly || all || needle !== "" ? shown : shown.slice(0, HOSTS_LISTED);
	const picked = new Set(value);
	const toggle = (id: string, on: boolean) =>
		onChange(on ? [...value, id] : value.filter((v) => v !== id));

	if (hosts.isPending)
		return <p className="text-sm text-muted-foreground">{form.hostsLoading}</p>;
	if (hosts.isError) {
		return (
			<p role="alert" className="text-sm text-destructive">
				{form.hostsFailed}{" "}
				<Button
					type="button"
					variant="outline"
					size="sm"
					className="ml-2"
					onClick={() => void hosts.refetch()}
				>
					{copy.errors.retry}
				</Button>
			</p>
		);
	}
	if (inRepo.length === 0 && unknown.length === 0) {
		return (
			<p className="text-sm text-muted-foreground">{form.noHostsInRepo}</p>
		);
	}
	return (
		<div className="flex flex-col gap-2">
			<div className="flex flex-wrap items-center gap-2">
				{(inRepo.length > 6 || query !== "") && (
					<div className="relative min-w-56 flex-1">
						<Search
							aria-hidden
							className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground"
						/>
						<Input
							type="search"
							aria-label={form.searchHosts}
							placeholder={form.searchHosts}
							value={query}
							className="pl-10"
							onChange={(e) => setQuery(e.target.value)}
						/>
					</div>
				)}
				<span className="text-sm text-muted-foreground">
					{form.pickedCount(pickedHere, inRepo.length)}
				</span>
				<div className="ml-auto flex gap-2">
					<Button
						type="button"
						variant="outline"
						size="sm"
						disabled={shown.every((h) => picked.has(h.id))}
						onClick={() =>
							onChange([
								...value,
								...shown.filter((h) => !picked.has(h.id)).map((h) => h.id),
							])
						}
					>
						{needle ? form.selectShown : form.selectAll}
					</Button>
					<Button
						type="button"
						variant="outline"
						size="sm"
						disabled={value.length === 0}
						onClick={() => onChange([])}
					>
						{form.clearHosts}
					</Button>
				</div>
			</div>
			<ul className="divide-y rounded-lg border">
				{listed.map((host) => {
					const id = `pick-${host.id}`;
					return (
						<li key={host.id} className="flex items-center gap-4 px-4 py-2">
							<Checkbox
								id={id}
								checked={picked.has(host.id)}
								onCheckedChange={(on) => toggle(host.id, on === true)}
							/>
							<label
								htmlFor={id}
								className="flex min-w-0 flex-1 cursor-pointer flex-col"
							>
								<span className="truncate font-semibold">{host.hostname}</span>
								{host.labels.length > 0 && (
									<span className="truncate font-mono text-xs text-muted-foreground">
										{host.labels.map((l) => `${l.key}=${l.value}`).join("  ")}
									</span>
								)}
							</label>
							<StatusBadge
								status={host.status === "online" ? "online" : "offline"}
							/>
						</li>
					);
				})}
				{unknown.map((hostId) => {
					const id = `pick-${hostId}`;
					return (
						<li key={hostId} className="flex items-center gap-4 px-4 py-2">
							<Checkbox
								id={id}
								checked
								onCheckedChange={() => toggle(hostId, false)}
							/>
							<label
								htmlFor={id}
								className="flex min-w-0 flex-1 cursor-pointer flex-col"
							>
								<span className="truncate font-semibold">
									{elsewhere.has(hostId)
										? form.otherRepoHost(elsewhere.get(hostId) ?? "")
										: form.unknownHost}
								</span>
								<span className="truncate font-mono text-xs text-muted-foreground">
									{hostId}
								</span>
							</label>
						</li>
					);
				})}
				{shown.length === 0 && unknown.length === 0 && (
					<li className="px-4 py-2 text-sm text-muted-foreground">
						{form.noHostsFound}
					</li>
				)}
			</ul>
			{listed.length < shown.length && (
				<Button
					type="button"
					variant="outline"
					size="sm"
					className="self-start"
					onClick={() => setAll(true)}
				>
					{form.showAllHosts(shown.length)}
				</Button>
			)}
		</div>
	);
}

function PathRow({
	path,
	label,
	placeholder,
	removeLabel,
	error,
	errorId,
	onChange,
	onRemove,
}: {
	path: string;
	label: string;
	placeholder: string;
	removeLabel: string;
	error?: string;
	errorId: string;
	onChange: (path: string) => void;
	/** Absent in a read-only form. */
	onRemove?: () => void;
}) {
	const shown = path !== "" ? error : undefined;
	return (
		<div className="flex flex-col gap-1">
			<div className="flex items-center gap-2">
				<Input
					aria-label={label}
					className="font-mono"
					autoComplete="off"
					spellCheck={false}
					placeholder={placeholder}
					aria-invalid={shown ? true : undefined}
					aria-describedby={shown ? errorId : undefined}
					value={path}
					onChange={(e) => onChange(e.target.value)}
				/>
				{onRemove && (
					<Button
						type="button"
						variant="outline"
						size="icon"
						aria-label={removeLabel}
						onClick={onRemove}
					>
						<X aria-hidden />
					</Button>
				)}
			</div>
			<ErrorText id={errorId} message={shown} />
		</div>
	);
}

function PgModeChoice({
	value,
	onChange,
	error,
}: {
	value: "dump" | "physical";
	onChange: (value: "dump" | "physical") => void;
	error?: string;
}) {
	const text = copy.policies.form.source.pgMode;
	const id = useId();
	return (
		<div className="flex flex-col gap-2">
			<RadioGroup
				aria-label={text.label}
				value={value}
				onValueChange={(next) => {
					if (next === "dump" || next === "physical") onChange(next);
				}}
				className="grid-cols-1 gap-2"
			>
				<OptionRow
					id={`${id}-dump`}
					value="dump"
					title={text.dump}
					hint={text.dumpHint}
				/>
				<OptionRow
					id={`${id}-physical`}
					value="physical"
					title={text.physical}
					hint={text.physicalHint}
				/>
			</RadioGroup>
			{value === "physical" && (
				<p className="text-sm text-muted-foreground">{text.scheduleHint}</p>
			)}
			<ErrorText id={`${id}-error`} message={error} />
		</div>
	);
}

export function PolicyForm({
	draft,
	onChange,
	problems,
	repositories,
	nameLocked,
	nameTaken,
	schedule,
	schedulePending,
	retentionPreview,
	availability,
	sourceState = "failed",
	readOnly,
	retained,
}: {
	/** The role cannot save: every field is shown and none can be changed. */
	readOnly?: boolean;
	/** The stored policy has retention, so its schedule is an administrator's. */
	retained?: boolean;
	availability?: SourceAvailability[];
	sourceState?: SourceTypeState;
	draft: PolicyDraft;
	onChange: (draft: PolicyDraft) => void;
	problems: FieldProblems;
	repositories: RepositorySummary[];
	nameLocked: boolean;
	nameTaken: boolean;
	schedule?: ScheduleInfo | null;
	schedulePending?: boolean;
	retentionPreview?: ReactNode;
}) {
	const form = copy.policies.form;
	const set = (patch: Partial<PolicyDraft>) => onChange({ ...draft, ...patch });
	const pathProblem = (i: number) => problems.get(`spec.paths[${i}]`);
	const excludeProblem = [...problems]
		.filter(([path]) => path.startsWith("spec.exclude"))
		.map(([, message]) => message)
		.join(" ");
	const hasHooks = draft.before.length + draft.after.length > 0;
	const repoId = useId();
	const isFiles = draft.source.type === "files";
	const pickNoun = sourcePickNoun(draft.source.type);
	const isPostgres = draft.source.type === "postgres";
	const physical = isPostgres && draft.source.pgMode === "physical";
	const nothingPicked = !isFiles && sourceFromDraft(draft.source) === undefined;
	const can = useCan();
	const adminOnly = !readOnly && !can("snapshots:delete");
	const hooksEditable = !readOnly && can("hooks:write");

	return (
		<form
			className="flex flex-col gap-6"
			noValidate
			onSubmit={(event) => event.preventDefault()}
		>
			<FieldGroup className="gap-6">
				<fieldset disabled={readOnly} className="contents">
					<RowField
						label={form.name}
						helper={nameLocked ? form.nameLocked : form.nameHelper}
						error={
							nameTaken
								? copy.policies.validation.nameTaken(draft.name.trim())
								: problems.get("metadata.name")
						}
					>
						{(a11y) => (
							<Input
								{...a11y}
								autoComplete="off"
								spellCheck={false}
								disabled={nameLocked}
								placeholder={form.namePlaceholder}
								value={draft.name}
								onChange={(e) => set({ name: e.target.value })}
							/>
						)}
					</RowField>

					<Field data-invalid={problems.has("spec.repository") || undefined}>
						<FieldLabel htmlFor={repoId}>{form.repository}</FieldLabel>
						<Select
							value={draft.repository}
							onValueChange={(repository) => set({ repository })}
						>
							<SelectTrigger
								id={repoId}
								className="w-full"
								aria-invalid={problems.has("spec.repository") || undefined}
							>
								<SelectValue placeholder={form.repositoryPlaceholder} />
							</SelectTrigger>
							<SelectContent>
								{repositories.map((repo) => (
									<SelectItem key={repo.id} value={repo.name}>
										{repo.name}
										<span className="text-muted-foreground">
											{repo.backend}
										</span>
									</SelectItem>
								))}
							</SelectContent>
						</Select>
						<FieldDescription>{form.repositoryHelper}</FieldDescription>
						<ErrorText
							id={`${repoId}-error`}
							message={problems.get("spec.repository")}
						/>
					</Field>

					<FieldSet className="gap-2">
						<FieldLegend variant="label" className="mb-0">
							{form.hosts}
						</FieldLegend>
						<ToggleGroup
							type="single"
							variant="outline"
							size="sm"
							spacing={0}
							aria-label={form.hostMode}
							className="mb-2"
							value={draft.hostMode}
							onValueChange={(value) => {
								if (value === "labels" || value === "list") {
									set({ hostMode: value });
								}
							}}
						>
							<ToggleGroupItem
								value="labels"
								className="px-4 data-[state=on]:bg-primary-subtle data-[state=on]:text-primary-strong"
							>
								{form.byLabels}
							</ToggleGroupItem>
							<ToggleGroupItem
								value="list"
								className="px-4 data-[state=on]:bg-primary-subtle data-[state=on]:text-primary-strong"
							>
								{form.pickHosts}
							</ToggleGroupItem>
						</ToggleGroup>
						{draft.hostMode === "labels" ? (
							<>
								<FieldDescription>{form.hostsHelper}</FieldDescription>
								<LabelsEditor
									value={draft.labels}
									readOnly={readOnly}
									onChange={(labels) =>
										set({ labels: labels.length > 0 ? labels : [BLANK_LABEL] })
									}
								/>
								<ErrorText
									id={`${repoId}-labels-error`}
									message={problems.get("spec.selector.matchLabels")}
								/>
							</>
						) : (
							<>
								<FieldDescription>{form.pickHostsHelper}</FieldDescription>
								<HostPicker
									repositoryId={
										repositories.find((r) => r.name === draft.repository)?.id
									}
									value={draft.hosts}
									onChange={(hosts) => set({ hosts })}
									readOnly={readOnly}
								/>
								<ErrorText
									id={`${repoId}-hosts-error`}
									message={
										problems.get("spec.selector") ??
										[...problems]
											.find(([path]) => path.startsWith("spec.selector.hosts"))
											?.at(1)
									}
								/>
							</>
						)}
					</FieldSet>

					<SourceTypeCards
						value={draft.source.type}
						onChange={(type) =>
							set({
								source: {
									...draft.source,
									type,
									nonTransactional: undefined,
									pgMode: "dump",
								},
							})
						}
						availability={availability}
						state={sourceState}
					/>

					{isPostgres && (
						<PgModeChoice
							value={draft.source.pgMode}
							onChange={(pgMode) =>
								set({ source: { ...draft.source, pgMode } })
							}
							error={problems.get("spec.source.mode")}
						/>
					)}

					{pickNoun && !physical && (
						<SourcePicker
							value={draft.source}
							onChange={(source) => set({ source })}
							noun={pickNoun}
							repository={draft.repository}
							selector={selectorFromDraft(draft)}
							hostsSelected={
								draft.hostMode !== "list" || draft.hosts.length > 0
							}
							policyName={draft.name.trim()}
							readOnly={readOnly}
							error={
								[...problems]
									.filter(([path]) => path.startsWith("spec.source."))
									.map(([, message]) => message)
									.join(" ") || undefined
							}
							notice={
								nothingPicked ? form.source.pickAtLeastOne(pickNoun) : undefined
							}
						/>
					)}

					{isFiles && (
						<>
							<FieldSet className="gap-2">
								<FieldLegend variant="label" className="mb-0">
									{form.paths}
								</FieldLegend>
								<FieldDescription>{form.pathsHelper}</FieldDescription>
								{draft.paths.map((path, i) => (
									<PathRow
										key={i}
										path={path}
										label={form.paths}
										placeholder={form.pathPlaceholder}
										removeLabel={form.removePath}
										error={pathProblem(i)}
										errorId={`${repoId}-path-${i}`}
										onChange={(next) =>
											set({
												paths: draft.paths.map((p, j) => (j === i ? next : p)),
											})
										}
										onRemove={
											readOnly
												? undefined
												: () =>
														set({
															paths: draft.paths.filter((_, j) => j !== i),
														})
										}
									/>
								))}
								<ErrorText
									id={`${repoId}-paths-error`}
									message={problems.get("spec.paths")}
								/>
								{!readOnly && (
									<Button
										type="button"
										variant="outline"
										size="sm"
										className="self-start"
										onClick={() => set({ paths: [...draft.paths, ""] })}
									>
										<Plus aria-hidden />
										{form.addPath}
									</Button>
								)}
							</FieldSet>

							<RowField
								label={form.exclude}
								helper={form.excludeHelper}
								error={excludeProblem || undefined}
							>
								{(a11y) => (
									<Textarea
										{...a11y}
										className="min-h-[4lh] font-mono"
										rows={4}
										spellCheck={false}
										autoCapitalize="off"
										value={draft.exclude}
										onChange={(e) => set({ exclude: e.target.value })}
									/>
								)}
							</RowField>
						</>
					)}

					<SchedulePanel
						draft={draft.schedule}
						onChange={(next) => set({ schedule: next })}
						problems={problems}
						info={schedule}
						pending={schedulePending}
						locked={adminOnly && retained}
					/>
				</fieldset>

				<RetentionPanel
					draft={draft.retention}
					onChange={(next) => set({ retention: next })}
					problems={problems}
					locked={adminOnly}
					readOnly={readOnly}
				>
					{retentionPreview}
				</RetentionPanel>

				<fieldset disabled={readOnly} className="contents">
					{isFiles && (
						<FieldSet className="gap-4">
							<FieldLegend variant="label" className="mb-0">
								{form.options}
							</FieldLegend>
							<Field orientation="horizontal">
								<Switch
									id={`${repoId}-one-fs`}
									checked={draft.oneFileSystem}
									onCheckedChange={(oneFileSystem) => set({ oneFileSystem })}
								/>
								<div className="flex flex-col gap-1">
									<FieldLabel htmlFor={`${repoId}-one-fs`}>
										{form.oneFileSystem}
									</FieldLabel>
									<FieldDescription>
										{form.oneFileSystemHelper}
									</FieldDescription>
								</div>
							</Field>
							<Field orientation="horizontal">
								<Switch
									id={`${repoId}-cache-tag`}
									checked={draft.excludeCaches}
									onCheckedChange={(excludeCaches) => set({ excludeCaches })}
								/>
								<div className="flex flex-col gap-1">
									<FieldLabel htmlFor={`${repoId}-cache-tag`}>
										{form.cacheDirTag}
									</FieldLabel>
									<FieldDescription>{form.cacheDirTagHelper}</FieldDescription>
								</div>
							</Field>
						</FieldSet>
					)}

					<LimitsPanel
						draft={draft.limits}
						onChange={(next) => set({ limits: next })}
						problems={problems}
					/>
				</fieldset>

				{(hooksEditable || hasHooks) && (
					<Collapsible defaultOpen={hasHooks} className="flex flex-col gap-4">
						<CollapsibleTrigger asChild>
							<Button
								type="button"
								variant="outline"
								size="sm"
								className="group/hooks self-start"
							>
								<ChevronDown
									aria-hidden
									className="transition-transform group-data-[state=closed]/hooks:-rotate-90"
								/>
								{form.hooks}
							</Button>
						</CollapsibleTrigger>
						<CollapsibleContent className="flex flex-col gap-4">
							<p className="text-sm text-muted-foreground">
								{form.hooksHelper}
							</p>
							{hooksEditable ? (
								<>
									<HookGroup
										kind="before"
										hooks={draft.before}
										problems={problems}
										onChange={(before) => set({ before })}
									/>
									<HookGroup
										kind="after"
										hooks={draft.after}
										problems={problems}
										onChange={(after) => set({ after })}
									/>
								</>
							) : (
								<>
									<HookList kind="before" hooks={draft.before} />
									<HookList kind="after" hooks={draft.after} />
								</>
							)}
						</CollapsibleContent>
					</Collapsible>
				)}
			</FieldGroup>
		</form>
	);
}
