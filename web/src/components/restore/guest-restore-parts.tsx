import { useIsMutating, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "@tanstack/react-router";
import { CircleAlert } from "lucide-react";
import { type ReactNode, useId, useState } from "react";
import {
	getCreateGuestRestoreMutationKey,
	getListJobsQueryKey,
	useCreateGuestRestore,
	useGuestTargets,
} from "@/api/gen/endpoints";
import type {
	GuestRestoreBody,
	GuestTargets,
	ReplaceTarget,
	RestoreSnapshot,
	TargetNode,
} from "@/api/gen/model";
import { TextWithPaths } from "@/components/path-text";
import { Rich } from "@/components/rich-text";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
	Dialog,
	DialogContent,
	DialogFooter,
	DialogHeader,
	DialogTitle,
} from "@/components/ui/dialog";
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
import { copy } from "@/copy";
import type { Seg } from "@/copy.restore";
import { failure } from "@/lib/failure";
import { useCan } from "@/lib/session";
import { cn } from "@/lib/utils";

/** Strings that do not depend on the kind of guest live under `container`. */
const text = copy.restore.container;
export const MIN_VMID = 100;
export const MAX_VMID = 999_999_999;

export const REFUSED_CODES = new Set([
	"restore_agent_outdated",
	"restore_expired",
	"restore_storage_invalid",
	"restore_other_guest_not_confirmed",
	"restore_unverified_in_place",
	"restore_unverified_not_confirmed",
	"guest_in_place_disabled",
	"guest_plugin_missing",
	"guest_ha_managed",
	"guest_running",
	"guest_target_has_snapshots",
	"guest_target_template",
	"forbidden",
]);

export function FieldMessage({
	id,
	children,
}: {
	id: string;
	children: ReactNode;
}) {
	return (
		<p id={id} className="flex items-start gap-1 text-sm text-destructive">
			<CircleAlert aria-hidden className="mt-1 size-4 shrink-0" />
			{children}
		</p>
	);
}

export function Section({
	title,
	children,
}: {
	title: string;
	children: ReactNode;
}) {
	return (
		<div className="flex flex-col gap-1">
			{title && <h3 className="text-sm font-semibold">{title}</h3>}
			{children}
		</div>
	);
}

export type Step = { key: string; parts: Seg[] | string; pnr?: boolean };

/** The numbered list of what the restore is going to do. */
export function Steps({ title, steps }: { title: string; steps: Step[] }) {
	return (
		<Section title={title}>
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

function nodeLabel(node: TargetNode) {
	if (!node.plugin_installed) return `${node.name} · ${text.pluginMissing}`;
	return node.online ? node.name : `${node.name} · ${text.offline}`;
}

/** The text of a refusal of the server, or a plain failure; `undefined` when the field shows the error itself. */
export function submitMessage(
	error: { code: string; message: string } | null,
	failed: string,
) {
	if (error === null) return undefined;
	return failure(
		error,
		(REFUSED_CODES.has(error.code) ? copy.errors.refused : copy.errors.submit)(
			failed,
			error.message,
		),
	);
}

export function ConfirmCheckbox({
	checked,
	onChange,
	label,
}: {
	checked: boolean;
	onChange: (value: boolean) => void;
	label: string;
}) {
	const id = useId();
	return (
		<div className="flex items-start gap-2">
			<Checkbox
				id={id}
				checked={checked}
				onCheckedChange={(value) => onChange(value === true)}
				className="mt-px"
			/>
			<Label htmlFor={id} className="leading-snug font-normal">
				{label}
			</Label>
		</div>
	);
}

export function SubmitAlert({
	message,
	onRetry,
}: {
	message: ReactNode;
	onRetry?: () => void;
}) {
	return (
		<Alert variant="destructive" role="alert">
			<AlertDescription className="flex flex-col items-start gap-2">
				{typeof message === "string" ? (
					<TextWithPaths text={message} />
				) : (
					message
				)}
				{onRetry && (
					<Button type="button" variant="outline" size="sm" onClick={onRetry}>
						{text.retry}
					</Button>
				)}
			</AlertDescription>
		</Alert>
	);
}

export const targetKey = (target: ReplaceTarget) =>
	`${target.host_id}:${target.vmid}`;

/** «New» or «Replace»; a `help` text disables the replace choice and explains why. */
export function RestoreAsChoice({
	replacing,
	onChange,
	newLabel,
	replaceLabel,
	help,
	note,
}: {
	replacing: boolean;
	onChange: (replace: boolean) => void;
	newLabel: string;
	replaceLabel: string;
	help: ReactNode;
	/** A hint under the replace choice that leaves it enabled. */
	note?: ReactNode;
}) {
	const id = useId();
	const hint = help ?? note;
	return (
		<div className="flex flex-col gap-2">
			<Label id={`${id}-as`}>{text.restoreAs}</Label>
			<RadioGroup
				aria-labelledby={`${id}-as`}
				value={replacing ? "replace" : "new"}
				onValueChange={(value) => onChange(value === "replace")}
				className="gap-4"
			>
				<div className="flex items-center gap-2">
					<RadioGroupItem value="new" id={`${id}-new`} />
					<Label htmlFor={`${id}-new`}>{newLabel}</Label>
				</div>
				<div className="flex items-start gap-2">
					<RadioGroupItem
						value="replace"
						id={`${id}-replace`}
						className="mt-px"
						disabled={help != null}
						aria-describedby={hint != null ? `${id}-replace-help` : undefined}
					/>
					<div className="flex min-w-0 flex-col gap-1">
						<Label htmlFor={`${id}-replace`}>{replaceLabel}</Label>
						{hint != null && (
							<p
								id={`${id}-replace-help`}
								className="text-sm text-muted-foreground"
							>
								{hint}
							</p>
						)}
					</div>
				</div>
			</RadioGroup>
		</div>
	);
}

/** Set when the role may not replace a guest; it comes before any other reason. */
export function useRoleReplaceHelp() {
	return useCan()("restore:guest-in-place")
		? undefined
		: copy.restore.roleCannotOverwrite;
}

/** Why replacing is off: the agent does not allow it, or the snapshot is unsigned. */
export function replaceHelp(
	off: boolean,
	nodeName: string,
	unsigned: string | undefined,
) {
	if (off) {
		return (
			<>
				{text.replaceOffHead(nodeName)}{" "}
				<code className="font-mono">{text.replaceOffCommand}</code>{" "}
				{text.replaceOffTail}
			</>
		);
	}
	return unsigned;
}

export function ReplaceTargetSelect({
	label,
	targets,
	selected,
	onChange,
	blocked,
	labelOf,
}: {
	label: string;
	targets: ReplaceTarget[];
	selected: ReplaceTarget | undefined;
	onChange: (key: string) => void;
	blocked: (target: ReplaceTarget) => boolean;
	labelOf: (target: ReplaceTarget) => string;
}) {
	const id = useId();
	return (
		<div className="flex flex-col gap-2">
			<Label htmlFor={id}>{label}</Label>
			<Select
				value={selected ? targetKey(selected) : ""}
				onValueChange={onChange}
			>
				<SelectTrigger id={id} className="h-10 w-full">
					<SelectValue placeholder={text.choose} />
				</SelectTrigger>
				<SelectContent>
					{targets.map((t) => (
						<SelectItem
							key={targetKey(t)}
							value={targetKey(t)}
							disabled={blocked(t)}
						>
							{labelOf(t)}
						</SelectItem>
					))}
				</SelectContent>
			</Select>
		</div>
	);
}

/** Node, storage and VMID in one row; the storage control is the kind's own. */
export function NewGuestFields({
	nodes,
	node,
	onNodeChange,
	storage,
	vmidText,
	onVmidChange,
	vmid,
	taken,
	invalid,
	nextFree,
	children,
}: {
	nodes: TargetNode[];
	node: TargetNode | undefined;
	onNodeChange: (hostId: string) => void;
	storage: (id: string) => ReactNode;
	vmidText: string;
	onVmidChange: (value: string) => void;
	vmid: number | undefined;
	taken: boolean;
	invalid: boolean;
	nextFree: string | undefined;
	children?: ReactNode;
}) {
	const id = useId();
	return (
		<div className="flex flex-col gap-2">
			<div className="grid grid-cols-1 gap-4 min-[680px]:grid-cols-[1fr_1fr_120px]">
				<div className="flex min-w-0 flex-col gap-2">
					<Label htmlFor={`${id}-node`}>{text.node}</Label>
					<Select value={node?.host_id ?? ""} onValueChange={onNodeChange}>
						<SelectTrigger id={`${id}-node`} className="h-10 w-full">
							<SelectValue />
						</SelectTrigger>
						<SelectContent>
							{nodes.map((n) => (
								<SelectItem
									key={n.host_id}
									value={n.host_id ?? ""}
									disabled={!n.plugin_installed}
								>
									{nodeLabel(n)}
								</SelectItem>
							))}
						</SelectContent>
					</Select>
				</div>
				<div className="flex min-w-0 flex-col gap-2">
					<Label htmlFor={`${id}-storage`}>{text.storage}</Label>
					{storage(`${id}-storage`)}
				</div>
				<div className="flex flex-col gap-2">
					<Label htmlFor={`${id}-vmid`}>{text.vmid}</Label>
					<Input
						id={`${id}-vmid`}
						inputMode="numeric"
						className="h-10 font-mono"
						value={vmidText}
						aria-invalid={taken || invalid}
						aria-describedby={taken || invalid ? `${id}-vmid-error` : undefined}
						onChange={(event) => onVmidChange(event.target.value.trim())}
					/>
				</div>
			</div>
			{taken && vmid !== undefined && (
				<FieldMessage id={`${id}-vmid-error`}>
					{text.vmidTaken(vmid)}
				</FieldMessage>
			)}
			{invalid && !taken && (
				<FieldMessage id={`${id}-vmid-error`}>{text.vmidInvalid}</FieldMessage>
			)}
			{nextFree && <p className="text-sm text-muted-foreground">{nextFree}</p>}
			{children}
		</div>
	);
}

/** The VMID the form shows: what the user typed, else the node's next free one. */
export function useVmidField(node: TargetNode | undefined) {
	const [edited, setEdited] = useState<string>();
	const vmidText =
		edited ?? (node?.next_vmid != null ? String(node.next_vmid) : "");
	const vmid = /^\d+$/.test(vmidText) ? Number(vmidText) : undefined;
	const invalid =
		vmidText !== "" &&
		(vmid === undefined || vmid < MIN_VMID || vmid > MAX_VMID);
	return { vmidText, vmid, invalid, setVmid: setEdited };
}

/** Sends the restore; a VMID the server finds taken is remembered. */
export function useGuestRestoreStart(onDone: () => void) {
	const navigate = useNavigate();
	const queryClient = useQueryClient();
	const create = useCreateGuestRestore();
	const [takenByServer, setTaken] = useState<number[]>([]);
	function send(data: GuestRestoreBody, vmid?: number) {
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
				onError: (error) => {
					if (error.code === "restore_vmid_taken" && vmid !== undefined) {
						setTaken((list) => [...list, vmid]);
					}
				},
			},
		);
	}
	return { create, takenByServer, send };
}

export function GuestRestoreDialog({
	open,
	onOpenChange,
	title,
	onCloseAutoFocus,
	mutationKey = getCreateGuestRestoreMutationKey(),
	children,
}: {
	open: boolean;
	onOpenChange: (open: boolean) => void;
	title: ReactNode;
	onCloseAutoFocus: (event: Event) => void;
	mutationKey?: readonly unknown[];
	children: ReactNode;
}) {
	const busy = useIsMutating({ mutationKey }) > 0;
	return (
		<Dialog
			open={open}
			onOpenChange={(next) => (next || !busy) && onOpenChange(next)}
		>
			<DialogContent
				onCloseAutoFocus={onCloseAutoFocus}
				aria-describedby={undefined}
				className="flex max-h-[calc(100dvh-2rem)] flex-col sm:max-w-140"
			>
				<DialogHeader>
					<DialogTitle className="text-2xl">{title}</DialogTitle>
				</DialogHeader>
				{children}
			</DialogContent>
		</Dialog>
	);
}

/** Loads the targets of the snapshot; `children` draws the form once they are there. */
export function GuestTargetsLoader({
	snapshot,
	onDone,
	confirmLabel,
	children,
}: {
	snapshot: RestoreSnapshot;
	onDone: () => void;
	confirmLabel: string;
	children: (
		targets: GuestTargets,
		stamp: number,
		reload: () => void,
	) => ReactNode;
}) {
	const targets = useGuestTargets({ snapshot_id: snapshot.id });
	if (targets.isError) {
		return (
			<div className="flex flex-col gap-6">
				<SubmitAlert
					message={text.nodesFailed}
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
					<Skeleton className="h-24 w-full" />
				</div>
				<DialogFooter>
					<Button type="button" variant="outline" onClick={onDone}>
						{text.dismiss}
					</Button>
					<Button type="submit" disabled>
						{confirmLabel}
					</Button>
				</DialogFooter>
			</div>
		);
	}
	return children(
		targets.data,
		targets.dataUpdatedAt,
		() => void targets.refetch(),
	);
}
