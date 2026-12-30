import { Network, Power, RefreshCw, TriangleAlert } from "lucide-react";
import { useId, useState } from "react";
import { useVmConfigPreview, useVmFacts } from "@/api/gen/endpoints";
import type {
	GuestTargets,
	ReplaceTarget,
	RestoreSnapshot,
	VmDiskFacts,
	VmFacts,
} from "@/api/gen/model";
import { DroppedKeys, KeyRows } from "@/components/restore/dropped-keys";
import {
	ConfirmCheckbox,
	FieldMessage,
	GuestRestoreDialog,
	GuestTargetsLoader,
	NewGuestFields,
	ReplaceTargetSelect,
	RestoreAsChoice,
	replaceHelp,
	Section,
	SubmitAlert,
	submitMessage,
	targetKey,
	useGuestRestoreStart,
	useRoleReplaceHelp,
	useVmidField,
} from "@/components/restore/guest-restore-parts";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { DialogFooter } from "@/components/ui/dialog";
import { Label } from "@/components/ui/label";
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
import { failure } from "@/lib/failure";
import { formatBytes, formatDateTime, formatMonthDay } from "@/lib/format";
import { shortId } from "@/lib/snapshot";

const text = copy.restore.vm;
const common = copy.restore.container;
const ORIGINAL = "~original";
const SMALL = ["efidisk", "tpmstate"];

type Placement = { name: string; size: number; dest?: string; moved: boolean };

/** `efidisk0` and `tpmstate0` that land on the same storage share one row. */
function diskRows(placements: Placement[]) {
	const small = (p: Placement) =>
		SMALL.some((prefix) => p.name.startsWith(prefix));
	const rows: { label: string; dest?: string; moved: boolean }[] = [];
	for (const p of placements.filter((p) => !small(p))) {
		rows.push({
			label: text.diskRow(p.name, formatBytes(p.size)),
			dest: p.dest,
			moved: p.moved,
		});
	}
	const groups = new Map<string, Placement[]>();
	for (const p of placements.filter(small)) {
		const key = `${p.dest}|${p.moved}`;
		groups.set(key, [...(groups.get(key) ?? []), p]);
	}
	for (const group of groups.values()) {
		rows.push({
			label: group.map((p) => p.name).join(", "),
			dest: group[0].dest,
			moved: group[0].moved,
		});
	}
	return rows;
}

function UnreliableNote({ facts }: { facts: VmFacts }) {
	const t = text.unreliableRestore;
	const unreliable = facts.unreliable;
	if (!unreliable) return null;
	const dates = unreliable.safe.map((ref) => formatMonthDay(ref.time));
	return (
		<Alert role="status">
			<TriangleAlert aria-hidden className="text-warning" />
			<AlertTitle>{t.title}</AlertTitle>
			<AlertDescription>
				{t.body(unreliable.disk)}
				{dates.length > 0 &&
					` ${t.safe(dates.join(` ${text.unreliable.or} `), dates.length)}`}
			</AlertDescription>
		</Alert>
	);
}

const blocked = (target: ReplaceTarget) =>
	target.running || target.ha_managed || target.has_snapshots;

function targetLabel(target: ReplaceTarget) {
	const state = target.ha_managed
		? common.haManaged
		: target.running
			? common.running
			: target.has_snapshots
				? text.hasSnapshotsState
				: common.stopped;
	return text.targetLabel(target.vmid, target.name, target.node, state);
}

function StorageSelect({
	id,
	value,
	onChange,
	storages,
}: {
	id: string;
	value: string;
	onChange: (value: string) => void;
	storages: string[];
}) {
	return (
		<Select
			value={value}
			onValueChange={onChange}
			disabled={storages.length === 0}
		>
			<SelectTrigger id={id} className="h-10 w-full">
				<SelectValue />
			</SelectTrigger>
			<SelectContent>
				<SelectItem value={ORIGINAL}>{text.storageOriginal}</SelectItem>
				{storages.map((s) => (
					<SelectItem key={s} value={s}>
						{s}
					</SelectItem>
				))}
			</SelectContent>
		</Select>
	);
}

/** The error of a node without storage, and the second Select for the disks «Original» cannot keep. */
function FallbackFields({
	nodeName,
	storages,
	needsFallback,
	fallback,
	onFallback,
}: {
	nodeName: string;
	storages: string[];
	needsFallback: boolean;
	fallback: string | undefined;
	onFallback: (value: string) => void;
}) {
	const id = useId();
	if (storages.length === 0) {
		return (
			<FieldMessage id={`${id}-storage-error`}>
				{text.noImagesStorage(nodeName)}
			</FieldMessage>
		);
	}
	if (!needsFallback) return null;
	return (
		<div className="flex min-w-0 flex-col gap-2 min-[680px]:w-1/2">
			<Label htmlFor={`${id}-fallback`}>{text.storageFallback(nodeName)}</Label>
			<Select value={fallback ?? ""} onValueChange={onFallback}>
				<SelectTrigger id={`${id}-fallback`} className="h-10 w-full">
					<SelectValue />
				</SelectTrigger>
				<SelectContent>
					{storages.map((s) => (
						<SelectItem key={s} value={s}>
							{s}
						</SelectItem>
					))}
				</SelectContent>
			</Select>
		</div>
	);
}

function DisksSection({
	placements,
	nodeName,
}: {
	placements: Placement[];
	nodeName: string;
}) {
	return (
		<Section title={text.disksLabel}>
			<ul className="flex flex-col divide-y">
				{diskRows(placements).map((row) => (
					<li
						key={row.label}
						className="flex items-baseline justify-between gap-4 py-2 text-sm"
					>
						<span className="font-mono wrap-anywhere">{row.label}</span>
						<span className="flex flex-col items-end text-right">
							<span>{row.dest}</span>
							{row.moved && row.dest && (
								<span className="text-muted-foreground">
									{text.notOnNode(nodeName)}
								</span>
							)}
						</span>
					</li>
				))}
			</ul>
		</Section>
	);
}

function Form({
	snapshot,
	targets,
	stamp,
	reload,
	onDone,
}: {
	snapshot: RestoreSnapshot;
	targets: GuestTargets;
	stamp: number;
	reload: () => void;
	onDone: () => void;
}) {
	const id = useId();
	const { create, takenByServer, send } = useGuestRestoreStart(onDone);
	const factsQuery = useVmFacts(snapshot.id);
	const facts = factsQuery.data;
	const disks: VmDiskFacts[] = facts?.disks ?? [];
	const unverified = snapshot.verified_by == null;
	const [acceptUnverified, setAcceptUnverified] = useState(false);

	const nodes = targets.nodes.filter((node) => node.agent && node.host_id);
	const [wantReplace, setWantReplace] = useState(false);
	const replaceOff = !nodes.some((node) => node.in_place_allowed);
	const roleHelp = useRoleReplaceHelp();
	const replacing = !roleHelp && wantReplace && !replaceOff && !unverified;

	const [pickedNode, setPickedNode] = useState<string>();
	const node =
		nodes.find((n) => n.host_id === pickedNode) ??
		nodes.find((n) => n.name === targets.source_node && n.plugin_installed) ??
		nodes.find((n) => n.plugin_installed);

	const [pickedTarget, setPickedTarget] = useState<string>();
	const target =
		targets.replace.find((t) => targetKey(t) === pickedTarget) ??
		(pickedTarget === undefined
			? targets.replace.find((t) => !blocked(t) && !t.other_guest)
			: undefined);
	const [confirmedFor, setConfirmedFor] = useState<string>();
	const confirmKey = target && `${targetKey(target)}@${stamp}`;

	const hostId = (replacing ? target?.host_id : node?.host_id) ?? undefined;
	const nodeName = replacing
		? (target?.node ?? "")
		: (node?.name ?? nodes[0]?.name ?? "");
	const storages = targets.storages[hostId ?? ""] ?? [];
	const storageIds = storages.map((s) => s.id);
	const [pickedStorage, setPickedStorage] = useState(ORIGINAL);
	const chosen = storageIds.includes(pickedStorage) ? pickedStorage : ORIGINAL;
	const original = chosen === ORIGINAL;
	const [pickedFallback, setPickedFallback] = useState<string>();
	const fallback = storageIds.includes(pickedFallback ?? "")
		? pickedFallback
		: storageIds[0];

	const placements: Placement[] = disks.map((disk) => {
		const stays =
			original && disk.storage != null && storageIds.includes(disk.storage);
		return {
			name: disk.name,
			size: disk.size_bytes,
			dest: original
				? stays
					? (disk.storage ?? undefined)
					: fallback
				: chosen,
			moved: original && !stays,
		};
	});
	const needsFallback = original && placements.some((p) => p.moved);
	const noStorage = storages.length === 0;
	const storageBody = original
		? { fallback_storage: fallback }
		: { storage: chosen };
	function resetStorage() {
		setPickedStorage(ORIGINAL);
		setPickedFallback(undefined);
	}

	const { vmidText, vmid, invalid, setVmid } = useVmidField(node);
	const taken = vmid !== undefined && takenByServer.includes(vmid);

	const preview = useVmConfigPreview(
		snapshot.id,
		{ host_id: hostId },
		{ query: { enabled: hostId != null } },
	);
	const config = preview.data;
	const dropped = config?.dropped ?? [];

	const error = create.error;
	const refused = error !== null && error.code !== "step_up_required";
	const confirmed =
		confirmKey !== undefined && confirmedFor === confirmKey && !refused;

	const canStart = replacing
		? target !== undefined &&
			!blocked(target) &&
			confirmed &&
			!noStorage &&
			facts !== undefined
		: node?.host_id != null &&
			!noStorage &&
			facts !== undefined &&
			vmid !== undefined &&
			!invalid &&
			!taken &&
			(!unverified || acceptUnverified);
	const sending = create.isPending;

	function start(event: React.FormEvent) {
		event.preventDefault();
		if (!canStart || sending) return;
		const base = { snapshot_id: snapshot.id, ...storageBody };
		if (replacing && target) {
			send({
				...base,
				target_host_id: target.host_id,
				replace_vmid: target.vmid,
				confirm_other_guest: target.other_guest,
			});
		} else if (node?.host_id && vmid !== undefined) {
			send(
				{
					...base,
					target_host_id: node.host_id,
					vmid,
					accept_unverified: unverified,
				},
				vmid,
			);
		}
	}

	function retry() {
		create.reset();
		setConfirmedFor(undefined);
		reload();
	}

	const submitAlert =
		error === null || error.code === "restore_vmid_taken"
			? undefined
			: error.code === "step_up_required"
				? undefined
				: error.code === "guest_facts_stale"
					? text.factsStale
					: error.code === "guest_target_unverifiable"
						? text.targetUnverifiable(target?.vmid ?? 0)
						: submitMessage(error, common.failed);
	const retryable =
		error?.code === "guest_facts_stale" ||
		error?.code === "guest_target_unverifiable";

	const effects = [
		{ Icon: Power, label: text.effects.stopped },
		{ Icon: RefreshCw, label: text.effects.newMacs },
	];
	const kept = target?.volumes.filter((v) => v.kept_unused) ?? [];

	return (
		<form onSubmit={start} className="flex min-h-0 flex-col gap-6">
			<div className="-mx-6 -my-1 flex min-h-0 flex-col gap-6 overflow-y-auto px-6 py-1">
				<div className="flex flex-col gap-4">
					{snapshot.unreliable && facts && <UnreliableNote facts={facts} />}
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
								targets.source_node ?? snapshot.hostname,
								shortId(snapshot.id),
								formatDateTime(snapshot.time),
								formatBytes(snapshot.stats.bytes_total),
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
						replaceLabel={text.asReplace}
						help={
							roleHelp ??
							(replaceOff || unverified
								? replaceHelp(replaceOff, nodeName, text.replaceUnsigned)
								: undefined)
						}
					/>

					{replacing ? (
						<ReplaceTargetSelect
							label={text.replaceTarget}
							targets={targets.replace}
							selected={target}
							onChange={(value) => {
								setPickedTarget(value);
								setConfirmedFor(undefined);
								resetStorage();
								create.reset();
							}}
							blocked={blocked}
							labelOf={targetLabel}
						/>
					) : (
						<NewGuestFields
							nodes={nodes}
							node={node}
							onNodeChange={(value) => {
								setPickedNode(value);
								resetStorage();
								create.reset();
							}}
							storage={(storageId) => (
								<StorageSelect
									id={storageId}
									value={chosen}
									onChange={(value) => {
										setPickedStorage(value);
										create.reset();
									}}
									storages={storageIds}
								/>
							)}
							vmidText={vmidText}
							onVmidChange={(value) => {
								setVmid(value);
								create.reset();
							}}
							vmid={vmid}
							taken={taken}
							invalid={invalid}
							nextFree={
								node?.next_vmid != null
									? common.nextFree(
											node.next_vmid,
											targets.cluster,
											targets.snapshot_guest.name,
										)
									: undefined
							}
						>
							<FallbackFields
								nodeName={nodeName}
								storages={storageIds}
								needsFallback={needsFallback}
								fallback={fallback}
								onFallback={(value) => {
									setPickedFallback(value);
									create.reset();
								}}
							/>
						</NewGuestFields>
					)}

					{replacing && target && (
						<div className="flex flex-col gap-2">
							<div className="flex min-w-0 flex-col gap-2 min-[680px]:w-1/2">
								<Label htmlFor={`${id}-storage`}>{common.storage}</Label>
								<StorageSelect
									id={`${id}-storage`}
									value={chosen}
									onChange={(value) => {
										setPickedStorage(value);
										create.reset();
									}}
									storages={storageIds}
								/>
							</div>
							<FallbackFields
								nodeName={nodeName}
								storages={storageIds}
								needsFallback={needsFallback}
								fallback={fallback}
								onFallback={(value) => {
									setPickedFallback(value);
									create.reset();
								}}
							/>
						</div>
					)}

					{(!replacing || target) &&
						(factsQuery.isError ? (
							<SubmitAlert
								message={text.disks.loadFailed}
								onRetry={() => void factsQuery.refetch()}
							/>
						) : facts === undefined ? (
							<div aria-hidden className="flex flex-col gap-2">
								<Skeleton className="h-4 w-full" />
								<Skeleton className="h-4 w-full" />
							</div>
						) : (
							<DisksSection placements={placements} nodeName={nodeName} />
						))}

					{replacing && target && (
						<>
							{target.other_guest && (
								<Alert role="status">
									<TriangleAlert aria-hidden className="text-warning" />
									<AlertDescription>
										{targets.snapshot_guest.uid == null ||
										target.pve_uid == null
											? text.otherGuestUnknown
											: text.otherGuest(target.vmid)}
									</AlertDescription>
								</Alert>
							)}
							<Alert role="status">
								<TriangleAlert aria-hidden className="text-warning" />
								<AlertTitle>
									{text.replaceWarningTitle(target.vmid, target.name)}
								</AlertTitle>
								<AlertDescription className="flex flex-col gap-1 [&_p:not(:last-child)]:mb-0">
									<p>{text.replaceWarningBody(target.vmid)}</p>
									{kept.map((volume) => (
										<p key={volume.key}>
											<span className="font-mono">{volume.key}</span>
											{text.unusedKept(
												"",
												volume.size_bytes == null
													? undefined
													: formatBytes(volume.size_bytes),
											)}
										</p>
									))}
									<p>{text.replaceFailureRisk}</p>
								</AlertDescription>
							</Alert>
							<ConfirmCheckbox
								checked={confirmed}
								onChange={(value) => {
									create.reset();
									setConfirmedFor(value ? confirmKey : undefined);
								}}
								label={text.replaceConfirm(
									target.vmid,
									target.name,
									target.node,
								)}
							/>
						</>
					)}

					{!replacing && (
						<Section title={text.effectsTitle}>
							<ul className="flex flex-col divide-y">
								{effects.map(({ Icon, label }) => (
									<li
										key={label}
										className="flex items-center gap-2 py-2 text-sm"
									>
										<Icon
											aria-hidden
											className="size-4 shrink-0 text-muted-foreground"
										/>
										{label}
									</li>
								))}
							</ul>
						</Section>
					)}

					{hostId != null &&
						(preview.isPending ? (
							<div aria-hidden className="flex flex-col gap-2">
								<Skeleton className="h-4 w-48" />
								<Skeleton className="h-4 w-full" />
							</div>
						) : preview.isError ? (
							<p className="text-sm text-muted-foreground">
								{failure(preview.error, common.previewFailed)}
							</p>
						) : config ? (
							<>
								<Section
									title={
										dropped.length > 0 ? common.dropped(dropped.length) : ""
									}
								>
									<DroppedKeys
										dropped={dropped}
										reasons={text.reasons}
										collapsed={replacing}
									/>
								</Section>
								{!replacing && config.network.length > 0 && (
									<Section title={common.network}>
										<KeyRows rows={config.network} icon={Network} />
										{!config.bridges_checked && (
											<p className="text-sm text-muted-foreground">
												{common.networkNotChecked}
											</p>
										)}
									</Section>
								)}
								<p className="text-sm text-muted-foreground">
									{common.agentFilters(nodeName)}
								</p>
							</>
						) : null)}
				</div>

				{submitAlert && (
					<SubmitAlert
						message={submitAlert}
						onRetry={retryable ? retry : undefined}
					/>
				)}
			</div>

			<DialogFooter>
				<Button
					type="button"
					variant="outline"
					disabled={sending}
					onClick={onDone}
				>
					{common.dismiss}
				</Button>
				<Button
					type="submit"
					variant={replacing ? "destructive" : "default"}
					disabled={!canStart || sending}
				>
					{sending && <Spinner />}
					{replacing && target
						? text.replaceButton(target.vmid)
						: text.confirmNew(vmid ?? "")}
				</Button>
			</DialogFooter>
		</form>
	);
}

function VmTitle({ snapshot }: { snapshot: RestoreSnapshot | undefined }) {
	const facts = useVmFacts(snapshot?.id ?? "", {
		query: { enabled: snapshot !== undefined },
	}).data;
	return text.dialogTitle(facts?.vmid, facts?.name);
}

export function VmRestoreDialog({
	open,
	onOpenChange,
	snapshot,
	onCloseAutoFocus,
}: {
	open: boolean;
	onOpenChange: (open: boolean) => void;
	snapshot: RestoreSnapshot | undefined;
	onCloseAutoFocus: (event: Event) => void;
}) {
	const onDone = () => onOpenChange(false);
	return (
		<GuestRestoreDialog
			open={open}
			onOpenChange={onOpenChange}
			title={<VmTitle snapshot={snapshot} />}
			onCloseAutoFocus={onCloseAutoFocus}
		>
			{snapshot && (
				<GuestTargetsLoader
					snapshot={snapshot}
					onDone={onDone}
					confirmLabel={text.confirmNew("")}
				>
					{(targets, stamp, reload) => (
						<Form
							snapshot={snapshot}
							targets={targets}
							stamp={stamp}
							reload={reload}
							onDone={onDone}
						/>
					)}
				</GuestTargetsLoader>
			)}
		</GuestRestoreDialog>
	);
}
