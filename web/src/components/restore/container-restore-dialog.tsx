import { Lock, Network, Power, RefreshCw, TriangleAlert } from "lucide-react";
import { useState } from "react";
import { useContainerPreview } from "@/api/gen/endpoints";
import type {
	GuestRestoreBody,
	GuestTargets,
	ReplaceTarget,
	RestoreSnapshot,
} from "@/api/gen/model";
import { TextWithPaths } from "@/components/path-text";
import { DroppedKeys, KeyRows } from "@/components/restore/dropped-keys";
import {
	ConfirmCheckbox,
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
import { formatBytes, formatDateTime } from "@/lib/format";
import { shortId } from "@/lib/snapshot";

const text = copy.restore.container;
const blocked = (target: ReplaceTarget) => target.running || target.ha_managed;
const mountPoint = (value: string) => /(?:^|,)mp=([^,]+)/.exec(value)?.[1];

function targetLabel(target: ReplaceTarget) {
	const state = target.ha_managed
		? text.haManaged
		: target.running
			? text.running
			: text.stopped;
	return text.targetLabel(target.vmid, target.name, target.node, state);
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
	const { create, takenByServer, send } = useGuestRestoreStart(onDone);
	const guest = targets.snapshot_guest;
	const unverified = snapshot.verified_by == null;
	const [acceptUnverified, setAcceptUnverified] = useState(false);

	const [wantReplace, setWantReplace] = useState(false);
	const nodes = targets.nodes.filter((node) => node.agent && node.host_id);
	const replaceOff = !nodes.some((node) => node.in_place_allowed);
	const roleHelp = useRoleReplaceHelp();
	const replacing = !roleHelp && wantReplace && !replaceOff && !unverified;

	const [pickedNode, setPickedNode] = useState<string>();
	const node =
		nodes.find((n) => n.host_id === pickedNode) ??
		nodes.find((n) => n.name === targets.source_node && n.plugin_installed) ??
		nodes.find((n) => n.plugin_installed);
	const storages = targets.storages[node?.host_id ?? ""] ?? [];
	const [pickedStorage, setPickedStorage] = useState<string>();
	const storage =
		storages.find((s) => s.id === pickedStorage)?.id ?? storages[0]?.id;
	const { vmidText, vmid, invalid: vmidInvalid, setVmid } = useVmidField(node);
	const taken =
		vmid !== undefined &&
		(targets.replace.some((target) => target.vmid === vmid) ||
			takenByServer.includes(vmid));

	const [pickedTarget, setPickedTarget] = useState<string>();
	const target =
		targets.replace.find((t) => targetKey(t) === pickedTarget) ??
		(pickedTarget === undefined
			? targets.replace.find((t) => !blocked(t) && !t.other_guest)
			: undefined);
	const [confirmedFor, setConfirmedFor] = useState<string>();
	const confirmKey = target && `${targetKey(target)}@${stamp}`;
	const confirmed = confirmKey !== undefined && confirmedFor === confirmKey;
	const targetStorages = targets.storages[target?.host_id ?? ""] ?? [];
	const rootStorage = target?.volumes
		.find((v) => v.key === "rootfs")
		?.value.split(":")[0];
	const replaceStorage = targetStorages.some((s) => s.id === rootStorage)
		? rootStorage
		: targetStorages[0]?.id;
	const destroyed = target?.volumes.filter((v) => v.destroyed_without_copy);

	const previewHost =
		(replacing ? target?.host_id : node?.host_id) ?? undefined;
	const preview = useContainerPreview(
		snapshot.id,
		{ host_id: previewHost },
		{ query: { enabled: previewHost !== undefined } },
	);
	const facts = preview.data;
	const previewWaiting = previewHost !== undefined && preview.isPending;

	const canStart = replacing
		? target !== undefined &&
			!blocked(target) &&
			confirmed &&
			replaceStorage !== undefined
		: node?.host_id != null &&
			storage !== undefined &&
			vmid !== undefined &&
			!vmidInvalid &&
			!taken &&
			(!unverified || acceptUnverified);
	const sending = create.isPending;

	function start(event: React.FormEvent) {
		event.preventDefault();
		if (!canStart || sending) return;
		const base = { snapshot_id: snapshot.id };
		let data: GuestRestoreBody;
		if (replacing && target && replaceStorage) {
			data = {
				...base,
				target_host_id: target.host_id,
				storage: replaceStorage,
				replace_vmid: target.vmid,
				confirm_other_guest: target.other_guest,
			};
		} else if (node?.host_id && storage && vmid !== undefined) {
			data = {
				...base,
				target_host_id: node.host_id,
				storage,
				vmid,
				accept_unverified: unverified,
			};
		} else {
			return;
		}
		send(data, vmid);
	}

	function retry() {
		create.reset();
		setConfirmedFor(undefined);
		reload();
	}

	const error = create.error;
	const submitAlert =
		error === null || error.code === "restore_vmid_taken"
			? undefined
			: error.code === "step_up_required"
				? undefined
				: error.code === "guest_facts_stale"
					? text.factsStale
					: error.code === "guest_target_unverifiable"
						? text.targetUnverifiable(target?.vmid ?? 0)
						: submitMessage(error, text.failed);
	const retryable =
		error?.code === "guest_facts_stale" ||
		error?.code === "guest_target_unverifiable";

	const effects = [
		{ Icon: Power, label: text.effects.stopped },
		{ Icon: RefreshCw, label: text.effects.newMacs },
		...(facts?.unprivileged
			? [{ Icon: Lock, label: text.effects.unprivileged }]
			: []),
	];
	const nodeName = node?.name ?? nodes[0]?.name ?? "";
	const dropped = facts?.dropped ?? [];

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
						<Label>{text.from}</Label>
						<p className="text-sm wrap-anywhere">
							{text.fromValue(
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
								setPickedStorage(undefined);
								create.reset();
							}}
							storage={(storageId) => (
								<Select
									value={storage ?? ""}
									onValueChange={setPickedStorage}
									disabled={storages.length === 0}
								>
									<SelectTrigger id={storageId} className="h-10 w-full">
										<SelectValue placeholder={text.noStorage} />
									</SelectTrigger>
									<SelectContent>
										{storages.map((s) => (
											<SelectItem key={s.id} value={s.id}>
												{s.id}
											</SelectItem>
										))}
									</SelectContent>
								</Select>
							)}
							vmidText={vmidText}
							onVmidChange={(value) => {
								setVmid(value);
								create.reset();
							}}
							vmid={vmid}
							taken={taken}
							invalid={vmidInvalid}
							nextFree={
								node?.next_vmid != null
									? text.nextFree(node.next_vmid, targets.cluster, guest.name)
									: undefined
							}
						/>
					)}

					{replacing && target && (
						<>
							{target.other_guest && (
								<Alert role="status">
									<TriangleAlert aria-hidden className="text-warning" />
									<AlertDescription>
										{guest.uid == null || target.pve_uid == null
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
								<AlertDescription className="flex flex-col gap-2">
									<p>{text.replaceWarningBody(target.vmid, dropped.length)}</p>
									{destroyed !== undefined && destroyed.length > 0 && (
										<div className="flex flex-col gap-1">
											<p>{text.replaceDestroyed}</p>
											<ul className="flex flex-col gap-1 font-mono text-sm">
												{destroyed.map((volume) => (
													<li key={volume.key}>
														<TextWithPaths
															text={text.replaceDestroyedRow(
																volume.key,
																mountPoint(volume.value),
																volume.size_bytes == null
																	? undefined
																	: formatBytes(volume.size_bytes),
															)}
														/>
													</li>
												))}
											</ul>
										</div>
									)}
								</AlertDescription>
							</Alert>
							<ConfirmCheckbox
								checked={confirmed}
								onChange={(value) =>
									setConfirmedFor(value ? confirmKey : undefined)
								}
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

					{previewWaiting ? (
						<div aria-hidden className="flex flex-col gap-2">
							<Skeleton className="h-4 w-48" />
							<Skeleton className="h-4 w-full" />
							<Skeleton className="h-4 w-full" />
						</div>
					) : preview.isError ? (
						<p className="text-sm text-muted-foreground">
							{text.previewFailed}
						</p>
					) : facts ? (
						<>
							<Section
								title={dropped.length > 0 ? text.dropped(dropped.length) : ""}
							>
								<DroppedKeys dropped={dropped} collapsed={replacing} />
							</Section>
							{!replacing && facts.network.length > 0 && (
								<Section title={text.network}>
									<KeyRows rows={facts.network} icon={Network} />
									{!facts.bridges_checked && (
										<p className="text-sm text-muted-foreground">
											{text.networkNotChecked}
										</p>
									)}
								</Section>
							)}
							<p className="text-sm text-muted-foreground">
								{text.agentFilters(
									target && replacing ? target.node : nodeName,
								)}
							</p>
						</>
					) : null}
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
					{text.dismiss}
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

function ContainerTitle({
	snapshot,
}: {
	snapshot: RestoreSnapshot | undefined;
}) {
	const facts = useContainerPreview(snapshot?.id ?? "", undefined, {
		query: { enabled: snapshot !== undefined },
	}).data;
	return text.title(facts?.vmid, facts?.name);
}

/** The step-up for a replace is asked by the global StepUpDialog when the request answers `step_up_required`. */
export function ContainerRestoreDialog({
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
			title={<ContainerTitle snapshot={snapshot} />}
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
