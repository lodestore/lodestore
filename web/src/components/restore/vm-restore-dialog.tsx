import { Network, Power, RefreshCw, TriangleAlert } from "lucide-react";
import { useId, useState } from "react";
import { useVmConfigPreview, useVmFacts } from "@/api/gen/endpoints";
import type {
	GuestRestoreBody,
	GuestTargets,
	RestoreSnapshot,
	VmDiskFacts,
	VmFacts,
} from "@/api/gen/model";
import { DroppedKeys, KeyRows } from "@/components/restore/dropped-keys";
import {
	FieldMessage,
	GuestRestoreDialog,
	GuestTargetsLoader,
	NewGuestFields,
	Section,
	SubmitAlert,
	submitMessage,
	UnverifiedConfirm,
	useGuestRestoreStart,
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

function Form({
	snapshot,
	targets,
	onDone,
}: {
	snapshot: RestoreSnapshot;
	targets: GuestTargets;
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
	const [pickedNode, setPickedNode] = useState<string>();
	const node =
		nodes.find((n) => n.host_id === pickedNode) ??
		nodes.find((n) => n.name === targets.source_node && n.plugin_installed) ??
		nodes.find((n) => n.plugin_installed);
	const nodeName = node?.name ?? nodes[0]?.name ?? "";
	const storages = targets.storages[node?.host_id ?? ""] ?? [];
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

	const { vmidText, vmid, invalid, setVmid } = useVmidField(node);
	const taken = vmid !== undefined && takenByServer.includes(vmid);

	const preview = useVmConfigPreview(
		snapshot.id,
		{ host_id: node?.host_id ?? undefined },
		{ query: { enabled: node?.host_id != null } },
	);
	const config = preview.data;
	const dropped = config?.dropped ?? [];

	const canStart =
		node?.host_id != null &&
		!noStorage &&
		facts !== undefined &&
		vmid !== undefined &&
		!invalid &&
		!taken &&
		(!unverified || acceptUnverified);
	const sending = create.isPending;

	function start(event: React.FormEvent) {
		event.preventDefault();
		if (!canStart || sending || !node?.host_id || vmid === undefined) return;
		const data: GuestRestoreBody = {
			snapshot_id: snapshot.id,
			target_host_id: node.host_id,
			vmid,
			accept_unverified: unverified,
			...(original ? { fallback_storage: fallback } : { storage: chosen }),
		};
		send(data, vmid);
	}

	const error = create.error;
	const submitAlert =
		error === null || error.code === "restore_vmid_taken"
			? undefined
			: error.code === "step_up_required"
				? undefined
				: submitMessage(error, common.failed);

	const effects = [
		{ Icon: Power, label: text.effects.stopped },
		{ Icon: RefreshCw, label: text.effects.newMacs },
	];

	return (
		<form onSubmit={start} className="flex min-h-0 flex-col gap-6">
			<div className="-mx-6 -my-1 flex min-h-0 flex-col gap-6 overflow-y-auto px-6 py-1">
				<div className="flex flex-col gap-4">
					{snapshot.unreliable && facts && <UnreliableNote facts={facts} />}
					{unverified && (
						<UnverifiedConfirm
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

					<NewGuestFields
						nodes={nodes}
						node={node}
						onNodeChange={(value) => {
							setPickedNode(value);
							setPickedStorage(ORIGINAL);
							setPickedFallback(undefined);
							create.reset();
						}}
						storage={(storageId) => (
							<Select
								value={chosen}
								onValueChange={(value) => {
									setPickedStorage(value);
									create.reset();
								}}
								disabled={noStorage}
							>
								<SelectTrigger id={storageId} className="h-10 w-full">
									<SelectValue />
								</SelectTrigger>
								<SelectContent>
									<SelectItem value={ORIGINAL}>
										{text.storageOriginal}
									</SelectItem>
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
						{noStorage && (
							<FieldMessage id={`${id}-storage-error`}>
								{text.noImagesStorage(nodeName)}
							</FieldMessage>
						)}
						{needsFallback && !noStorage && (
							<div className="flex min-w-0 flex-col gap-2 min-[680px]:w-1/2">
								<Label htmlFor={`${id}-fallback`}>
									{text.storageFallback(nodeName)}
								</Label>
								<Select
									value={fallback ?? ""}
									onValueChange={(value) => {
										setPickedFallback(value);
										create.reset();
									}}
								>
									<SelectTrigger id={`${id}-fallback`} className="h-10 w-full">
										<SelectValue />
									</SelectTrigger>
									<SelectContent>
										{storages.map((s) => (
											<SelectItem key={s.id} value={s.id}>
												{s.id}
											</SelectItem>
										))}
									</SelectContent>
								</Select>
							</div>
						)}
					</NewGuestFields>

					{factsQuery.isError ? (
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
											{row.moved && (
												<span className="text-muted-foreground">
													{text.notOnNode(nodeName)}
												</span>
											)}
										</span>
									</li>
								))}
							</ul>
						</Section>
					)}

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

					{node?.host_id != null &&
						(preview.isPending ? (
							<div aria-hidden className="flex flex-col gap-2">
								<Skeleton className="h-4 w-48" />
								<Skeleton className="h-4 w-full" />
							</div>
						) : preview.isError ? (
							<p className="text-sm text-muted-foreground">
								{common.previewFailed}
							</p>
						) : config ? (
							<>
								<Section
									title={
										dropped.length > 0 ? common.dropped(dropped.length) : ""
									}
								>
									<DroppedKeys dropped={dropped} reasons={text.reasons} />
								</Section>
								{config.network.length > 0 && (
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

				{submitAlert && <SubmitAlert message={submitAlert} />}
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
				<Button type="submit" disabled={!canStart || sending}>
					{sending && <Spinner />}
					{text.confirmNew(vmid ?? "")}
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
					{(targets) => (
						<Form snapshot={snapshot} targets={targets} onDone={onDone} />
					)}
				</GuestTargetsLoader>
			)}
		</GuestRestoreDialog>
	);
}
