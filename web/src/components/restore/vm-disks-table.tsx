import { Link } from "@tanstack/react-router";
import { Layers, ScanLine } from "lucide-react";
import { useVmFacts } from "@/api/gen/endpoints";
import type { VmDiskFacts } from "@/api/gen/model";
import { RetryAlert } from "@/components/restore/restore-states";
import { UnreliableBadge } from "@/components/snapshots/unreliable-badge";
import { Skeleton } from "@/components/ui/skeleton";
import {
	Table,
	TableBody,
	TableCell,
	TableHead,
	TableHeader,
	TableRow,
} from "@/components/ui/table";
import { copy } from "@/copy";
import { formatBytes, formatMonthDay } from "@/lib/format";
import { shortId } from "@/lib/snapshot";

const text = copy.restore.vm.disks;
const LAST = ["efidisk", "tpmstate"];
const READ_COLUMN = "max-[679px]:hidden";

export function SnapshotDateLink({
	host,
	id,
	time,
}: {
	host?: string;
	id: string;
	time: number;
}) {
	return (
		<Link
			to="/restore"
			search={{ host, snapshot: id }}
			className="rounded-sm text-primary-strong underline-offset-4 hover:underline"
		>
			{formatMonthDay(time)}
		</Link>
	);
}

function inConfigOrder(disks: VmDiskFacts[]) {
	const rank = (disk: VmDiskFacts) =>
		LAST.findIndex((prefix) => disk.name.startsWith(prefix)) + 1;
	return [...disks].sort((a, b) => rank(a) - rank(b));
}

function ReadCell({ disk }: { disk: VmDiskFacts }) {
	if (disk.mode !== "full") return formatBytes(disk.bytes_read);
	return (
		<>
			{text.readNew(formatBytes(disk.bytes_new))}
			<br />
			<span className="text-sm text-muted-foreground">
				{text.readTotal(formatBytes(disk.bytes_read))}
			</span>
		</>
	);
}

function Mode({ disk, host }: { disk: VmDiskFacts; host?: string }) {
	const full = disk.mode === "full";
	const Icon = full ? ScanLine : Layers;
	let why: React.ReactNode = null;
	if (full) {
		why = copy.restore.vm.fullReason[disk.full_reason ?? ""];
	} else if (disk.bytes_read === 0) {
		why = text.noChanges;
	} else if (disk.parent_id) {
		why = (
			<>
				{text.fromSnapshot}{" "}
				<span className="font-mono">{shortId(disk.parent_id)}</span>
				{disk.parent_time != null && (
					<>
						,{" "}
						<SnapshotDateLink
							host={host}
							id={disk.parent_id}
							time={disk.parent_time}
						/>
					</>
				)}
			</>
		);
	}
	return (
		<div className="flex items-start gap-2">
			<Icon
				aria-hidden
				className="mt-1 size-4 shrink-0 text-muted-foreground"
			/>
			<div className="flex min-w-0 flex-col">
				<span className="flex flex-wrap items-center gap-x-2">
					{full ? text.readInFull : text.changesOnly}
					{disk.unreliable && <UnreliableBadge />}
				</span>
				{why && (
					<span className="text-sm text-muted-foreground wrap-anywhere">
						{why}
					</span>
				)}
				<span className="text-sm text-muted-foreground min-[680px]:hidden">
					<ReadCell disk={disk} />
				</span>
			</div>
		</div>
	);
}

export function VmDisksTable({
	snapshotId,
	host,
}: {
	snapshotId: string;
	host?: string;
}) {
	const facts = useVmFacts(snapshotId);
	if (facts.isError && facts.data === undefined) {
		return (
			<RetryAlert onRetry={() => facts.refetch()}>{text.loadFailed}</RetryAlert>
		);
	}
	if (facts.data === undefined) {
		return (
			<div aria-hidden className="flex flex-col gap-2">
				{Array.from({ length: 3 }, (_, i) => (
					<Skeleton key={i} className="h-12 w-full" />
				))}
			</div>
		);
	}
	const disks = inConfigOrder(facts.data.disks);
	return (
		<div className="flex flex-col gap-2">
			<div className="rounded-lg border bg-card">
				<Table aria-label={text.title}>
					<TableHeader>
						<TableRow>
							<TableHead>{text.disk}</TableHead>
							<TableHead>{text.how}</TableHead>
							<TableHead className={`text-right ${READ_COLUMN}`}>
								{text.read}
							</TableHead>
						</TableRow>
					</TableHeader>
					<TableBody>
						{disks.length === 0 && (
							<TableRow>
								<TableCell>–</TableCell>
								<TableCell className="text-muted-foreground">
									{text.notRecorded}
								</TableCell>
								<TableCell className={READ_COLUMN} />
							</TableRow>
						)}
						{disks.map((disk) => (
							<TableRow key={disk.name}>
								<TableCell className="align-top">
									<span className="font-mono">{disk.name}</span>
									<br />
									<span className="text-sm text-muted-foreground">
										{text.sizeStorage(
											formatBytes(disk.size_bytes),
											disk.storage,
										)}
									</span>
								</TableCell>
								<TableCell className="align-top whitespace-normal">
									<Mode disk={disk} host={host} />
								</TableCell>
								<TableCell
									className={`text-right align-top tabular-nums ${READ_COLUMN}`}
								>
									<ReadCell disk={disk} />
								</TableCell>
							</TableRow>
						))}
					</TableBody>
				</Table>
			</div>
			<p className="text-sm text-muted-foreground">
				{text.fullHint}{" "}
				<a
					href={text.fullHintUrl}
					target="_blank"
					rel="noreferrer"
					className="rounded-sm text-primary-strong"
				>
					{text.fullHintLink}
				</a>
			</p>
		</div>
	);
}
