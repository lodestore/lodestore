import type { LucideIcon } from "lucide-react";
import { Database, FileText, TriangleAlert } from "lucide-react";
import { Fragment } from "react";
import { useDbFacts } from "@/api/gen/endpoints";
import type { DbSnapshotFacts, DbTable } from "@/api/gen/model";
import { PathText } from "@/components/path-text";
import { RetryAlert } from "@/components/restore/restore-states";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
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
import { formatBytes } from "@/lib/format";

const text = copy.restore.snapshots.db;
const WHAT_COLUMN = "max-[679px]:hidden";

export type FactProps = {
	label: string;
	value: string;
	icon?: LucideIcon;
	warn?: boolean;
	mono?: boolean;
	note?: string;
};

function binlogFact(facts: DbSnapshotFacts): FactProps | undefined {
	const binlog = facts.binlog;
	if (!binlog) return undefined;
	if (binlog.state === "off")
		return { label: text.binlog, value: text.binlogOff };
	if (binlog.state !== "on" || binlog.file == null || binlog.pos == null) {
		return { label: text.binlog, value: text.positionUnavailable };
	}
	return {
		label: text.binlog,
		value: `${binlog.file}:${binlog.pos}`,
		mono: true,
		note: binlog.gtid_in_dump ? text.gtid : (binlog.gtid ?? undefined),
	};
}

export function dbFacts(facts: DbSnapshotFacts): FactProps[] {
	const rows: FactProps[] = [
		{ label: text.source, value: facts.database, icon: Database },
	];
	if (facts.server_version != null) {
		rows.push({
			label: text.serverLabel,
			value: text.server(
				text.engines[facts.engine] ?? facts.engine,
				facts.server_version.replace(/ \(.*$/, ""),
				facts.port,
			),
		});
	}
	if (facts.client) {
		rows.push({
			label: text.dumpedWithLabel,
			value: text.dumpedWith(facts.client.tool, facts.client.version),
		});
	}
	const binlog = binlogFact(facts);
	if (binlog) rows.push(binlog);
	rows.push({ label: text.dump, value: formatBytes(facts.dump_size) });
	return rows;
}

function Tables({ tables }: { tables: DbTable[] }) {
	const engines = new Set(tables.map((table) => table.engine));
	const shared = engines.size === 1 ? [...engines][0] : "";
	return (
		<>
			{tables.map((table, index) => (
				<Fragment key={table.name}>
					{index > 0 && ", "}
					<span className="font-mono">{table.name}</span>
					{!shared && table.engine && ` (${table.engine})`}
				</Fragment>
			))}
			{shared && ` (${shared})`}
		</>
	);
}

export function NonTxAlert({ facts }: { facts: DbSnapshotFacts }) {
	const nonTx = facts.non_transactional;
	if (!nonTx || nonTx.mode !== "warn" || nonTx.total === 0) return null;
	const t = text.nonTx;
	const more = nonTx.total - nonTx.tables.length;
	return (
		<Alert role="status">
			<TriangleAlert aria-hidden className="text-warning" />
			<AlertTitle>{t.title(nonTx.total)}</AlertTitle>
			<AlertDescription className="wrap-anywhere">
				<Tables tables={nonTx.tables} />
				{more > 0 && `, ${t.more(more)}`} {t.body}{" "}
				<span className="font-mono">{t.field}</span> {t.bodyEnd}
			</AlertDescription>
		</Alert>
	);
}

function describe(facts: DbSnapshotFacts, role: string) {
	if (role === "dump") {
		return facts.engine === "postgres"
			? text.files.dumpPg
			: text.files.dumpMysql;
	}
	if (role === "globals") return text.files.globals;
	if (role === "grants") return text.files.grants(facts.database);
	return "";
}

export function DbManualHint({ engine }: { engine: string }) {
	const t = text.manualHint;
	return (
		<p className="text-sm text-muted-foreground">
			{t.before} <span className="font-mono">{t.command}</span> {t.middle}{" "}
			<span className="font-mono">{text.manualTool(engine)}</span>.{" "}
			<a
				href={text.manualUrl(engine)}
				target="_blank"
				rel="noreferrer"
				className="rounded-sm text-primary-strong"
			>
				{text.manualLink}
			</a>
		</p>
	);
}

export function DbFilesTable({ snapshotId }: { snapshotId: string }) {
	const query = useDbFacts(snapshotId);
	const facts = query.data;
	if (query.isError && facts === undefined) {
		return (
			<RetryAlert onRetry={() => query.refetch()}>{text.loadFailed}</RetryAlert>
		);
	}
	if (facts === undefined) {
		return (
			<div aria-hidden className="flex flex-col gap-2">
				{Array.from({ length: 2 }, (_, i) => (
					<Skeleton key={i} className="h-12 w-full" />
				))}
			</div>
		);
	}
	return (
		<div className="flex flex-col gap-2">
			<div className="rounded-lg border bg-card">
				<Table aria-label={text.filesTitle}>
					<TableHeader>
						<TableRow>
							<TableHead>{text.file}</TableHead>
							<TableHead className={WHAT_COLUMN}>{text.what}</TableHead>
							<TableHead className="text-right">{text.size}</TableHead>
						</TableRow>
					</TableHeader>
					<TableBody>
						{facts.files.map((file) => (
							<TableRow key={file.name}>
								<TableCell className="min-w-44 align-top whitespace-normal">
									<span className="flex items-start gap-2 font-mono">
										<FileText
											aria-hidden
											className="mt-1 size-4 shrink-0 text-muted-foreground"
										/>
										<PathText value={file.name} />
									</span>
								</TableCell>
								<TableCell
									className={`align-top whitespace-normal ${WHAT_COLUMN}`}
								>
									{describe(facts, file.role)}
								</TableCell>
								<TableCell className="text-right align-top tabular-nums">
									{formatBytes(file.size)}
								</TableCell>
							</TableRow>
						))}
					</TableBody>
				</Table>
			</div>
			<DbManualHint engine={facts.engine} />
		</div>
	);
}
