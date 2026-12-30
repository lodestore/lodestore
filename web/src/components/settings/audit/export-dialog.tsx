import { Download } from "lucide-react";
import { useState } from "react";
import { useGetAuditIntegrity, useListAuditRecords } from "@/api/gen/endpoints";
import type { ListAuditRecordsParams } from "@/api/gen/model";
import { OptionRow } from "@/components/option-row";
import { TextWithPaths } from "@/components/path-text";
import { startDownload } from "@/components/restore/download-dialog";
import { Button } from "@/components/ui/button";
import {
	Dialog,
	DialogContent,
	DialogDescription,
	DialogFooter,
	DialogHeader,
	DialogTitle,
	DialogTrigger,
} from "@/components/ui/dialog";
import { RadioGroup } from "@/components/ui/radio-group";
import { copy } from "@/copy";
import { toastFailure } from "@/lib/failure";
import { formatDate, formatMonthDay } from "@/lib/format";

const text = copy.audit.export;
const TOAST_MS = 8_000;

type Choice = "all" | "jsonl" | "csv";

/** What the page shows: its period and its filters, without the page number. */
export type ExportFilters = Omit<ListAuditRecordsParams, "page" | "to">;

function exportUrl(choice: Choice, filters: ExportFilters, to: number) {
	const { from } = filters;
	const wanted =
		choice === "all"
			? { scope: "all", format: "jsonl", from, to }
			: { scope: "filtered", format: choice, ...filters, to };
	const search = new URLSearchParams();
	for (const [key, value] of Object.entries(wanted))
		if (value !== undefined) search.set(key, String(value));
	return `/api/v1/audit/export?${search}`;
}

/** `Nov 28`, with the year only where the period crosses one. */
const periodStart = (from: number, to: number) =>
	new Date(from).getFullYear() === new Date(to).getFullYear()
		? formatMonthDay(from)
		: formatDate(from);

function ExportForm({
	filters,
	onDone,
}: {
	filters: ExportFilters;
	onDone: () => void;
}) {
	// Fixed at opening: the counts and the file speak of one stretch.
	const [to] = useState(Date.now);
	const [choice, setChoice] = useState<Choice>("all");
	const counts = useListAuditRecords({ ...filters, to }).data;
	const integrity = useGetAuditIntegrity().data;
	const gap =
		integrity?.outcome === "mismatch" &&
		integrity.problems.some((p) => p.kind === "missing");
	const every = counts?.period_records;
	const matching = counts?.total;

	function start(event: React.FormEvent) {
		event.preventDefault();
		startDownload(exportUrl(choice, filters, to), (error) =>
			toastFailure(
				error,
				<TextWithPaths text={copy.errors.submit(text.failed, error.message)} />,
				{ duration: TOAST_MS },
			),
		);
		onDone();
	}

	return (
		<>
			<DialogHeader>
				<DialogTitle className="text-2xl">{text.title}</DialogTitle>
				<DialogDescription>
					{filters.from === undefined
						? text.bodyAll(formatDate(to))
						: text.body(periodStart(filters.from, to), formatDate(to))}
				</DialogDescription>
			</DialogHeader>
			<form onSubmit={start} className="flex flex-col gap-6">
				<RadioGroup
					aria-label={text.choice}
					value={choice}
					onValueChange={(value) => setChoice(value as Choice)}
				>
					<OptionRow
						id="export-all"
						value="all"
						title={text.every}
						hint={
							<>
								{every !== undefined && `${text.records(every)} `}
								{text.everyBody}
								{gap && (
									<span className="block text-warning">{text.missing}</span>
								)}
							</>
						}
					/>
					<OptionRow
						id="export-jsonl"
						value="jsonl"
						title={text.filteredJsonl}
						hint={
							<>
								{matching !== undefined && (
									<span className="block">{text.records(matching)}</span>
								)}
								{text.gaps}
							</>
						}
					/>
					<OptionRow
						id="export-csv"
						value="csv"
						title={text.filteredCsv}
						hint={
							<>
								{matching !== undefined && (
									<span className="block">{text.spreadsheet(matching)}</span>
								)}
								{text.unchecked}
							</>
						}
					/>
				</RadioGroup>
				<p className="text-muted-foreground">{text.sensitive}</p>
				<DialogFooter>
					<Button type="button" variant="outline" onClick={onDone}>
						{text.cancel}
					</Button>
					<Button type="submit">{text.confirm}</Button>
				</DialogFooter>
			</form>
		</>
	);
}

export function ExportButton({ filters }: { filters: ExportFilters }) {
	const [open, setOpen] = useState(false);
	return (
		<Dialog open={open} onOpenChange={setOpen}>
			<DialogTrigger asChild>
				<Button variant="outline">
					<Download aria-hidden />
					{text.open}
				</Button>
			</DialogTrigger>
			<DialogContent
				showCloseButton={false}
				className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-140"
			>
				<ExportForm filters={filters} onDone={() => setOpen(false)} />
			</DialogContent>
		</Dialog>
	);
}
