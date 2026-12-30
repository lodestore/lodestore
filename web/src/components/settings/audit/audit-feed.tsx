import type { AuditItem } from "@/api/gen/model";
import type { FilterKey } from "@/components/settings/audit/audit-filters";
import { AuditRecord, shownAt } from "@/components/settings/audit/audit-record";
import { Skeleton } from "@/components/ui/skeleton";
import { copy } from "@/copy";

const dayName = new Intl.DateTimeFormat("en", {
	month: "long",
	day: "numeric",
});
const dayWithYear = new Intl.DateTimeFormat("en", {
	month: "long",
	day: "numeric",
	year: "numeric",
});

/** `Today, December 28`, by the browser's zone. */
function dayTitle(ms: number) {
	const day = new Date(ms);
	const today = new Date();
	const yesterday = new Date();
	yesterday.setDate(yesterday.getDate() - 1);
	const name = (
		day.getFullYear() === today.getFullYear() ? dayName : dayWithYear
	).format(ms);
	if (day.toDateString() === today.toDateString())
		return `${copy.restore.timeline.today}, ${name}`;
	if (day.toDateString() === yesterday.toDateString())
		return `${copy.restore.timeline.yesterday}, ${name}`;
	return name;
}

/** The records in the order the server gave, under a heading for each day. */
export function AuditFeed({
	items,
	onFilter,
}: {
	items: AuditItem[];
	onFilter: (key: FilterKey, value: string) => void;
}) {
	const days: { key: string; at: number; items: AuditItem[] }[] = [];
	for (const item of items) {
		const at = shownAt(item);
		const key = new Date(at).toDateString();
		const last = days.at(-1);
		if (last?.key === key) last.items.push(item);
		else days.push({ key, at, items: [item] });
	}
	return days.map((day) => (
		<section key={day.items[0].seq} className="flex flex-col gap-2">
			<h2 className="text-base font-semibold">{dayTitle(day.at)}</h2>
			<ul>
				{day.items.map((item) => (
					<AuditRecord key={item.seq} item={item} onFilter={onFilter} />
				))}
			</ul>
		</section>
	));
}

export function AuditSkeleton() {
	return (
		<div role="status" aria-label={copy.audit.loading}>
			{Array.from({ length: 5 }, (_, i) => (
				<div
					key={i}
					data-testid="skeleton-row"
					className="flex gap-4 border-t py-4"
				>
					<Skeleton className="h-5 w-14" />
					<div className="flex flex-1 flex-col gap-2">
						<Skeleton className="h-5 w-full max-w-96" />
						<Skeleton className="h-4 w-40" />
					</div>
					<Skeleton className="size-10" />
				</div>
			))}
		</div>
	);
}
