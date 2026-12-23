import { Check, CircleX } from "lucide-react";
import type { ReactNode } from "react";
import { copy } from "@/copy";
import { formatMoment } from "@/lib/format";
import type { Range } from "@/lib/pitr";
import { cn } from "@/lib/utils";

const text = copy.restore.pitr.range;

function label(range: Range) {
	const to =
		range.to === undefined || (range.kind === "ok" && range.live)
			? text.now
			: formatMoment(range.to);
	return (range.kind === "ok" ? text.span : text.gap)(
		formatMoment(range.from),
		to,
	);
}

/** What can be restored, newest first; the highlight follows the fields above. */
export function RecoveryRanges({
	ranges,
	selected,
	detail,
}: {
	ranges: Range[];
	selected?: Range;
	detail?: ReactNode;
}) {
	return (
		<ul className="flex flex-col divide-y">
			{ranges.map((range) => {
				const on =
					selected?.kind === range.kind && selected.from === range.from;
				const gap = range.kind === "gap";
				const Icon = gap ? CircleX : Check;
				return (
					<li
						key={`${range.kind}-${range.from}`}
						aria-current={on || undefined}
						className={cn(
							"grid grid-cols-[1rem_minmax(0,1fr)] gap-x-4 py-4 text-sm first:pt-0 last:pb-0",
							on &&
								"-mx-4 rounded-lg border-transparent px-4 first:pt-4 last:pb-4",
							on && (gap ? "bg-destructive/10" : "bg-primary-subtle"),
						)}
					>
						<Icon
							aria-hidden
							className={cn(
								"mt-1 size-4",
								gap ? "text-destructive" : "text-success",
							)}
						/>
						<div className="flex min-w-0 flex-col">
							<span
								className={cn(
									"font-semibold tabular-nums",
									gap && "text-destructive",
								)}
							>
								{label(range)}
							</span>
							<div aria-live="polite" className="wrap-anywhere">
								{on && detail}
							</div>
						</div>
					</li>
				);
			})}
		</ul>
	);
}
