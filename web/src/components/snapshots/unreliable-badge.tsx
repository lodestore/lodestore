import { TriangleAlert } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { copy } from "@/copy";

export function UnreliableBadge() {
	return (
		<Badge
			variant="outline"
			data-status="unreliable"
			className="gap-1 text-warning"
		>
			<TriangleAlert aria-hidden />
			<span>{copy.snapshots.unreliable}</span>
		</Badge>
	);
}
