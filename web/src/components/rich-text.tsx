import type { Seg } from "@/copy.restore";

export function Rich({ parts }: { parts: Seg[] | string }) {
	if (typeof parts === "string") return <>{parts}</>;
	return (
		<>
			{parts.map((part, i) => {
				if (typeof part === "string") return part;
				if ("mono" in part) {
					return (
						<span key={`${i}-${part.mono}`} className="font-mono wrap-anywhere">
							{part.mono}
						</span>
					);
				}
				return (
					<strong key={`${i}-${part.strong}`} className="font-semibold">
						{part.strong}
					</strong>
				);
			})}
		</>
	);
}
