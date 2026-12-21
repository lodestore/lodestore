import type { ReactNode } from "react";
import { Label } from "@/components/ui/label";
import { RadioGroupItem } from "@/components/ui/radio-group";
import { cn } from "@/lib/utils";

export function OptionRow({
	id,
	value,
	title,
	hint,
	disabled,
}: {
	id: string;
	value: string;
	title: ReactNode;
	hint?: ReactNode;
	disabled?: boolean;
}) {
	return (
		<Label
			htmlFor={id}
			className={cn(
				"grid grid-cols-[1rem_minmax(0,1fr)] items-start gap-x-4 rounded-lg border px-4 py-2 leading-normal font-normal has-[:focus-visible]:ring-2 has-[:focus-visible]:ring-ring",
				disabled
					? "cursor-not-allowed text-muted-foreground"
					: "cursor-pointer has-[[data-state=checked]]:border-primary-strong has-[[data-state=checked]]:bg-primary-subtle",
			)}
		>
			<RadioGroupItem
				value={value}
				id={id}
				disabled={disabled}
				className="mt-1"
			/>
			<span className="flex min-w-0 flex-col">
				<span className="font-semibold wrap-anywhere">{title}</span>
				{hint !== undefined && (
					<span
						className={cn(
							"wrap-anywhere",
							!disabled && "text-muted-foreground",
						)}
					>
						{hint}
					</span>
				)}
			</span>
		</Label>
	);
}
