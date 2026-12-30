import { CircleX } from "lucide-react";
import type { ReactNode } from "react";
import { type ExternalToast, toast } from "sonner";
import { ApiError } from "@/api/fetcher";
import { refusalCopy } from "@/copy.refusals";

// The server's text is three sentences long.
const TOAST_MS = 8_000;

/** The server did not start the action because it could not record it. */
export function isAuditRefusal(error: unknown): boolean {
	return error instanceof ApiError && error.code === "audit_unavailable";
}

function refusal(error: unknown) {
	if (!isAuditRefusal(error)) return undefined;
	const { action, message } = error as ApiError;
	const titles: Partial<Record<string, string>> = refusalCopy.titles;
	return { title: titles[action ?? ""] ?? refusalCopy.unknown, message };
}

/** What a failed action says: the server's own words when the audit log refused it, else `fallback`. */
export function failure(error: unknown, fallback: ReactNode): ReactNode {
	const refused = refusal(error);
	if (!refused) return fallback;
	return (
		<span className="flex gap-2">
			<CircleX
				aria-hidden
				className="mt-px size-4 shrink-0 text-destructive [[data-slot=alert]:has(>svg)_&]:hidden"
			/>
			<span>
				<span className="block font-semibold text-destructive">
					{refused.title}
				</span>
				<span className="block text-foreground">{refused.message}</span>
			</span>
		</span>
	);
}

/** `failure` for an error that is shown in a toast. */
export function toastFailure(
	error: unknown,
	fallback: ReactNode,
	options?: ExternalToast,
) {
	const refused = refusal(error);
	if (refused) {
		toast.error(refused.title, {
			...options,
			description: refused.message,
			duration: TOAST_MS,
		});
	} else if (options) {
		toast.error(fallback, options);
	} else {
		toast.error(fallback);
	}
}
