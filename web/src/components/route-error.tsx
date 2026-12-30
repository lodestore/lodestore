import { type ErrorComponentProps, useRouter } from "@tanstack/react-router";
import { ApiError } from "@/api/fetcher";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { copy } from "@/copy";
import { failure } from "@/lib/failure";

export function RouteError({ error }: ErrorComponentProps) {
	const router = useRouter();
	// Entering the public demo signs in, and the audit log can refuse that.
	const message = failure(
		error,
		error instanceof ApiError && error.status === 429
			? copy.login.rateLimited(error.retryAfter ?? 60)
			: copy.errors.page,
	);
	return (
		<div className="flex min-h-svh items-center justify-center p-6">
			<Alert variant="destructive" className="max-w-lg">
				<AlertDescription className="flex items-center justify-between gap-4">
					<div>{message}</div>
					<Button
						type="button"
						variant="secondary"
						size="sm"
						onClick={() => router.invalidate()}
					>
						{copy.errors.retry}
					</Button>
				</AlertDescription>
			</Alert>
		</div>
	);
}
