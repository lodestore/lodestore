import { Link } from "@tanstack/react-router";
import type { ReactNode } from "react";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { copy } from "@/copy";
import { type AnyScope, useCan, useSession } from "@/lib/session";

export function NoAccess({ scope }: { scope: AnyScope }) {
	return (
		<Alert>
			<AlertDescription className="flex flex-col items-start gap-4">
				{copy.noAccess.body(scope)}
				<Button asChild variant="outline" size="sm">
					<Link to="/overview" className="no-underline!">
						{copy.noAccess.overview}
					</Link>
				</Button>
			</AlertDescription>
		</Alert>
	);
}

/** Children are not mounted without the scope, so their requests are not sent. */
export function ScopeGate({
	scope,
	children,
}: {
	scope: AnyScope;
	children: ReactNode;
}) {
	const session = useSession();
	const can = useCan();
	if (!session) return null;
	return can(scope) ? children : <NoAccess scope={scope} />;
}
