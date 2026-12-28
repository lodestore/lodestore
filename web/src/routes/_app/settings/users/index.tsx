import { useQueryClient } from "@tanstack/react-query";
import { createFileRoute } from "@tanstack/react-router";
import { useEffect } from "react";
import { useListUsers } from "@/api/gen/endpoints";
import { ScopeGate } from "@/components/no-access";
import { SettingsNav } from "@/components/settings/settings-nav";
import { forbidden } from "@/components/settings/users/user-action-dialogs";
import { UsersTable } from "@/components/settings/users/users-table";
import { copy } from "@/copy";
import { sessionQuery, useCan, useSession } from "@/lib/session";

const text = copy.users;

export const Route = createFileRoute("/_app/settings/users/")({
	component: UsersPage,
});

function Users() {
	const queryClient = useQueryClient();
	const users = useListUsers();
	const me = useSession()?.username;
	const can = useCan();

	const stale = forbidden(users.error);
	useEffect(() => {
		if (stale) {
			void queryClient.invalidateQueries({ queryKey: sessionQuery.queryKey });
		}
	}, [stale, queryClient]);

	return (
		<UsersTable
			users={users.data}
			me={me}
			isError={users.isError}
			onRetry={() => users.refetch()}
			onAction={can("users:write") ? () => {} : undefined}
		/>
	);
}

function UsersPage() {
	return (
		<div className="flex flex-col gap-6 pb-8">
			<header className="flex flex-col gap-2">
				<div className="flex flex-wrap items-center justify-between gap-4">
					<h1 data-page-title tabIndex={-1} className="text-2xl font-semibold">
						{text.title}
					</h1>
				</div>
				<p className="text-sm text-muted-foreground">{text.lead}</p>
			</header>

			<SettingsNav />

			<ScopeGate scope="users:read">
				<Users />
			</ScopeGate>
		</div>
	);
}
