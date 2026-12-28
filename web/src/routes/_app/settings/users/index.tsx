import { useQueryClient } from "@tanstack/react-query";
import { createFileRoute } from "@tanstack/react-router";
import { UserPlus } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { toast } from "sonner";
import type { ApiError } from "@/api/fetcher";
import {
	useEnableUser,
	useListUsers,
	useRenewInvite,
	useResetPassword,
} from "@/api/gen/endpoints";
import type { UserItem } from "@/api/gen/model";
import { ScopeGate } from "@/components/no-access";
import { SettingsNav } from "@/components/settings/settings-nav";
import { InviteUserDialog } from "@/components/settings/users/invite-user-dialog";
import {
	forbidden,
	useRefreshUsers,
} from "@/components/settings/users/user-action-dialogs";
import {
	type ShownLink,
	UserLinkDialog,
} from "@/components/settings/users/user-link-view";
import {
	type UserAction,
	UsersTable,
} from "@/components/settings/users/users-table";
import { Button } from "@/components/ui/button";
import { copy } from "@/copy";
import { sessionQuery, useCan, useSession } from "@/lib/session";

const text = copy.users;

export const Route = createFileRoute("/_app/settings/users/")({
	validateSearch: (search: Record<string, unknown>): { invite?: true } => ({
		invite: [true, 1, "1", "true"].includes(search.invite as never)
			? true
			: undefined,
	}),
	component: UsersPage,
});

function focusOn(selector: string) {
	const target =
		document.querySelector<HTMLElement>(selector) ??
		document.querySelector<HTMLElement>("[data-page-title]");
	target?.focus();
}

function Users({
	inviting,
	onInvitingChange,
	onFocusInvite,
}: {
	inviting: boolean;
	onInvitingChange: (open: boolean) => void;
	onFocusInvite: () => void;
}) {
	const queryClient = useQueryClient();
	const users = useListUsers();
	const me = useSession()?.username;
	const can = useCan();
	const refresh = useRefreshUsers();
	const [shown, setShown] = useState<ShownLink>();
	const origin = useRef<string>(undefined);

	const stale = forbidden(users.error);
	useEffect(() => {
		if (stale) {
			void queryClient.invalidateQueries({ queryKey: sessionQuery.queryKey });
		}
	}, [stale, queryClient]);

	const mutation = {
		gcTime: 0,
		onSettled: (_: unknown, error: ApiError | null) =>
			void refresh(forbidden(error)),
	};
	const enable = useEnableUser({ mutation });
	const invite = useRenewInvite({ mutation });
	const reset = useResetPassword({ mutation });

	function newLink(user: UserItem) {
		// Each new link ends the one before it: only one request at a time.
		if (invite.isPending || reset.isPending) return;
		const request = user.state === "invited" ? invite : reset;
		request.mutate(
			{ id: user.id },
			{
				onSuccess: (link) => {
					setShown({ username: user.username, link });
					request.reset();
				},
				onError: (error) =>
					toast.error(copy.errors.submit(text.newLinkAction, error.message)),
			},
		);
	}

	function act(action: UserAction, user: UserItem) {
		origin.current = user.id;
		if (action === "newLink") {
			newLink(user);
		} else if (action === "enable") {
			enable.mutate(
				{ id: user.id },
				{
					onSuccess: () => toast.success(text.enabled(user.username)),
					onError: (error) =>
						toast.error(copy.errors.submit(text.enableAction, error.message)),
				},
			);
		}
	}

	const focusActions = () =>
		focusOn(`[data-user-actions="${CSS.escape(origin.current ?? "")}"]`);

	return (
		<>
			<UsersTable
				users={users.data}
				me={me}
				isError={users.isError}
				onRetry={() => users.refetch()}
				onAction={can("users:write") ? act : undefined}
			/>
			{can("users:write") && (
				<InviteUserDialog
					open={inviting}
					onOpenChange={onInvitingChange}
					onFocusRow={(id) => focusOn(`[data-user-row="${CSS.escape(id)}"]`)}
					onFocusTrigger={onFocusInvite}
				/>
			)}
			<UserLinkDialog
				shown={shown}
				onClose={() => setShown(undefined)}
				onCloseAutoFocus={(event) => {
					event.preventDefault();
					focusActions();
				}}
			/>
		</>
	);
}

function UsersPage() {
	const { invite } = Route.useSearch();
	const navigate = Route.useNavigate();
	const [inviting, setInviting] = useState(invite === true);
	const inviteButton = useRef<HTMLButtonElement>(null);
	const can = useCan();

	useEffect(() => {
		if (!invite) return;
		setInviting(true);
		void navigate({ search: {}, replace: true });
	}, [invite, navigate]);

	return (
		<div className="flex flex-col gap-6 pb-8">
			<header className="flex flex-col gap-2">
				<div className="flex flex-wrap items-center justify-between gap-4">
					<h1 data-page-title tabIndex={-1} className="text-2xl font-semibold">
						{text.title}
					</h1>
					{can("users:write") && (
						<Button
							ref={inviteButton}
							className="w-full sm:w-auto"
							onClick={() => setInviting(true)}
						>
							<UserPlus aria-hidden />
							{text.invite}
						</Button>
					)}
				</div>
				<p className="text-sm text-muted-foreground">{text.lead}</p>
			</header>

			<SettingsNav />

			<ScopeGate scope="users:read">
				<Users
					inviting={inviting}
					onInvitingChange={setInviting}
					onFocusInvite={() => inviteButton.current?.focus()}
				/>
			</ScopeGate>
		</div>
	);
}
