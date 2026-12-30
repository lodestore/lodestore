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
import { ChangeRoleDialog } from "@/components/settings/users/change-role-dialog";
import { InviteUserDialog } from "@/components/settings/users/invite-user-dialog";
import {
	type ConfirmKind,
	forbidden,
	UserActionDialog,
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
import { toastFailure } from "@/lib/failure";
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

type Opened = {
	kind: ConfirmKind | "role";
	user: UserItem;
	open: boolean;
	/** A new number for each opening, so a dialog starts with no earlier answer. */
	n: number;
};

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
	const [opened, setOpened] = useState<Opened>();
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
					toastFailure(
						error,
						copy.errors.submit(text.newLinkAction, error.message),
					),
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
						toastFailure(
							error,
							copy.errors.submit(text.enableAction, error.message),
						),
				},
			);
		} else {
			setOpened((last) => ({
				kind: action,
				user,
				open: true,
				n: (last?.n ?? 0) + 1,
			}));
		}
	}

	const admins = (users.data ?? []).filter(
		(user) => user.role === "admin" && user.state === "active",
	);
	const soleAdmin =
		opened !== undefined &&
		admins.length === 1 &&
		admins[0].id === opened.user.id;

	function close(removed?: boolean) {
		// A row that is going away cannot take the focus back: the title does.
		if (removed) origin.current = undefined;
		setOpened((last) => last && { ...last, open: false });
	}
	const focusActions = () =>
		focusOn(`[data-user-actions="${CSS.escape(origin.current ?? "")}"]`);
	function restoreFocus(event: Event) {
		event.preventDefault();
		// The link dialog that follows holds the focus itself.
		if (!shown) focusActions();
	}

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
			{opened?.kind === "role" && (
				<ChangeRoleDialog
					key={opened.n}
					open={opened.open}
					user={opened.user}
					soleAdmin={soleAdmin}
					onClose={() => close()}
					onCloseAutoFocus={restoreFocus}
				/>
			)}
			{opened && opened.kind !== "role" && (
				<UserActionDialog
					key={opened.n}
					open={opened.open}
					kind={opened.kind}
					user={opened.user}
					soleAdmin={soleAdmin}
					onClose={close}
					onLink={setShown}
					onCloseAutoFocus={restoreFocus}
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
