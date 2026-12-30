import { useQueryClient } from "@tanstack/react-query";
import {
	Ban,
	Check,
	Copy,
	KeyRound,
	Lock,
	type LucideIcon,
	TriangleAlert,
} from "lucide-react";
import { Fragment, type ReactNode } from "react";
import { ApiError } from "@/api/fetcher";
import {
	getListUsersQueryKey,
	useDeleteUser,
	useDisableUser,
	useListTokens,
	useResetPassword,
} from "@/api/gen/endpoints";
import type { UserItem } from "@/api/gen/model";
import { formatRelative } from "@/components/relative-time";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import {
	AlertDialog,
	AlertDialogAction,
	AlertDialogCancel,
	AlertDialogContent,
	AlertDialogDescription,
	AlertDialogFooter,
	AlertDialogHeader,
	AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Spinner } from "@/components/ui/spinner";
import { copy } from "@/copy";
import { failure } from "@/lib/failure";
import { holds, sessionQuery } from "@/lib/session";
import type { ShownLink } from "./user-link-view";

const text = copy.users;
const NAMED_TOKENS = 3;

export const forbidden = (error: unknown) =>
	error instanceof ApiError && error.code === "forbidden";

/**
 * Reloads the list after a change. With `reread` the session is read first, so a
 * user who just lost the list does not ask for it again.
 */
export function useRefreshUsers() {
	const queryClient = useQueryClient();
	return async (reread: boolean) => {
		if (reread) {
			await queryClient.invalidateQueries({ queryKey: sessionQuery.queryKey });
			const session = queryClient.getQueryData(sessionQuery.queryKey);
			if (!holds(session, "users:read")) return;
		}
		await queryClient.invalidateQueries({ queryKey: getListUsersQueryKey() });
	};
}

export type Consequence = [icon: LucideIcon, line: ReactNode];

export function Consequences({ items }: { items: (Consequence | false)[] }) {
	const shown = items.filter((item) => item !== false);
	if (shown.length === 0) return null;
	return (
		<ul className="flex flex-col divide-y text-sm">
			{shown.map(([Icon, line], index) => (
				<li key={index} className="flex items-start gap-2 py-2">
					<Icon aria-hidden className="mt-1 size-4 shrink-0" />
					<span className="min-w-0 wrap-anywhere">{line}</span>
				</li>
			))}
		</ul>
	);
}

export function LastAdminAlert() {
	return (
		<Alert role="alert">
			<TriangleAlert aria-hidden className="text-warning" />
			<AlertTitle>{text.lastAdmin.title}</AlertTitle>
			<AlertDescription>{text.lastAdmin.body}</AlertDescription>
		</Alert>
	);
}

export type ConfirmKind = "reset" | "disable" | "delete" | "cancelInvite";

export function UserActionDialog({
	open,
	kind,
	user,
	soleAdmin,
	onClose,
	onLink,
	onCloseAutoFocus,
}: {
	open: boolean;
	kind: ConfirmKind;
	user: UserItem;
	soleAdmin: boolean;
	/** `removed` when the row of the user is going away. */
	onClose: (removed?: boolean) => void;
	onLink: (shown: ShownLink) => void;
	onCloseAutoFocus: (event: Event) => void;
}) {
	const refresh = useRefreshUsers();
	const mutation = {
		gcTime: 0,
		onSettled: (_: unknown, error: ApiError | null) =>
			void refresh(forbidden(error)),
	};
	const reset = useResetPassword({ mutation });
	const disable = useDisableUser({ mutation });
	const remove = useDeleteUser({ mutation });
	const run = kind === "reset" ? reset : kind === "disable" ? disable : remove;
	const tokens = useListTokens(
		{ state: "active", owner: "all" },
		{ query: { enabled: kind === "delete" && user.api_tokens > 0 } },
	);
	const now = new Date();
	const owned = tokens.data?.filter(
		(token) =>
			token.owner?.id === user.id &&
			(token.expires_at == null || token.expires_at > now.getTime()),
	);
	const count = owned?.length ?? user.api_tokens;
	const blocked = soleAdmin || run.error?.code === "last_admin";

	const view = {
		reset: {
			...text.resetDialog,
			body: undefined,
			items: [
				[Lock, text.resetDialog.signedOut],
				[Copy, text.resetDialog.link],
				user.api_tokens > 0 && [
					KeyRound,
					text.resetDialog.tokens(user.api_tokens),
				],
				[TriangleAlert, text.resetDialog.stays],
			] as (Consequence | false)[],
		},
		disable: {
			...text.disableDialog,
			items: [
				[Lock, text.disableDialog.signedOut],
				user.api_tokens > 0 && [
					KeyRound,
					text.disableDialog.tokens(user.api_tokens),
				],
				[Ban, text.restoresCancelled],
			] as (Consequence | false)[],
		},
		delete: {
			...text.deleteDialog,
			items: [
				count > 0 && [
					KeyRound,
					<>
						{text.deleteDialog.tokens(count)}
						{owned && ": "}
						{owned?.slice(0, NAMED_TOKENS).map((token, index) => (
							<Fragment key={token.id}>
								{index > 0 && ", "}
								<span className="font-mono">{token.name}</span>
							</Fragment>
						))}
						{owned &&
							owned.length > NAMED_TOKENS &&
							` ${text.deleteDialog.more(owned.length - NAMED_TOKENS)}`}
						{owned?.length === 1 &&
							`, ${
								owned[0].last_used_at == null
									? text.deleteDialog.neverUsed
									: text.deleteDialog.lastUsed(
											formatRelative(new Date(owned[0].last_used_at), now),
										)
							}`}
					</>,
				],
				[Check, text.deleteDialog.stays],
				[Ban, text.restoresCancelled],
			] as (Consequence | false)[],
		},
		cancelInvite: {
			...text.cancelDialog,
			items: [
				[Lock, text.cancelDialog.link],
				[Check, text.cancelDialog.name],
			] as (Consequence | false)[],
		},
	}[kind];

	function confirm() {
		const request = { id: user.id };
		if (kind === "reset") {
			reset.mutate(request, {
				onSuccess: (link) => {
					onLink({ username: user.username, link });
					// Drops the link from the request cache.
					reset.reset();
					onClose();
				},
			});
		} else {
			(kind === "disable" ? disable : remove).mutate(request, {
				onSuccess: () => onClose(kind !== "disable"),
			});
		}
	}

	const destructive = kind === "delete" || kind === "cancelInvite";
	const body = blocked ? undefined : view.body;

	return (
		<AlertDialog
			open={open}
			onOpenChange={(next) => {
				if (!next && !run.isPending) onClose();
			}}
		>
			<AlertDialogContent
				{...(body === undefined ? { "aria-describedby": undefined } : {})}
				onCloseAutoFocus={onCloseAutoFocus}
			>
				<AlertDialogHeader>
					<AlertDialogTitle className="wrap-anywhere">
						{view.title(user.username)}
					</AlertDialogTitle>
					{body !== undefined && (
						<AlertDialogDescription>{body}</AlertDialogDescription>
					)}
				</AlertDialogHeader>
				{blocked ? <LastAdminAlert /> : <Consequences items={view.items} />}
				{run.isError && !blocked && (
					<Alert variant="destructive" role="alert">
						<AlertDescription>
							{failure(
								run.error,
								copy.errors.submit(view.action, run.error.message),
							)}
						</AlertDescription>
					</Alert>
				)}
				<AlertDialogFooter>
					{blocked ? (
						<AlertDialogCancel>{text.lastAdmin.close}</AlertDialogCancel>
					) : (
						<>
							<AlertDialogCancel disabled={run.isPending}>
								{kind === "cancelInvite" ? text.cancelDialog.keep : text.cancel}
							</AlertDialogCancel>
							<AlertDialogAction
								variant={destructive ? "destructive" : "default"}
								disabled={run.isPending}
								onClick={(event) => {
									event.preventDefault();
									confirm();
								}}
							>
								{run.isPending && <Spinner />}
								{view.confirm}
							</AlertDialogAction>
						</>
					)}
				</AlertDialogFooter>
			</AlertDialogContent>
		</AlertDialog>
	);
}
