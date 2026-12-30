import { Ban, Copy, KeyRound, RotateCcw } from "lucide-react";
import { useState } from "react";
import { useChangeRole } from "@/api/gen/endpoints";
import type { UserItem, UserRole } from "@/api/gen/model";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
	Dialog,
	DialogContent,
	DialogDescription,
	DialogFooter,
	DialogHeader,
	DialogTitle,
} from "@/components/ui/dialog";
import { Spinner } from "@/components/ui/spinner";
import { copy } from "@/copy";
import { failure } from "@/lib/failure";
import { RoleOptions } from "./role-options";
import {
	Consequences,
	forbidden,
	LastAdminAlert,
	useRefreshUsers,
} from "./user-action-dialogs";

const text = copy.users.roleDialog;
const RANK: Record<UserRole, number> = { viewer: 0, operator: 1, admin: 2 };

export function ChangeRoleDialog({
	open,
	user,
	soleAdmin,
	onClose,
	onCloseAutoFocus,
}: {
	open: boolean;
	user: UserItem;
	soleAdmin: boolean;
	onClose: () => void;
	onCloseAutoFocus: (event: Event) => void;
}) {
	const refresh = useRefreshUsers();
	// The changed role can be the reader's own, so the session is read again.
	const change = useChangeRole({
		mutation: {
			onSettled: (_, error) => void refresh(!error || forbidden(error)),
		},
	});
	const [role, setRole] = useState<UserRole | "">(user.role ?? "");
	const changed = role !== "" && role !== user.role;
	// A role this version does not know may be losing anything.
	const lower = role !== "" && RANK[role] < RANK[user.role ?? "admin"];
	const aRole = role === "" ? "" : text.a[role];
	const blocked = soleAdmin || change.error?.code === "last_admin";

	function submit(event: React.FormEvent) {
		event.preventDefault();
		if (!changed || change.isPending) return;
		change.mutate({ id: user.id, data: { role } }, { onSuccess: onClose });
	}

	return (
		<Dialog
			open={open}
			onOpenChange={(next) => {
				if (!next && !change.isPending) onClose();
			}}
		>
			<DialogContent
				{...(blocked ? { "aria-describedby": undefined } : {})}
				onCloseAutoFocus={onCloseAutoFocus}
				className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-140"
			>
				<form onSubmit={submit} className="flex min-w-0 flex-col gap-6">
					<DialogHeader>
						<DialogTitle className="text-2xl wrap-anywhere">
							{text.title(user.username)}
						</DialogTitle>
						{!blocked && <DialogDescription>{text.body}</DialogDescription>}
					</DialogHeader>
					{blocked ? (
						<LastAdminAlert />
					) : (
						<>
							<RoleOptions
								aria-label={text.role}
								value={role}
								onChange={setRole}
							/>
							<Consequences
								items={[
									lower &&
										user.api_tokens > 0 && [
											KeyRound,
											text.tokens(user.api_tokens, aRole),
										],
									lower && [RotateCcw, text.running],
									lower && [Ban, text.restores(aRole)],
									changed && user.link_expires_at != null && [Copy, text.link],
								]}
							/>
						</>
					)}
					{change.isError && !blocked && (
						<Alert variant="destructive" role="alert">
							<AlertDescription>
								{failure(
									change.error,
									copy.errors.submit(text.action, change.error.message),
								)}
							</AlertDescription>
						</Alert>
					)}
					<DialogFooter>
						{blocked ? (
							<Button type="button" variant="outline" onClick={onClose}>
								{copy.users.lastAdmin.close}
							</Button>
						) : (
							<>
								<Button
									type="button"
									variant="outline"
									disabled={change.isPending}
									onClick={onClose}
								>
									{copy.users.cancel}
								</Button>
								<Button type="submit" disabled={!changed || change.isPending}>
									{change.isPending && <Spinner />}
									{text.submit(role === "" ? undefined : copy.user.roles[role])}
								</Button>
							</>
						)}
					</DialogFooter>
				</form>
			</DialogContent>
		</Dialog>
	);
}
