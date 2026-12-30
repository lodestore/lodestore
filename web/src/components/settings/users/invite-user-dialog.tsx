import { useIsMutating } from "@tanstack/react-query";
import { useId, useState } from "react";
import { getCreateUserMutationKey, useCreateUser } from "@/api/gen/endpoints";
import { UserRole } from "@/api/gen/model";
import { RowField } from "@/components/policies/form-field";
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
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Spinner } from "@/components/ui/spinner";
import { copy } from "@/copy";
import { failure } from "@/lib/failure";
import { RoleOptions } from "./role-options";
import { forbidden, useRefreshUsers } from "./user-action-dialogs";
import { holdOpen, UserLinkView } from "./user-link-view";

const text = copy.users.inviteDialog;
const NAME_MAX = 64;

function InviteBody({
	onDone,
	onCreated,
}: {
	onDone: () => void;
	onCreated: (id: string) => void;
}) {
	const id = useId();
	const refresh = useRefreshUsers();
	const create = useCreateUser({
		mutation: {
			gcTime: 0,
			onSettled: (_, error) => void refresh(forbidden(error)),
		},
	});
	const [name, setName] = useState("");
	const [role, setRole] = useState<UserRole>(UserRole.viewer);
	const [submitted, setSubmitted] = useState(false);

	if (create.data) {
		return (
			<UserLinkView
				username={create.data.user.username}
				link={create.data.link}
				onDone={onDone}
			/>
		);
	}

	const refused =
		create.error?.code === "username_taken" || create.error?.status === 422;
	const nameError =
		submitted && name.trim() === ""
			? text.usernameMissing
			: refused
				? create.error?.message
				: undefined;

	function submit(event: React.FormEvent) {
		event.preventDefault();
		setSubmitted(true);
		if (name.trim() === "" || create.isPending) return;
		create.mutate(
			{ data: { username: name.trim(), role } },
			{ onSuccess: ({ user }) => onCreated(user.id) },
		);
	}

	return (
		<form onSubmit={submit} noValidate className="flex min-w-0 flex-col gap-6">
			<DialogHeader>
				<DialogTitle className="text-2xl">{text.title}</DialogTitle>
				<DialogDescription>{text.body}</DialogDescription>
			</DialogHeader>
			<RowField
				label={text.username}
				helper={text.usernameHint}
				error={nameError}
			>
				{(field) => (
					<Input
						{...field}
						value={name}
						maxLength={NAME_MAX}
						autoComplete="off"
						autoCapitalize="none"
						spellCheck={false}
						className="h-10"
						onChange={(event) => {
							setName(event.target.value);
							if (create.isError) create.reset();
						}}
					/>
				)}
			</RowField>
			<div className="flex flex-col gap-2">
				<Label id={`${id}-role`}>{text.role}</Label>
				<RoleOptions
					aria-labelledby={`${id}-role`}
					value={role}
					onChange={setRole}
				/>
			</div>
			{create.isError && !refused && (
				<Alert variant="destructive" role="alert">
					<AlertDescription>
						{failure(
							create.error,
							copy.errors.submit(text.action, create.error.message),
						)}
					</AlertDescription>
				</Alert>
			)}
			<DialogFooter>
				<Button
					type="button"
					variant="outline"
					disabled={create.isPending}
					onClick={onDone}
				>
					{text.cancel}
				</Button>
				<Button type="submit" disabled={create.isPending}>
					{create.isPending && <Spinner />}
					{text.submit}
				</Button>
			</DialogFooter>
		</form>
	);
}

export function InviteUserDialog({
	open,
	onOpenChange,
	onFocusRow,
	onFocusTrigger,
}: {
	open: boolean;
	onOpenChange: (open: boolean) => void;
	onFocusRow: (id: string) => void;
	onFocusTrigger: () => void;
}) {
	const [created, setCreated] = useState<string>();
	const busy = useIsMutating({ mutationKey: getCreateUserMutationKey() }) > 0;
	return (
		<Dialog
			open={open}
			onOpenChange={(next) => (next || !busy) && onOpenChange(next)}
		>
			<DialogContent
				{...(created === undefined ? {} : holdOpen)}
				className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-140"
				onCloseAutoFocus={(event) => {
					event.preventDefault();
					if (created === undefined) onFocusTrigger();
					else onFocusRow(created);
					setCreated(undefined);
				}}
			>
				<InviteBody onDone={() => onOpenChange(false)} onCreated={setCreated} />
			</DialogContent>
		</Dialog>
	);
}
