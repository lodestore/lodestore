import type { UserLink } from "@/api/gen/model";
import { SecretView } from "@/components/settings/secret-view";
import {
	Dialog,
	DialogContent,
	DialogDescription,
} from "@/components/ui/dialog";
import { copy } from "@/copy";
import { formatMoment } from "@/lib/format";

const text = copy.users.link;

export type ShownLink = { username: string; link: UserLink };

/** A link that is shown once leaves only by its own button. */
export const holdOpen = {
	showCloseButton: false,
	onEscapeKeyDown: (event: Event) => event.preventDefault(),
	onInteractOutside: (event: Event) => event.preventDefault(),
};

export function UserLinkView({
	username,
	link,
	onDone,
}: ShownLink & { onDone: () => void }) {
	return (
		<SecretView
			title={text.title(username)}
			warning={text.warning}
			value={link.url}
			copyLabel={text.copy}
			doneLabel={text.done}
			onDone={onDone}
		>
			<DialogDescription>
				{text.expiry(formatMoment(link.expires_at))}
			</DialogDescription>
		</SecretView>
	);
}

export function UserLinkDialog({
	shown,
	onClose,
	onCloseAutoFocus,
}: {
	shown?: ShownLink;
	onClose: () => void;
	onCloseAutoFocus?: (event: Event) => void;
}) {
	return (
		<Dialog open={shown !== undefined}>
			<DialogContent
				{...holdOpen}
				onCloseAutoFocus={onCloseAutoFocus}
				className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-140"
			>
				{shown && <UserLinkView {...shown} onDone={onClose} />}
			</DialogContent>
		</Dialog>
	);
}
