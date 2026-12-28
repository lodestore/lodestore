import { createFileRoute } from "@tanstack/react-router";
import { ScopeGate } from "@/components/no-access";
import {
	ChannelForm,
	ChannelPageShell,
} from "@/components/settings/notifications/channel-form";
import { copy } from "@/copy";

export const Route = createFileRoute("/_app/settings/notifications/new")({
	component: NewChannelPage,
});

function NewChannelPage() {
	return (
		<ChannelPageShell
			crumb={copy.notifications.newBreadcrumb}
			title={copy.notifications.newTitle}
		>
			<ScopeGate scope="settings:read">
				<ChannelForm />
			</ScopeGate>
		</ChannelPageShell>
	);
}
