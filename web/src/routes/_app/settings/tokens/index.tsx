import { createFileRoute } from "@tanstack/react-router";
import { useEffect, useRef, useState } from "react";
import { useListTokens } from "@/api/gen/endpoints";
import type { ApiTokenItem } from "@/api/gen/model";
import { CreateTokenDialog } from "@/components/settings/create-token-dialog";
import { RevokeTokenDialog } from "@/components/settings/revoke-token-dialog";
import { SettingsNav } from "@/components/settings/settings-nav";
import { TokensTable } from "@/components/settings/tokens-table";
import { Button } from "@/components/ui/button";
import { copy } from "@/copy";
import { useCan, useSession } from "@/lib/session";

type TokensSearch = {
	create?: true;
	state?: "active" | "revoked";
	owner?: "all";
};

export const Route = createFileRoute("/_app/settings/tokens/")({
	validateSearch: (search: Record<string, unknown>): TokensSearch => ({
		create: [true, 1, "1", "true"].includes(search.create as never)
			? true
			: undefined,
		state: search.state === "revoked" ? "revoked" : undefined,
		owner: search.owner === "all" ? "all" : undefined,
	}),
	component: TokensPage,
});

function focusRow(id: string) {
	const row = document.querySelector<HTMLElement>(
		`[data-token-row="${CSS.escape(id)}"]`,
	);
	(row ?? document.querySelector<HTMLElement>("[data-page-title]"))?.focus();
}

function restoreFocus(event: Event, id: string | undefined) {
	event.preventDefault();
	const target =
		id === undefined
			? null
			: document.querySelector<HTMLElement>(
					`[data-token-actions="${CSS.escape(id)}"]`,
				);
	(target ?? document.querySelector<HTMLElement>("[data-page-title]"))?.focus();
}

function TokensPage() {
	const { create, state, owner } = Route.useSearch();
	const navigate = Route.useNavigate();
	const [creating, setCreating] = useState(create === true);
	const [revoking, setRevoking] = useState<ApiTokenItem>();
	const origin = useRef<string>(undefined);
	const createButton = useRef<HTMLButtonElement>(null);
	const filter = state ?? "active";
	const session = useSession();
	const seesAll = useCan()("users:read");
	const all = seesAll && owner === "all";
	const tokens = useListTokens({
		state: filter,
		owner: all ? "all" : undefined,
	});

	useEffect(() => {
		if (!create) return;
		setCreating(true);
		void navigate({
			search: (prev) => ({ ...prev, create: undefined }),
			replace: true,
		});
	}, [create, navigate]);

	return (
		<div className="flex flex-col gap-6 pb-8">
			<header className="flex flex-col gap-2">
				<div className="flex items-center justify-between gap-4">
					<h1 data-page-title className="text-2xl font-semibold">
						{copy.tokens.title}
					</h1>
					<Button ref={createButton} onClick={() => setCreating(true)}>
						{copy.tokens.create}
					</Button>
				</div>
				<p className="text-sm text-muted-foreground">
					{copy.tokens.lead} {session && copy.tokens.roleLead[session.role]}
				</p>
			</header>

			<SettingsNav />

			<TokensTable
				tokens={tokens.data}
				filter={filter}
				all={all}
				onAllChange={
					seesAll
						? (next) =>
								void navigate({
									search: (prev) => ({
										...prev,
										owner: next ? "all" : undefined,
									}),
									replace: true,
								})
						: undefined
				}
				isError={tokens.isError}
				onFilterChange={(next) =>
					void navigate({
						search: (prev) => ({
							...prev,
							state: next === "revoked" ? "revoked" : undefined,
						}),
						replace: true,
					})
				}
				onRetry={() => tokens.refetch()}
				onCreate={() => setCreating(true)}
				onRevoke={(token) => {
					origin.current = token.id;
					setRevoking(token);
				}}
			/>

			<CreateTokenDialog
				open={creating}
				onOpenChange={setCreating}
				onFocusRow={focusRow}
				onFocusTrigger={() => createButton.current?.focus()}
			/>
			<RevokeTokenDialog
				token={revoking}
				onClose={(revoked) => {
					if (revoked) origin.current = undefined;
					setRevoking(undefined);
				}}
				onCloseAutoFocus={(event) => restoreFocus(event, origin.current)}
			/>
		</div>
	);
}
