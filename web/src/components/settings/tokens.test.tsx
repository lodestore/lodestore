import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { HttpResponse, http } from "msw";
import { describe, expect, it } from "vitest";
import type { ApiTokenItem } from "@/api/gen/model";
import {
	auditRefusal,
	NOT_RECORDED,
	renderApp,
	roleScopes,
	useSignedIn,
} from "@/test/app";
import { server } from "@/test/server";

const DAY = 86_400_000;
const SECRET = "lsk_Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MGFiY2RlZg";

function makeToken(
	name: string,
	over: Partial<ApiTokenItem> = {},
): ApiTokenItem {
	return {
		id: `id-${name}`,
		name,
		prefix: "lsk_a1b2c3",
		scopes: ["policies:read"],
		effective_scopes: over.scopes ?? ["policies:read"],
		created_at: Date.now() - DAY,
		created_by: "admin",
		expires_at: Date.now() + 60 * DAY,
		last_used_at: null,
		revoked_at: null,
		...over,
	};
}

/** `others` are listed only with `owner=all`. */
function mockTokens(initial: ApiTokenItem[], others: ApiTokenItem[] = []) {
	let items = initial;
	let foreign = others;
	const calls = {
		revoked: [] as string[],
		created: [] as unknown[],
		owners: [] as (string | null)[],
	};
	server.use(
		http.get("/api/v1/tokens", ({ request }) => {
			const query = new URL(request.url).searchParams;
			const state = query.get("state");
			calls.owners.push(query.get("owner"));
			const listed = query.has("owner") ? [...items, ...foreign] : items;
			return HttpResponse.json(
				listed.filter((t) =>
					state === "revoked" ? t.revoked_at != null : t.revoked_at == null,
				),
			);
		}),
		http.post("/api/v1/tokens", async ({ request }) => {
			const body = (await request.json()) as {
				name: string;
				scopes: ApiTokenItem["scopes"];
			};
			calls.created.push(body);
			const item = makeToken(body.name, { scopes: body.scopes });
			items = [item, ...items];
			return HttpResponse.json({ token: SECRET, item }, { status: 201 });
		}),
		http.post("/api/v1/tokens/:id/revoke", ({ params }) => {
			calls.revoked.push(String(params.id));
			const revoke = (t: ApiTokenItem) =>
				t.id === params.id ? { ...t, revoked_at: Date.now() } : t;
			items = items.map(revoke);
			foreign = foreign.map(revoke);
			return new HttpResponse(null, { status: 204 });
		}),
	);
	return calls;
}

async function openTokens(
	path = "/settings/tokens",
	role?: keyof typeof roleScopes,
) {
	useSignedIn({ role });
	const app = renderApp(path);
	await screen.findByRole("heading", {
		name: "API tokens",
		level: 1,
		hidden: true,
	});
	return app;
}

const createButton = () =>
	screen.getAllByRole("button", { name: "Create token" })[0];

describe("API tokens: create", () => {
	it("create token shows secret once", async () => {
		const calls = mockTokens([]);
		const user = userEvent.setup();
		await openTokens();

		await user.click(createButton());
		const dialog = await screen.findByRole("dialog", {
			name: "Create API token",
		});
		await user.type(within(dialog).getByLabelText("Name"), "ci-gitops");
		await user.click(
			within(dialog).getByRole("checkbox", { name: "policies:read" }),
		);
		await user.click(
			within(dialog).getByRole("checkbox", { name: "policies:write" }),
		);
		await user.click(
			within(dialog).getByRole("button", { name: "Create token" }),
		);

		const secret = await screen.findByRole("dialog", { name: "Token created" });
		expect(calls.created).toEqual([
			{
				name: "ci-gitops",
				scopes: ["policies:read", "policies:write"],
				expires_in_days: 90,
			},
		]);
		expect(
			within(secret).getByText("Copy this token now. It is not shown again."),
		).toBeInTheDocument();
		const sensitive = secret.querySelector("[data-sensitive]");
		expect(sensitive).toHaveTextContent(SECRET);

		const copyButtons = within(secret).getAllByRole("button", {
			name: "Copy token",
		});
		expect(copyButtons).toHaveLength(2);
		await user.click(copyButtons[1]);
		await waitFor(() =>
			expect(
				within(secret)
					.getAllByRole("status")
					.some((el) => el.textContent === "Copied"),
			).toBe(true),
		);

		await userEvent.setup({ pointerEventsCheck: 0 }).click(document.body);
		expect(
			screen.getByRole("dialog", { name: "Token created" }),
		).toBeInTheDocument();

		await user.click(
			within(secret).getByRole("button", { name: "I've copied the token" }),
		);
		await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
		expect(document.body.textContent).not.toContain(SECRET);
		expect(JSON.stringify({ ...localStorage })).not.toContain(SECRET);
		expect(JSON.stringify({ ...sessionStorage })).not.toContain(SECRET);
		expect(window.location.href).not.toContain(SECRET);

		const row = (await screen.findByText("ci-gitops")).closest("tr");
		expect(row).not.toBeNull();
		await waitFor(() => expect(row).toHaveFocus());
	});

	it("create token validates name and scopes", async () => {
		const calls = mockTokens([]);
		const user = userEvent.setup();
		await openTokens();

		await user.click(createButton());
		const dialog = await screen.findByRole("dialog", {
			name: "Create API token",
		});
		await user.click(
			within(dialog).getByRole("button", { name: "Create token" }),
		);
		expect(
			within(dialog).getByText("Enter a name for the token."),
		).toBeInTheDocument();
		expect(
			within(dialog).getByText("Choose at least one permission."),
		).toBeInTheDocument();
		expect(within(dialog).getByLabelText("Name")).toBeInvalid();
		expect(calls.created).toEqual([]);

		await user.type(within(dialog).getByLabelText("Name"), "ci");
		await user.click(
			within(dialog).getByRole("checkbox", { name: "restore:download" }),
		);
		expect(
			within(dialog).queryByText("Enter a name for the token."),
		).toBeNull();
		expect(
			within(dialog).queryByText("Choose at least one permission."),
		).toBeNull();
		expect(
			within(dialog).getByText(
				"For CI that applies policies, choose policies:read and policies:write. Policies with retention also need snapshots:delete, and policies with hooks need hooks:write. For Prometheus, choose metrics:read.",
			),
		).toBeInTheDocument();
		expect(within(dialog).getByText("Deletes data")).toBeInTheDocument();
	});

	it("offers the metrics scope", async () => {
		const user = userEvent.setup();
		mockTokens([]);
		await openTokens();
		expect(
			screen.getByText(
				/A token cannot manage tokens, repositories, notification channels or passwords\./,
			),
		).toBeInTheDocument();
		await user.click(createButton());
		const dialog = await screen.findByRole("dialog", {
			name: "Create API token",
		});
		const names = within(dialog)
			.getAllByRole("checkbox")
			.map((box) => box.getAttribute("id"))
			.filter((id) => id?.includes(":"));
		const scopes = names.map((id) => id?.split("-").pop());
		expect(scopes.indexOf("metrics:read")).toBe(scopes.indexOf("jobs:run") + 1);
		expect(scopes.indexOf("metrics:read")).toBeLessThan(
			scopes.indexOf("snapshots:read"),
		);
		const row = within(dialog)
			.getByRole("checkbox", { name: "metrics:read" })
			.closest("div") as HTMLElement;
		expect(within(row).getByText("For Prometheus")).toBeVisible();
		expect(within(row).queryByText("Deletes data")).toBeNull();
	});

	it("warns on the scopes that write over hosts", async () => {
		const calls = mockTokens([]);
		const user = userEvent.setup();
		await openTokens();
		await user.click(createButton());
		const dialog = await screen.findByRole("dialog", {
			name: "Create API token",
		});
		const rowOf = (name: string) =>
			within(dialog)
				.getByRole("checkbox", { name })
				.closest("div") as HTMLElement;
		expect(
			within(rowOf("restore:in-place")).getByText("Overwrites files on hosts"),
		).toBeVisible();
		expect(
			within(rowOf("hooks:write")).getByText("Runs commands as root on hosts"),
		).toBeVisible();
		expect(
			within(rowOf("restore:guest")).getByText("Root on the Proxmox node"),
		).toBeVisible();
		expect(
			within(rowOf("restore:guest-in-place")).getByText(
				"Overwrites running guests",
			),
		).toBeVisible();
		expect(
			within(rowOf("restore:db-in-place")).getByText(
				"Replaces live databases, keeping the old one",
			),
		).toBeVisible();
		expect(
			within(rowOf("restore:db")).queryByText(/Overwrites|Root on/),
		).toBeNull();
		for (const safe of ["restore:download", "restore:host"]) {
			expect(within(rowOf(safe)).queryByText(/hosts$|Deletes data/)).toBeNull();
		}

		await user.type(within(dialog).getByLabelText("Name"), "ci");
		await user.click(
			within(dialog).getByRole("checkbox", { name: "restore:host" }),
		);
		await user.click(
			within(dialog).getByRole("checkbox", { name: "hooks:write" }),
		);
		await user.click(
			within(dialog).getByRole("button", { name: "Create token" }),
		);
		await screen.findByRole("dialog", { name: "Token created" });
		expect(calls.created).toMatchObject([
			{ scopes: ["hooks:write", "restore:host"] },
		]);
	});

	it("offers the alerts scope after hosts:write", async () => {
		const user = userEvent.setup();
		mockTokens([]);
		await openTokens();
		await user.click(createButton());
		const dialog = await screen.findByRole("dialog", {
			name: "Create API token",
		});
		const scopes = within(dialog)
			.getAllByRole("checkbox")
			.map((box) => box.getAttribute("id"))
			.filter((id) => id?.includes(":"))
			.map((id) => id?.split("-").pop());
		expect(scopes.indexOf("alerts:write")).toBe(
			scopes.indexOf("hosts:write") + 1,
		);
		await user.click(
			within(dialog).getByRole("checkbox", { name: "alerts:write" }),
		);
		expect(
			within(dialog).getByRole("checkbox", { name: "alerts:write" }),
		).toBeChecked();
	});

	it("create param opens dialog", async () => {
		mockTokens([]);
		const { router } = await openTokens("/settings/tokens?create=1");
		expect(
			await screen.findByRole("dialog", { name: "Create API token" }),
		).toBeInTheDocument();
		await waitFor(() =>
			expect(router.state.location.search).not.toHaveProperty("create"),
		);
	});
});

describe("API tokens: closing the create dialog", () => {
	it("returns focus to the Create token button on Escape", async () => {
		mockTokens([makeToken("ci")]);
		const user = userEvent.setup();
		await openTokens();
		await user.click(createButton());
		await screen.findByRole("dialog", { name: "Create API token" });
		await user.keyboard("{Escape}");
		await waitFor(() =>
			expect(
				screen.queryByRole("dialog", { name: "Create API token" }),
			).not.toBeInTheDocument(),
		);
		await waitFor(() => expect(createButton()).toHaveFocus());
	});

	it("returns focus there when opened with the create param", async () => {
		mockTokens([makeToken("ci")]);
		const user = userEvent.setup();
		await openTokens("/settings/tokens?create=1");
		await screen.findByRole("dialog", { name: "Create API token" });
		await user.keyboard("{Escape}");
		await waitFor(() =>
			expect(
				screen.queryByRole("dialog", { name: "Create API token" }),
			).not.toBeInTheDocument(),
		);
		await waitFor(() => expect(createButton()).toHaveFocus());
	});
});

describe("API tokens: table", () => {
	it("table renders scopes and expiry", async () => {
		mockTokens([
			makeToken("deploy", {
				scopes: ["hosts:read", "hosts:write", "jobs:run", "restore:download"],
				expires_at: Date.now() + 5 * DAY - 60_000,
				last_used_at: Date.now() - 3_600_000,
			}),
			makeToken("forever", { expires_at: null }),
			makeToken("stale", { expires_at: Date.now() - DAY }),
		]);
		await openTokens();

		await screen.findByText("deploy");
		const table = screen.getByRole("table");
		const deploy = within(table).getByText("deploy").closest("tr");
		if (!deploy) throw new Error("row missing");
		expect(within(deploy).getByText("lsk_a1b2c3…")).toBeInTheDocument();
		expect(within(deploy).getByText("hosts:read")).toBeInTheDocument();
		expect(within(deploy).getByText("hosts:write")).toBeInTheDocument();
		expect(within(deploy).queryByText("jobs:run")).toBeNull();
		expect(within(deploy).getByText("+2")).toBeInTheDocument();
		expect(
			within(deploy).getByRole("group", {
				name: "Scopes: hosts:read, hosts:write, jobs:run, restore:download",
			}),
		).toBeInTheDocument();
		const expiring = within(deploy).getByText("In 5 days");
		expect(expiring).toHaveClass("text-warning");
		expect(expiring.querySelector("svg")).not.toBeNull();
		expect(within(deploy).getByText("1 hour ago")).toBeInTheDocument();

		const forever = within(table).getByText("forever").closest("tr");
		if (!forever) throw new Error("row missing");
		expect(within(forever).getByText("Never expires")).toBeInTheDocument();
		expect(within(forever).getByText("Never used")).toBeInTheDocument();

		const stale = within(table).getByText("stale").closest("tr");
		if (!stale) throw new Error("row missing");
		expect(within(stale).getByText("Expired")).toBeInTheDocument();
	});
});

describe("API tokens: revoke, filter and states", () => {
	it("revoke token flow", async () => {
		const calls = mockTokens([makeToken("ci"), makeToken("other")]);
		const user = userEvent.setup();
		await openTokens();

		await user.click(
			await screen.findByRole("button", { name: "Actions for ci" }),
		);
		await user.click(
			await screen.findByRole("menuitem", { name: "Revoke token" }),
		);
		const dialog = await screen.findByRole("alertdialog", {
			name: 'Revoke token "ci"?',
		});
		expect(
			within(dialog).getByText(
				"Anything that uses it stops working immediately. This cannot be undone.",
			),
		).toBeInTheDocument();
		await waitFor(() =>
			expect(
				within(dialog).getByRole("button", { name: "Keep token" }),
			).toHaveFocus(),
		);

		await user.click(
			within(dialog).getByRole("button", { name: "Revoke token" }),
		);
		await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
		expect(calls.revoked).toEqual(["id-ci"]);
		expect(
			(await screen.findAllByText('Token "ci" revoked.')).length,
		).toBeGreaterThan(0);
		await waitFor(() =>
			expect(
				screen.queryByRole("button", { name: "Actions for ci" }),
			).toBeNull(),
		);
		expect(
			screen.getByRole("button", { name: "Actions for other" }),
		).toBeInTheDocument();

		await user.click(screen.getByRole("radio", { name: "Revoked" }));
		const row = (await screen.findByText("ci")).closest("tr");
		if (!row) throw new Error("row missing");
		expect(within(row).getByText(/^Revoked /)).toBeInTheDocument();
		expect(
			within(row).queryByRole("button", { name: "Actions for ci" }),
		).toBeNull();
	});

	it("keeping the token leaves it active", async () => {
		const calls = mockTokens([makeToken("ci")]);
		const user = userEvent.setup();
		await openTokens();
		await user.click(
			await screen.findByRole("button", { name: "Actions for ci" }),
		);
		await user.click(
			await screen.findByRole("menuitem", { name: "Revoke token" }),
		);
		await user.click(await screen.findByRole("button", { name: "Keep token" }));
		await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
		expect(calls.revoked).toEqual([]);
		await waitFor(() =>
			expect(
				screen.getByRole("button", { name: "Actions for ci" }),
			).toHaveFocus(),
		);
	});

	it("expiry states", async () => {
		mockTokens([
			makeToken("soon", { expires_at: Date.now() + 7 * DAY - 60_000 }),
			makeToken("later", { expires_at: Date.now() + 8 * DAY - 60_000 }),
			makeToken("forever", { expires_at: null }),
			makeToken("stale", { expires_at: Date.now() - DAY }),
		]);
		const user = userEvent.setup();
		await openTokens();
		await screen.findByText("soon");
		const row = (name: string) => {
			const tr = screen.getByText(name).closest("tr");
			if (!tr) throw new Error(`row ${name} missing`);
			return tr;
		};

		expect(within(row("soon")).getByText("In 7 days")).toHaveClass(
			"text-warning",
		);
		expect(within(row("later")).getByText("In 8 days")).not.toHaveClass(
			"text-warning",
		);
		expect(within(row("forever")).getByText("Never expires")).toBeVisible();
		expect(within(row("stale")).getByText("Expired")).toBeInTheDocument();
		expect(row("stale")).toHaveClass("text-muted-foreground");

		await user.click(
			within(row("stale")).getByRole("button", { name: "Actions for stale" }),
		);
		expect(
			await screen.findByRole("menuitem", { name: "Revoke token" }),
		).toBeInTheDocument();
	});

	it("empty states", async () => {
		mockTokens([]);
		const user = userEvent.setup();
		await openTokens();

		expect(await screen.findByText("No API tokens yet")).toBeInTheDocument();
		expect(
			screen.getByText(
				"Create a token with only the permissions your CLI or CI needs, then use it as LODESTORE_TOKEN.",
			),
		).toBeInTheDocument();
		expect(
			screen.getAllByRole("button", { name: "Create token" }),
		).toHaveLength(2);
		expect(screen.queryByRole("table")).toBeNull();

		await user.click(screen.getByRole("radio", { name: "Revoked" }));
		expect(
			await screen.findByText(
				"No revoked tokens. Revoked tokens appear here after you revoke one.",
			),
		).toBeInTheDocument();
		expect(screen.queryByText("No API tokens yet")).toBeNull();
	});

	it("shows five skeleton rows while loading", async () => {
		server.use(http.get("/api/v1/tokens", () => new Promise(() => {})));
		await openTokens();
		expect(await screen.findAllByTestId("skeleton-row")).toHaveLength(5);
	});

	it("load error retries", async () => {
		let attempts = 0;
		server.use(
			http.get("/api/v1/tokens", () => {
				attempts += 1;
				return attempts === 1
					? HttpResponse.json(
							{ code: "internal", message: "boom" },
							{ status: 500 },
						)
					: HttpResponse.json([makeToken("ci")]);
			}),
		);
		const user = userEvent.setup();
		await openTokens();

		expect(
			await screen.findByText(
				"Couldn't load API tokens. Check that the server is reachable, then retry.",
			),
		).toBeInTheDocument();
		await user.click(screen.getByRole("button", { name: "Retry loading" }));
		expect(await screen.findByText("ci")).toBeInTheDocument();
		expect(screen.queryByText(/Couldn't load API tokens/)).toBeNull();
	});
});

describe("Settings navigation", () => {
	it("settings nav links repositories and api tokens", async () => {
		mockTokens([]);
		const user = userEvent.setup();
		const { router } = await openTokens();
		const nav = screen.getByRole("tablist", { name: "Settings sections" });
		expect(
			within(nav).getByRole("tab", { name: "API tokens" }),
		).toHaveAttribute("aria-selected", "true");
		expect(
			within(nav).getByRole("tab", { name: "Repositories" }),
		).toHaveAttribute("aria-selected", "false");

		await user.click(within(nav).getByRole("tab", { name: "Repositories" }));
		await waitFor(() =>
			expect(router.state.location.pathname).toBe("/settings/repositories"),
		);
		expect(
			await screen.findByRole("tab", { name: "Repositories" }),
		).toHaveAttribute("aria-selected", "true");
	});
});

const owner = (
	username: string,
	over: Partial<NonNullable<ApiTokenItem["owner"]>> = {},
): ApiTokenItem["owner"] => ({
	id: `user-${username}`,
	username,
	role: "viewer",
	disabled: false,
	...over,
});

function rowOf(name: string) {
	const row = screen.getByText(name).closest("tr");
	if (!row) throw new Error(`row ${name} missing`);
	return row;
}

describe("API tokens: owners", () => {
	const mine = makeToken("mine", { owner: owner("admin", { role: "admin" }) });
	const theirs = makeToken("theirs", { owner: owner("dmytro") });

	it("lists everyone's tokens with their owners on demand", async () => {
		const calls = mockTokens([mine], [theirs]);
		const user = userEvent.setup();
		const { router } = await openTokens();
		await screen.findByText("mine");
		expect(screen.getByRole("radio", { name: "Mine" })).toBeChecked();
		expect(screen.queryByText("theirs")).toBeNull();
		expect(screen.queryByRole("columnheader", { name: "Owner" })).toBeNull();
		expect(calls.owners).toEqual([null]);

		await user.click(screen.getByRole("radio", { name: "All users" }));
		await screen.findByText("theirs");
		expect(calls.owners.at(-1)).toBe("all");
		expect(router.state.location.search).toMatchObject({ owner: "all" });
		expect(
			screen.getByRole("columnheader", { name: "Owner" }),
		).toBeInTheDocument();
		const cells = within(rowOf("theirs")).getAllByRole("cell");
		expect(cells[1]).toHaveTextContent("dmytro");
		expect(cells[1]).toHaveTextContent("Viewer");

		await user.click(screen.getByRole("radio", { name: "Mine" }));
		await waitFor(() => expect(screen.queryByText("theirs")).toBeNull());
		expect(router.state.location.search).not.toHaveProperty("owner");
	});

	for (const role of ["operator", "viewer"] as const) {
		it(`never asks for other users' tokens as ${role}`, async () => {
			const calls = mockTokens([mine], [theirs]);
			await openTokens("/settings/tokens?owner=all", role);
			await screen.findByText("mine");
			expect(screen.queryByRole("radio", { name: "All users" })).toBeNull();
			expect(screen.queryByRole("columnheader", { name: "Owner" })).toBeNull();
			expect(calls.owners).toEqual([null]);
		});
	}

	it("revokes someone else's token and refreshes both lists", async () => {
		const calls = mockTokens([mine], [theirs]);
		const user = userEvent.setup();
		await openTokens();
		await screen.findByText("mine");
		await user.click(screen.getByRole("radio", { name: "All users" }));
		await user.click(
			await screen.findByRole("button", { name: "Actions for theirs" }),
		);
		await user.click(
			await screen.findByRole("menuitem", { name: "Revoke token" }),
		);
		const dialog = await screen.findByRole("alertdialog", {
			name: 'Revoke token "theirs"?',
		});
		await user.click(
			within(dialog).getByRole("button", { name: "Revoke token" }),
		);
		await waitFor(() => expect(screen.queryByText("theirs")).toBeNull());
		expect(calls.revoked).toEqual(["id-theirs"]);

		const before = calls.owners.length;
		await user.click(screen.getByRole("radio", { name: "Mine" }));
		await waitFor(() => expect(calls.owners.slice(before)).toContain(null));
	});

	for (const [role, sentence] of [
		["admin", "A token never does more than its owner's role allows."],
		[
			"operator",
			"A token never does more than your role allows. You are an operator.",
		],
		[
			"viewer",
			"A token never does more than your role allows. You are a viewer.",
		],
	] as const) {
		it(`tells ${role} what limits a token`, async () => {
			mockTokens([]);
			await openTokens("/settings/tokens", role);
			expect(screen.getByText(sentence, { exact: false })).toBeInTheDocument();
		});
	}

	it("names the scopes the owner's role no longer has", async () => {
		mockTokens([
			makeToken("cut", {
				owner: owner("dmytro"),
				scopes: ["hosts:read", "jobs:read", "restore:download", "jobs:run"],
				effective_scopes: ["hosts:read", "jobs:read"],
			}),
		]);
		await openTokens();
		await screen.findByText("cut");
		const row = rowOf("cut");
		const marks = within(row).getAllByText(
			"restore:download, jobs:run not in role",
		);
		// One under the name for narrow screens, one beside the scopes.
		expect(marks).toHaveLength(2);
		expect(marks[0].querySelector("svg")).not.toBeNull();
		expect(
			within(row).getByRole("group", { name: "Scopes: hosts:read, jobs:read" }),
		).toBeInTheDocument();
	});

	it("says that a disabled owner stops the token", async () => {
		mockTokens(
			[],
			[
				makeToken("stopped", {
					owner: owner("acme", { disabled: true }),
					scopes: ["jobs:run"],
					effective_scopes: [],
				}),
			],
		);
		await openTokens("/settings/tokens?owner=all");
		await screen.findByText("stopped");
		const row = rowOf("stopped");
		expect(within(row).getAllByText("Disabled, token stopped")).toHaveLength(2);
		expect(within(row).queryByText(/not in role/)).toBeNull();
		expect(
			within(row).getByRole("group", { name: "Scopes: jobs:run" }),
		).toBeInTheDocument();
	});

	it("names a deleted owner and marks nothing on a revoked token", async () => {
		mockTokens(
			[],
			[
				makeToken("gone", {
					owner: null,
					effective_scopes: [],
					revoked_at: Date.now(),
				}),
				makeToken("off", {
					owner: owner("acme", { disabled: true }),
					effective_scopes: [],
					revoked_at: Date.now(),
				}),
			],
		);
		await openTokens("/settings/tokens?owner=all&state=revoked");
		await screen.findByText("gone");
		expect(within(rowOf("gone")).getByText("Deleted user")).toBeInTheDocument();
		for (const name of ["gone", "off"]) {
			expect(
				within(rowOf(name)).queryByText(/not in role|token stopped/),
			).toBeNull();
		}
	});

	it("shows a token whose stored scopes cannot be read", async () => {
		mockTokens([makeToken("broken", { scopes: [], effective_scopes: [] })]);
		await openTokens();
		await screen.findByText("broken");
		const row = rowOf("broken");
		expect(within(row).queryByRole("group")).toBeNull();
		expect(
			within(row).getByRole("button", { name: "Actions for broken" }),
		).toBeInTheDocument();
	});
});

describe("API tokens: create within the role", () => {
	async function offered(role: "admin" | "operator" | "viewer") {
		mockTokens([]);
		const user = userEvent.setup();
		await openTokens("/settings/tokens", role);
		await user.click(createButton());
		const dialog = await screen.findByRole("dialog", {
			name: "Create API token",
		});
		return {
			dialog,
			scopes: within(dialog)
				.getAllByRole("checkbox")
				.map((box) => box.getAttribute("id")?.split("-").pop()),
		};
	}

	it("offers a viewer only the viewer's scopes", async () => {
		const { dialog, scopes } = await offered("viewer");
		expect(scopes).toEqual([
			"hosts:read",
			"policies:read",
			"jobs:read",
			"metrics:read",
			"snapshots:read",
		]);
		expect(
			within(dialog).getByText("For Prometheus, choose metrics:read."),
		).toBeInTheDocument();
	});

	it("does not name a scope the operator cannot give", async () => {
		const { dialog, scopes } = await offered("operator");
		expect(scopes).not.toContain("snapshots:delete");
		expect(scopes).not.toContain("audit:read");
		expect(
			within(dialog).getByText(
				"For CI that applies policies, choose policies:read and policies:write. For Prometheus, choose metrics:read.",
			),
		).toBeInTheDocument();
	});

	it("offers an administrator all 20 scopes", async () => {
		const { scopes } = await offered("admin");
		expect(scopes).toHaveLength(20);
	});
});

describe("API tokens: an audit refusal", () => {
	it("keeps what was typed for a new token", async () => {
		mockTokens([]);
		server.use(http.post("/api/v1/tokens", () => auditRefusal("token.create")));
		const user = userEvent.setup();
		await openTokens();
		await user.click(createButton());
		const dialog = await screen.findByRole("dialog", {
			name: "Create API token",
		});
		await user.type(within(dialog).getByLabelText("Name"), "ci");
		await user.click(
			within(dialog).getByRole("checkbox", { name: "policies:read" }),
		);
		await user.click(
			within(dialog).getByRole("button", { name: "Create token" }),
		);

		expect(
			await within(dialog).findByText("Token not created"),
		).toBeInTheDocument();
		expect(within(dialog).getByText(NOT_RECORDED)).toBeInTheDocument();
		expect(within(dialog).getByLabelText("Name")).toHaveValue("ci");
	});

	it("is shown when revoking", async () => {
		mockTokens([makeToken("ci")]);
		server.use(
			http.post("/api/v1/tokens/:id/revoke", () =>
				auditRefusal("token.revoke"),
			),
		);
		const user = userEvent.setup();
		await openTokens();
		await user.click(
			await screen.findByRole("button", { name: "Actions for ci" }),
		);
		await user.click(
			await screen.findByRole("menuitem", { name: "Revoke token" }),
		);
		const dialog = await screen.findByRole("alertdialog");
		await user.click(
			within(dialog).getByRole("button", { name: "Revoke token" }),
		);

		expect(
			await within(dialog).findByText("Token not revoked"),
		).toBeInTheDocument();
	});
});
