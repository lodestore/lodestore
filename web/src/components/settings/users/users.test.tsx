import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { HttpResponse, http } from "msw";
import { afterEach, describe, expect, it } from "vitest";
import type { ApiTokenItem, UserItem } from "@/api/gen/model";
import {
	apiError,
	auditRefusal,
	NOT_RECORDED,
	renderApp,
	roleScopes,
	useSignedIn,
} from "@/test/app";
import { server } from "@/test/server";
import { DAY, HOUR, LINK, makeUser, me, mockUsers } from "@/test/users";

afterEach(() => server.events.removeAllListeners());

const soon = (ms: number) => Date.now() + ms;

const dmytro = makeUser("dmytro", { api_tokens: 1 });
const oncall = makeUser("oncall", {
	state: "reset_pending",
	link_expires_at: soon(21 * HOUR),
});
const staleReset = makeUser("stale-reset", { state: "reset_pending" });
const iryna = makeUser("iryna", {
	role: "viewer",
	state: "invited",
	link_expires_at: soon(2 * DAY + HOUR),
	last_sign_in_at: null,
});
const petro = makeUser("petro", {
	role: "viewer",
	state: "invited",
	last_sign_in_at: null,
});
const acme = makeUser("acme", { state: "disabled", api_tokens: 2 });
const everyone = [me, dmytro, oncall, staleReset, iryna, petro, acme];

async function openUsers(path = "/settings/users") {
	useSignedIn();
	const app = renderApp(path);
	const user = userEvent.setup();
	await screen.findByRole("heading", {
		level: 1,
		name: "Users",
		hidden: true,
	});
	return { user, ...app };
}

const rowOf = async (name: string) => {
	const button = await screen.findByRole("button", {
		name: `Actions for ${name}`,
	});
	return button.closest("tr") as HTMLTableRowElement;
};

type User = ReturnType<typeof userEvent.setup>;

async function choose(user: User, name: string, item: string) {
	await user.click(
		await screen.findByRole("button", { name: `Actions for ${name}` }),
	);
	await user.click(await screen.findByRole("menuitem", { name: item }));
}

const dialog = (name: string) => screen.findByRole("dialog", { name });
const confirmation = (name: string) =>
	screen.findByRole("alertdialog", { name });
const lines = (within_: HTMLElement) =>
	within(within_)
		.queryAllByRole("listitem")
		.map((li) => li.textContent);
const radio = (box: HTMLElement, role: string) =>
	within(box).getByRole("radio", { name: new RegExp(`^${role}`) });
const closed = () =>
	waitFor(() => {
		expect(screen.queryByRole("dialog")).toBeNull();
		expect(screen.queryByRole("alertdialog")).toBeNull();
	});

describe("users: the table", () => {
	it("says the role, state, last sign-in and tokens of everyone", async () => {
		mockUsers(everyone);
		await openUsers();

		// The last cell is the menu, the second repeats in the narrow layout.
		const cells = async (name: string) =>
			within(await rowOf(name))
				.getAllByRole("cell")
				.slice(1, -1)
				.map((cell) => cell.textContent);

		expect(await cells("admin")).toEqual(["Admin", "Active", "yesterday", "3"]);
		expect(await cells("oncall")).toEqual([
			"Operator",
			"Reset link expires in 21 hours",
			"yesterday",
			"0",
		]);
		expect(await cells("stale-reset")).toEqual([
			"Operator",
			"Reset link expired",
			"yesterday",
			"0",
		]);
		expect(await cells("iryna")).toEqual([
			"Viewer",
			"Invited, link expires in 2 days",
			"Never",
			"0",
		]);
		expect(await cells("petro")).toEqual([
			"Viewer",
			"Invite link expired",
			"Never",
			"0",
		]);
		expect(await cells("acme")).toEqual([
			"Operator",
			"Disabled",
			"yesterday",
			"2 stopped",
		]);
		expect(within(await rowOf("admin")).getByText("You")).toBeInTheDocument();
		expect(within(await rowOf("dmytro")).queryByText("You")).toBeNull();
		expect(screen.queryByText(/Only you have access/)).toBeNull();
		expect(
			screen.getByText(
				"People who can sign in to this server, and what their role lets them do.",
			),
		).toBeInTheDocument();
		expect(
			screen.getByRole("tab", { name: "Users", selected: true }),
		).toBeInTheDocument();
	});

	it("renders a user whose role this version does not know", async () => {
		mockUsers([me, makeUser("future", { role: null })]);
		await openUsers();
		const row = await rowOf("future");
		expect(within(row).getAllByRole("cell")[1]).toHaveTextContent("—");
	});

	const menus: [UserItem, string[]][] = [
		[dmytro, ["Change role", "Reset password", "Disable user", "Delete user"]],
		[iryna, ["Create new link", "Change role", "Cancel invite"]],
		[petro, ["Create new link", "Change role", "Cancel invite"]],
		[oncall, ["Create new link", "Change role", "Disable user", "Delete user"]],
		[acme, ["Enable user", "Change role", "Delete user"]],
		[me, ["Change role"]],
	];
	for (const [target, items] of menus) {
		it(`offers ${target.username} (${target.state}) exactly its actions`, async () => {
			mockUsers(everyone);
			const { user } = await openUsers();
			await user.click(
				await screen.findByRole("button", {
					name: `Actions for ${target.username}`,
				}),
			);
			const menu = await screen.findByRole("menu");
			expect(
				within(menu)
					.getAllByRole("menuitem")
					.map((i) => i.textContent),
			).toEqual(items);
		});
	}

	it("tells a lone administrator to invite a second one", async () => {
		mockUsers([me]);
		await openUsers();
		expect(
			await screen.findByText(
				"Only you have access. Invite a second administrator so a lost password doesn't lock everyone out.",
			),
		).toBeInTheDocument();
	});

	it("shows five skeleton rows while loading", async () => {
		mockUsers([]);
		server.use(
			http.get("/api/v1/users", () => new Promise<Response>(() => {})),
		);
		await openUsers();
		expect(await screen.findAllByTestId("skeleton-row")).toHaveLength(5);
	});

	it("offers a retry when the list fails", async () => {
		mockUsers([me]);
		let failing = true;
		server.use(
			http.get("/api/v1/users", () =>
				failing ? apiError(500, "internal", "boom") : HttpResponse.json([me]),
			),
		);
		const { user } = await openUsers();
		const alert = await screen.findByRole("alert");
		expect(alert).toHaveTextContent("Could not load users.");
		failing = false;
		await user.click(
			within(alert).getByRole("button", { name: "Retry loading" }),
		);
		await rowOf("admin");
		expect(screen.queryByRole("alert")).toBeNull();
	});

	for (const role of ["operator", "viewer"] as const) {
		it(`refuses the ${role} and asks for no users`, async () => {
			const paths: string[] = [];
			server.events.on("request:start", ({ request }) => {
				paths.push(new URL(request.url).pathname);
			});
			mockUsers([me]);
			useSignedIn({ role });
			renderApp("/settings/users?invite=true");

			expect(await screen.findByRole("alert")).toHaveTextContent(
				"Your role does not include the users:read scope.",
			);
			expect(screen.queryByRole("button", { name: "Invite user" })).toBeNull();
			expect(screen.queryByRole("tab", { name: "Users" })).toBeNull();
			expect(screen.queryByRole("dialog")).toBeNull();
			expect(paths.filter((p) => p.startsWith("/api/v1/users"))).toEqual([]);
		});
	}

	it("shows no way to change users without users:write", async () => {
		mockUsers(everyone);
		useSignedIn();
		server.use(
			http.get("/api/v1/auth/session", () =>
				HttpResponse.json({
					username: "admin",
					csrf_token: "csrf-1",
					role: "admin",
					scopes: ["users:read"],
				}),
			),
		);
		renderApp("/settings/users?invite=true");

		expect(await screen.findByText("dmytro")).toBeInTheDocument();
		expect(screen.queryByRole("button", { name: /^Actions for/ })).toBeNull();
		expect(screen.queryByRole("button", { name: "Invite user" })).toBeNull();
		expect(screen.queryByRole("dialog")).toBeNull();
	});

	it("rereads the session when the server says the role lost the list", async () => {
		mockUsers([]);
		let demoted = false;
		useSignedIn();
		server.use(
			http.get("/api/v1/auth/session", () => {
				const role = demoted ? "viewer" : "admin";
				return HttpResponse.json({
					username: "admin",
					csrf_token: "csrf-1",
					role,
					scopes: roleScopes[role],
				});
			}),
			http.get("/api/v1/users", () => {
				demoted = true;
				return apiError(403, "forbidden", "not allowed");
			}),
		);
		renderApp("/settings/users");
		expect(
			await screen.findByText(
				"Your role does not include the users:read scope.",
			),
		).toBeInTheDocument();
	});
});

async function openInvite() {
	const app = await openUsers();
	await rowOf("admin");
	await app.user.click(screen.getByRole("button", { name: "Invite user" }));
	const box = await dialog("Invite user");
	return { ...app, box };
}

const createLink = (user: User, box: HTMLElement) =>
	user.click(within(box).getByRole("button", { name: "Create invite link" }));

describe("users: invite", () => {
	it("starts as a viewer and says what each role can and cannot do", async () => {
		mockUsers([me]);
		const { box } = await openInvite();

		expect(radio(box, "Viewer")).toBeChecked();
		expect(radio(box, "Admin")).not.toBeChecked();
		expect(radio(box, "Operator")).not.toBeChecked();
		for (const sentence of [
			"You get a link to send them. They choose their own password.",
			"They sign in with this name. It can't be changed later.",
			"Everything, including users, repositories and deleting snapshots.",
			"Runs backups, changes policies that keep all snapshots, and restores next to live data.",
			"Can't overwrite live data or delete snapshots. Restoring guests and databases gives root-like access to those servers.",
			"Sees hosts, jobs, snapshots, and the names of files and databases.",
			"Can't download, restore or change anything.",
		]) {
			expect(within(box).getByText(sentence)).toBeInTheDocument();
		}
	});

	it("asks for a name before it sends anything", async () => {
		const calls = mockUsers([me]);
		const { user, box } = await openInvite();
		await createLink(user, box);
		expect(within(box).getByText("Enter a username.")).toBeInTheDocument();
		expect(within(box).getByLabelText("Username")).toBeInvalid();
		expect(calls).toEqual([]);
	});

	for (const [status, code, message] of [
		[409, "username_taken", "This name is already taken."],
		[422, "validation", "This name is used by the server itself."],
	] as const) {
		it(`shows ${code} under the name and keeps what was typed`, async () => {
			mockUsers([me]);
			server.use(
				http.post("/api/v1/users", () => apiError(status, code, message)),
			);
			const { user, box } = await openInvite();
			const name = within(box).getByLabelText("Username");
			await user.type(name, "server");
			await user.click(radio(box, "Operator"));
			await createLink(user, box);

			await waitFor(() => expect(name).toBeInvalid());
			expect(name).toHaveAccessibleDescription(
				expect.stringContaining(message),
			);
			expect(within(box).queryByRole("alert")).toBeNull();
			expect(name).toHaveValue("server");
			expect(radio(box, "Operator")).toBeChecked();

			await user.type(name, "2");
			expect(within(box).queryByText(message)).toBeNull();
		});
	}

	it("shows the link once, leaves only by its button and forgets it", async () => {
		const calls = mockUsers([me]);
		const { user, queryClient } = await openInvite();
		const box = await dialog("Invite user");
		await user.type(within(box).getByLabelText("Username"), " iryna.audit ");
		await createLink(user, box);

		const shown = await dialog("Send this link to iryna.audit");
		expect(calls).toEqual([
			{
				method: "POST",
				path: "",
				body: { username: "iryna.audit", role: "viewer" },
			},
		]);
		expect(shown).toHaveAccessibleDescription(
			/^It works once and expires on \w{3} \d+, \d\d:\d\d\. Lodestore doesn't send it for you\.$/,
		);
		expect(
			within(shown).getByText(
				"Copy it now, it isn't shown again. Anyone who has it can take this account, so send it privately.",
			),
		).toBeInTheDocument();
		expect(shown.querySelector("[data-sensitive]")).toHaveTextContent(LINK);
		expect(within(shown).queryByRole("button", { name: "Close" })).toBeNull();

		await user.click(within(shown).getByRole("button", { name: "Copy link" }));
		expect(await navigator.clipboard.readText()).toBe(LINK);

		await user.keyboard("{Escape}");
		await userEvent.setup({ pointerEventsCheck: 0 }).click(document.body);
		expect(
			screen.getByRole("dialog", { name: "Send this link to iryna.audit" }),
		).toBeInTheDocument();

		await user.click(
			within(shown).getByRole("button", { name: "I've copied the link" }),
		);
		await closed();
		const row = await rowOf("iryna.audit");
		await waitFor(() => expect(row).toHaveFocus());
		expect(document.body.textContent).not.toContain(LINK);
		await waitFor(() =>
			expect(
				JSON.stringify([
					queryClient
						.getMutationCache()
						.getAll()
						.map((m) => m.state),
					queryClient
						.getQueryCache()
						.getAll()
						.map((q) => q.state.data),
				]),
			).not.toContain(LINK),
		);
		expect(JSON.stringify({ ...localStorage })).not.toContain(LINK);
		expect(window.location.href).not.toContain(LINK);
	});

	it("asks for the password and repeats the request", async () => {
		mockUsers([me]);
		let asked = 0;
		server.use(
			http.post("/api/v1/users", () => {
				asked += 1;
				return asked === 1
					? apiError(403, "step_up_required", "password required")
					: HttpResponse.json(
							{
								user: makeUser("iryna", { state: "invited" }),
								link: { url: LINK, expires_at: soon(DAY) },
							},
							{ status: 201 },
						);
			}),
			http.post(
				"/api/v1/auth/step-up",
				() => new HttpResponse(null, { status: 204 }),
			),
		);
		const { user, box } = await openInvite();
		await user.type(within(box).getByLabelText("Username"), "iryna");
		await createLink(user, box);

		const password = await dialog("Confirm your password");
		await user.type(
			within(password).getByLabelText("Password"),
			"hunter2hunter2",
		);
		await user.click(within(password).getByRole("button", { name: "Confirm" }));

		await dialog("Send this link to iryna");
		expect(asked).toBe(2);
	});

	it("opens from the address and drops the flag", async () => {
		mockUsers([me]);
		const { router } = await openUsers("/settings/users?invite=true");
		await dialog("Invite user");
		await waitFor(() =>
			expect(router.state.location.search).not.toHaveProperty("invite"),
		);
	});

	for (const [target, path] of [
		[petro, "/id-petro/invite"],
		[oncall, "/id-oncall/password-reset"],
	] as const) {
		it(`creates a new link for a user who is ${target.state}`, async () => {
			const calls = mockUsers(everyone);
			const { user } = await openUsers();
			await choose(user, target.username, "Create new link");

			const shown = await dialog(`Send this link to ${target.username}`);
			expect(calls).toEqual([{ method: "POST", path, body: undefined }]);
			expect(shown.querySelector("[data-sensitive]")).toHaveTextContent(LINK);
			await user.click(
				within(shown).getByRole("button", { name: "I've copied the link" }),
			);
			await closed();
			expect(document.body.textContent).not.toContain(LINK);
			await waitFor(() =>
				expect(
					screen.getByRole("button", {
						name: `Actions for ${target.username}`,
					}),
				).toHaveFocus(),
			);
		});
	}
});

async function openRole(target: UserItem, users = everyone) {
	const calls = mockUsers(users);
	const app = await openUsers();
	await choose(app.user, target.username, "Change role");
	const box = await dialog(`Change role for ${target.username}`);
	return { ...app, box, calls };
}

const LINK_STOPS =
	"The current link stops working. Create a new one after this.";

describe("users: change role", () => {
	it("names what a demotion takes away", async () => {
		const { user, box } = await openRole(dmytro);
		expect(
			within(box).getByText("Takes effect on their next request."),
		).toBeInTheDocument();
		expect(radio(box, "Operator")).toBeChecked();
		expect(
			within(box).getByRole("button", { name: "Change to operator" }),
		).toBeDisabled();
		expect(lines(box)).toEqual([]);

		await user.click(radio(box, "Viewer"));
		expect(lines(box)).toEqual([
			"1 API token loses the permissions a viewer doesn't have",
			"Jobs already running continue",
			"Restores that haven't started are cancelled if a viewer can't start them",
		]);
		expect(
			within(box).getByRole("button", { name: "Change to viewer" }),
		).toBeEnabled();

		await user.click(radio(box, "Admin"));
		expect(lines(box)).toEqual([]);
	});

	it("says nothing about tokens when there are none", async () => {
		const target = makeUser("solo", { role: "admin" });
		const { user, box } = await openRole(target, [me, target]);
		await user.click(radio(box, "Operator"));
		expect(lines(box)).toEqual([
			"Jobs already running continue",
			"Restores that haven't started are cancelled if an operator can't start them",
		]);
	});

	for (const target of [iryna, oncall]) {
		it(`warns that the link of a ${target.state} user stops working`, async () => {
			const { user, box } = await openRole(target);
			expect(lines(box)).not.toContain(LINK_STOPS);
			await user.click(radio(box, "Admin"));
			expect(lines(box)).toEqual([LINK_STOPS]);
		});
	}

	it("says nothing about a link that already expired", async () => {
		const { user, box } = await openRole(petro);
		await user.click(radio(box, "Operator"));
		expect(lines(box)).toEqual([]);
	});

	it("works from the keyboard and returns focus to the row menu", async () => {
		const calls = mockUsers(everyone);
		const { user } = await openUsers();
		const trigger = await screen.findByRole("button", {
			name: "Actions for dmytro",
		});
		trigger.focus();
		await user.keyboard("{Enter}");
		await screen.findByRole("menu");
		await user.keyboard("{Enter}");
		const box = await dialog("Change role for dmytro");
		const tabTo = async (element: HTMLElement) => {
			for (let i = 0; i < 10 && document.activeElement !== element; i++) {
				await user.tab();
			}
			expect(element).toHaveFocus();
		};
		await tabTo(radio(box, "Operator"));
		await user.keyboard("{ArrowDown>}{/ArrowDown}");
		expect(radio(box, "Viewer")).toBeChecked();
		await tabTo(within(box).getByRole("button", { name: "Change to viewer" }));
		await user.keyboard("{Enter}");

		await closed();
		expect(calls).toEqual([
			{ method: "PUT", path: "/id-dmytro/role", body: { role: "viewer" } },
		]);
		await waitFor(() =>
			expect(
				screen.getByRole("button", { name: "Actions for dmytro" }),
			).toHaveFocus(),
		);
		// The list is read again: the change has no answer body.
		await waitFor(async () =>
			expect(await rowOf("dmytro")).toHaveTextContent("Viewer"),
		);
	});

	it("keeps the dialog open with the server's refusal", async () => {
		const { user, box } = await openRole(dmytro);
		server.use(
			http.put("/api/v1/users/:id/role", () =>
				apiError(500, "internal", "database is down"),
			),
		);
		await user.click(radio(box, "Viewer"));
		await user.click(
			within(box).getByRole("button", { name: "Change to viewer" }),
		);
		expect(await within(box).findByRole("alert")).toHaveTextContent(
			"Couldn't change the role. Database is down. Try again.",
		);
	});

	const onlyAdmin = (box: HTMLElement) => {
		expect(
			within(box).getByText("You are the only administrator"),
		).toBeInTheDocument();
		expect(
			within(box).getByText(
				"Make someone else an administrator first. Otherwise nobody could manage this server.",
			),
		).toBeInTheDocument();
		expect(within(box).queryByRole("radio")).toBeNull();
		expect(
			within(box).getAllByRole("button", { name: "Close" }).length,
		).toBeGreaterThan(0);
	};

	it("stops the only administrator before any request", async () => {
		const invited = makeUser("new-admin", { role: "admin", state: "invited" });
		const { box, calls } = await openRole(me, [me, invited, dmytro]);
		onlyAdmin(box);
		expect(calls).toEqual([]);
	});

	it("shows the same when the server says so", async () => {
		const other = makeUser("other", { role: "admin" });
		const { user, box } = await openRole(other, [me, other]);
		server.use(
			http.put("/api/v1/users/:id/role", () =>
				apiError(409, "last_admin", "You are the only administrator."),
			),
		);
		await user.click(radio(box, "Viewer"));
		await user.click(
			within(box).getByRole("button", { name: "Change to viewer" }),
		);
		await waitFor(() => onlyAdmin(box));
	});

	it("rebuilds the screen after an administrator demotes themselves", async () => {
		const other = makeUser("other", { role: "admin" });
		const calls = mockUsers([me, other]);
		let lists = 0;
		server.events.on("request:start", ({ request }) => {
			if (
				request.method === "GET" &&
				new URL(request.url).pathname === "/api/v1/users"
			) {
				lists += 1;
			}
		});
		const { user } = await openUsers();
		server.use(
			http.get("/api/v1/auth/session", () => {
				const role = calls.length > 0 ? "viewer" : "admin";
				return HttpResponse.json({
					username: "admin",
					csrf_token: "csrf-1",
					role,
					scopes: roleScopes[role],
				});
			}),
		);
		await choose(user, "admin", "Change role");
		const box = await dialog("Change role for admin");
		await user.click(radio(box, "Viewer"));
		await user.click(
			within(box).getByRole("button", { name: "Change to viewer" }),
		);

		expect(
			await screen.findByText(
				"Your role does not include the users:read scope.",
			),
		).toBeInTheDocument();
		expect(screen.queryByRole("tab", { name: "Users" })).toBeNull();
		await closed();
		expect(lists).toBe(1);
	});
});

const token = (name: string, over: Partial<ApiTokenItem> = {}) => ({
	id: `id-${name}`,
	name,
	prefix: "lsk_a1b2c3",
	scopes: [],
	effective_scopes: [],
	created_at: Date.now() - DAY,
	created_by: "dmytro",
	expires_at: null,
	last_used_at: null,
	revoked_at: null,
	owner: { id: "id-dmytro", username: "dmytro", disabled: false },
	...over,
});

async function openAction(
	target: UserItem,
	item: string,
	title: string,
	tokens: ApiTokenItem[] = [],
) {
	const calls = mockUsers(everyone, tokens);
	const app = await openUsers();
	await choose(app.user, target.username, item);
	const box = await confirmation(title);
	return { ...app, box, calls };
}

describe("users: reset, disable, delete, cancel, enable", () => {
	it("resets a password and shows the link", async () => {
		const { user, box, calls, queryClient } = await openAction(
			dmytro,
			"Reset password",
			"Reset the password of dmytro?",
		);
		expect(lines(box)).toEqual([
			"Signed out everywhere, and the old password stops working now",
			"You get a one-time link that works for 24 hours",
			"1 API token keeps working",
			"Queued restores and unused join tokens stay. Disable the user to stop them.",
		]);
		const confirm = within(box).getByRole("button", {
			name: "Create reset link",
		});
		expect(confirm).toHaveAttribute("data-variant", "default");
		await user.click(confirm);

		const shown = await dialog("Send this link to dmytro");
		expect(calls).toEqual([
			{ method: "POST", path: "/id-dmytro/password-reset", body: undefined },
		]);
		await user.keyboard("{Escape}");
		await user.click(
			within(shown).getByRole("button", { name: "I've copied the link" }),
		);
		await closed();
		await waitFor(() =>
			expect(
				JSON.stringify(
					queryClient
						.getMutationCache()
						.getAll()
						.map((m) => m.state),
				),
			).not.toContain(LINK),
		);
		await waitFor(() =>
			expect(
				screen.getByRole("button", { name: "Actions for dmytro" }),
			).toHaveFocus(),
		);
	});

	it("disables a user", async () => {
		const { user, box, calls } = await openAction(
			dmytro,
			"Disable user",
			"Disable dmytro?",
		);
		expect(box).toHaveAccessibleDescription(
			"You can enable them again at any time.",
		);
		expect(lines(box)).toEqual([
			"Signed out everywhere, can't sign in",
			"1 API token stops working until you enable them",
			"Restores that haven't started are cancelled",
		]);
		const confirm = within(box).getByRole("button", { name: "Disable user" });
		expect(confirm).toHaveAttribute("data-variant", "default");
		await user.click(confirm);
		await closed();
		expect(calls).toEqual([
			{ method: "POST", path: "/id-dmytro/disable", body: undefined },
		]);
		await waitFor(async () =>
			expect(await rowOf("dmytro")).toHaveTextContent("Disabled"),
		);
	});

	it("deletes a user and names the token that goes with them", async () => {
		const { user, box, calls } = await openAction(
			dmytro,
			"Delete user",
			"Delete dmytro?",
			[
				token("ci-gitops", { last_used_at: Date.now() - 2 * HOUR }),
				token("old", { expires_at: Date.now() - HOUR }),
				token("theirs", {
					owner: { id: "id-other", username: "other", disabled: false },
				}),
			],
		);
		expect(box).toHaveAccessibleDescription("This can't be undone.");
		await waitFor(() =>
			expect(lines(box)).toEqual([
				"1 API token is revoked: ci-gitops, last used 2 hours ago",
				"Policies, jobs and snapshots stay",
				"Restores that haven't started are cancelled",
			]),
		);
		const confirm = within(box).getByRole("button", { name: "Delete user" });
		expect(confirm).toHaveAttribute("data-variant", "destructive");
		await user.click(confirm);
		await closed();
		expect(calls).toEqual([
			{ method: "DELETE", path: "/id-dmytro", body: undefined },
		]);
		await waitFor(() =>
			expect(
				screen.queryByRole("button", { name: "Actions for dmytro" }),
			).toBeNull(),
		);
		expect(
			screen.getByRole("heading", { level: 1, name: "Users" }),
		).toHaveFocus();
	});

	it("names three tokens and counts the rest", async () => {
		const many = { ...dmytro, api_tokens: 5 };
		mockUsers(
			[me, many],
			["a", "b", "c", "d", "e"].map((name) => token(name)),
		);
		const { user } = await openUsers();
		await choose(user, "dmytro", "Delete user");
		const box = await confirmation("Delete dmytro?");
		await waitFor(() =>
			expect(lines(box)[0]).toBe(
				"5 API tokens are revoked: a, b, c and 2 more",
			),
		);
	});

	it("cancels an invitation", async () => {
		const { user, box, calls } = await openAction(
			iryna,
			"Cancel invite",
			"Cancel the invite for iryna?",
		);
		expect(lines(box)).toEqual([
			"The invite link stops working",
			"You can invite this name again",
		]);
		expect(
			within(box).getByRole("button", { name: "Keep invite" }),
		).toBeInTheDocument();
		const confirm = within(box).getByRole("button", { name: "Cancel invite" });
		expect(confirm).toHaveAttribute("data-variant", "destructive");
		await user.click(confirm);
		await closed();
		expect(calls).toEqual([
			{ method: "DELETE", path: "/id-iryna", body: undefined },
		]);
	});

	it("enables a user at once and says so", async () => {
		const calls = mockUsers(everyone);
		const { user } = await openUsers();
		await choose(user, "acme", "Enable user");
		expect(await screen.findByText("acme enabled.")).toBeInTheDocument();
		expect(screen.queryByRole("alertdialog")).toBeNull();
		expect(calls).toEqual([
			{ method: "POST", path: "/id-acme/enable", body: undefined },
		]);
		await waitFor(async () =>
			expect(await rowOf("acme")).toHaveTextContent("Active"),
		);
	});

	for (const [item, title, button] of [
		["Disable user", "Disable dmytro?", "Disable user"],
		["Delete user", "Delete dmytro?", "Delete user"],
		["Reset password", "Reset the password of dmytro?", "Create reset link"],
	] as const) {
		it(`shows the last administrator answer of ${item}`, async () => {
			const { user, box } = await openAction(dmytro, item, title);
			const refuse = () =>
				apiError(409, "last_admin", "You are the only administrator.");
			server.use(
				http.post("/api/v1/users/:id/disable", refuse),
				http.post("/api/v1/users/:id/password-reset", refuse),
				http.delete("/api/v1/users/:id", refuse),
			);
			await user.click(within(box).getByRole("button", { name: button }));
			expect(
				await within(box).findByText("You are the only administrator"),
			).toBeInTheDocument();
			expect(within(box).queryByRole("button", { name: button })).toBeNull();
			await user.click(within(box).getByRole("button", { name: "Close" }));
			await closed();
		});

		it(`keeps the dialog of ${item} open with the server's refusal`, async () => {
			const { user, box } = await openAction(dmytro, item, title);
			const fail = () => apiError(500, "internal", "database is down");
			server.use(
				http.post("/api/v1/users/:id/disable", fail),
				http.post("/api/v1/users/:id/password-reset", fail),
				http.delete("/api/v1/users/:id", fail),
			);
			await user.click(within(box).getByRole("button", { name: button }));
			expect(await within(box).findByRole("alert")).toHaveTextContent(
				"Database is down.",
			);
			expect(within(box).getByRole("button", { name: button })).toBeEnabled();
		});
	}
});

describe("users: an audit refusal", () => {
	const refusal = async (box: HTMLElement, title: string) => {
		const alert = await within(box).findByRole("alert");
		expect(alert).toHaveTextContent(`${title}${NOT_RECORDED}`, {
			normalizeWhitespace: false,
		});
	};

	it("keeps the chosen role", async () => {
		const { user, box } = await openRole(dmytro);
		server.use(
			http.put("/api/v1/users/:id/role", () =>
				auditRefusal("user.change_role"),
			),
		);
		await user.click(radio(box, "Viewer"));
		await user.click(
			within(box).getByRole("button", { name: "Change to viewer" }),
		);
		await refusal(box, "Role not changed");
		expect(radio(box, "Viewer")).toBeChecked();
	});

	it("keeps the invited name", async () => {
		mockUsers([me]);
		server.use(http.post("/api/v1/users", () => auditRefusal("user.create")));
		const { user, box } = await openInvite();
		await user.type(within(box).getByLabelText("Username"), "kira");
		await createLink(user, box);
		await refusal(box, "User not invited");
		expect(within(box).getByLabelText("Username")).toHaveValue("kira");
	});

	it("is shown in the confirmation of a user action", async () => {
		const { user, box } = await openAction(
			dmytro,
			"Reset password",
			"Reset the password of dmytro?",
		);
		server.use(
			http.post("/api/v1/users/:id/password-reset", () =>
				auditRefusal("user.reset_password"),
			),
		);
		await user.click(
			within(box).getByRole("button", { name: "Create reset link" }),
		);
		await refusal(box, "Password not reset");
	});

	it("is a toast for enabling a user", async () => {
		mockUsers(everyone);
		server.use(
			http.post("/api/v1/users/:id/enable", () => auditRefusal("user.enable")),
		);
		const { user } = await openUsers();
		await choose(user, "acme", "Enable user");
		expect(await screen.findByText("User not enabled")).toBeInTheDocument();
		expect(screen.getByText(NOT_RECORDED)).toBeInTheDocument();
	});
});
