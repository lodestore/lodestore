import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { HttpResponse, http } from "msw";
import { afterEach, describe, expect, it } from "vitest";
import type { UserItem } from "@/api/gen/model";
import { apiError, renderApp, roleScopes, useSignedIn } from "@/test/app";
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
