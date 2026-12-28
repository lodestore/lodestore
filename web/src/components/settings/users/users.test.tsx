import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { HttpResponse, http } from "msw";
import { afterEach, describe, expect, it } from "vitest";
import type { UserItem } from "@/api/gen/model";
import { apiError, renderApp, roleScopes, useSignedIn } from "@/test/app";
import { server } from "@/test/server";
import { DAY, HOUR, makeUser, me, mockUsers } from "@/test/users";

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
