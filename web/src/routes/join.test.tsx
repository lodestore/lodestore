import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { HttpResponse, http } from "msw";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { apiError, renderApp, useSignedIn, useSignedOut } from "@/test/app";
import { server } from "@/test/server";

const TOKEN = "lsi_first-link-secret";
const SECOND = "lsi_second-link-secret";
const PASSWORD = "correct horse battery";
const VERIFY = "/api/v1/auth/link/verify";
const ACCEPT = "/api/v1/auth/link/accept";

let urls: string[] = [];
const record = ({ request }: { request: Request }) => {
	urls.push(request.url);
};

beforeEach(() => {
	urls = [];
	server.events.on("request:start", record);
});

afterEach(() => {
	server.events.removeListener("request:start", record);
	localStorage.clear();
	sessionStorage.clear();
});

const invite = {
	kind: "invite",
	username: "iryna.audit",
	role: "viewer",
	invited_by: "olena.k",
	expires_at: 0,
};

/** Both link routes; `calls` holds the bodies they received. */
function mockLink(
	options: {
		info?: Partial<typeof invite>;
		verify?: () => Response | undefined;
		accept?: () => Response | undefined;
	} = {},
) {
	const calls = { verify: [] as unknown[], accept: [] as unknown[] };
	server.use(
		http.post(VERIFY, async ({ request }) => {
			calls.verify.push(await request.json());
			return (
				options.verify?.() ?? HttpResponse.json({ ...invite, ...options.info })
			);
		}),
		http.post(ACCEPT, async ({ request }) => {
			calls.accept.push(await request.json());
			return options.accept?.() ?? new HttpResponse(null, { status: 204 });
		}),
	);
	return calls;
}

const notFound = () => apiError(404, "not_found", "not found");

function signInAs(username: string) {
	useSignedIn({ role: "viewer" });
	server.use(
		http.get("/api/v1/auth/session", () =>
			HttpResponse.json({
				username,
				csrf_token: "csrf-2",
				role: "viewer",
				scopes: ["hosts:read"],
			}),
		),
	);
}

async function fill(password = PASSWORD, confirm = password) {
	const user = userEvent.setup();
	await user.type(await screen.findByLabelText("Password"), password);
	await user.type(screen.getByLabelText("Confirm password"), confirm);
	await user.click(
		screen.getByRole("button", { name: "Set password and sign in" }),
	);
}

const heading = (name: string) =>
	screen.findByRole("heading", { level: 1, name });

const broken = () => heading("This link doesn't work");

/** Every address the router puts into history, the superseded ones included. */
function visited(router: ReturnType<typeof renderApp>["router"]) {
	const hrefs: string[] = [];
	router.history.subscribe(({ location }) => hrefs.push(location.href));
	return hrefs;
}

describe("join", () => {
	it("shows an invitation without using the link", async () => {
		useSignedOut();
		const calls = mockLink();
		renderApp(`/join#${TOKEN}`, true);

		await heading("Join Lodestore as iryna.audit");
		expect(
			screen.getByText(
				"olena.k invited you as a viewer. You can see hosts, jobs and snapshots, but not download or restore.",
			),
		).toBeInTheDocument();
		expect(screen.getByLabelText("Password")).toHaveAttribute(
			"autocomplete",
			"new-password",
		);
		expect(screen.getByLabelText("Confirm password")).toHaveAttribute(
			"autocomplete",
			"new-password",
		);
		expect(screen.getByText("At least 12 characters.")).toBeInTheDocument();
		expect(
			document.querySelector('input[autocomplete="username"]'),
		).toHaveValue("iryna.audit");
		expect(calls.verify).toEqual([{ token: TOKEN }]);
		expect(calls.accept).toEqual([]);
		expect(urls.join(" ")).toContain(VERIFY);
		expect(urls.join(" ")).not.toContain("lsi_");
	});

	it.each([
		[
			"admin",
			"olena.k invited you as an administrator. You can do everything, including managing users and repositories and deleting snapshots.",
		],
		[
			"operator",
			"olena.k invited you as an operator. You can run backups, change policies that keep all snapshots, and restore next to live data.",
		],
	])("says what the %s role gives", async (role, text) => {
		useSignedOut();
		mockLink({ info: { role } });
		renderApp(`/join#${TOKEN}`);

		expect(await screen.findByText(text)).toBeInTheDocument();
	});

	it("does not name an inviter the server does not know", async () => {
		useSignedOut();
		mockLink({ info: { invited_by: "" } });
		renderApp(`/join#${TOKEN}`);

		expect(
			await screen.findByText(/^You are invited as a viewer\./),
		).toBeInTheDocument();
	});

	it("shows a password reset", async () => {
		useSignedOut();
		mockLink({ info: { kind: "password_reset", username: "dmytro" } });
		renderApp(`/join#${TOKEN}`);

		await heading("Set a new password");
		expect(
			screen.getByText(`For dmytro on ${window.location.host}.`),
		).toBeInTheDocument();
	});

	it("answers a link that does not work with one screen", async () => {
		useSignedOut();
		mockLink({ verify: notFound });
		const { router } = renderApp(`/join#${TOKEN}`);

		await broken();
		expect(
			screen.getByText(
				"It was already used, has expired or was withdrawn. Ask an administrator of this server for a new one.",
			),
		).toBeInTheDocument();
		expect(screen.queryByLabelText("Password")).not.toBeInTheDocument();
		await userEvent.click(screen.getByRole("link", { name: "Go to sign in" }));
		await waitFor(() => expect(router.state.location.pathname).toBe("/login"));
	});

	it("shows the same screen without a token, asking the server nothing", async () => {
		useSignedOut();
		const calls = mockLink();
		renderApp("/join");

		await broken();
		expect(calls.verify).toEqual([]);
	});

	it("shows the same screen for a link that died before the submit", async () => {
		useSignedOut();
		mockLink({ accept: notFound });
		renderApp(`/join#${TOKEN}`);
		await fill();

		await broken();
	});

	it.each([
		["a short password", "elevenchars", "elevenchars"],
		["a mismatch", PASSWORD, `${PASSWORD}x`],
	])("sends nothing for %s", async (_, password, confirm) => {
		useSignedOut();
		const calls = mockLink();
		renderApp(`/join#${TOKEN}`);
		await fill(password, confirm);

		const field = confirm === password ? "Password" : "Confirm password";
		await waitFor(() =>
			expect(screen.getByLabelText(field)).toHaveAttribute(
				"aria-invalid",
				"true",
			),
		);
		expect(calls.accept).toEqual([]);
	});

	it.each([
		[429, "60", "Too many attempts. Try again in 60 seconds."],
		[503, "5", "The server is busy. Try again in 5 seconds."],
		[422, "", "Couldn't set the password. Password is too long. Try again."],
	])("keeps the form after a %i", async (status, retryAfter, text) => {
		useSignedOut();
		mockLink({
			accept: () =>
				HttpResponse.json(
					{ code: "x", message: "password is too long" },
					{ status, headers: { "Retry-After": retryAfter } },
				),
		});
		renderApp(`/join#${TOKEN}`);
		await fill();

		expect(await screen.findByText(text)).toBeInTheDocument();
		expect(screen.getByLabelText("Password")).toHaveValue("");
	});

	it.each([
		[429, "Too many attempts. Try again in 60 seconds."],
		[503, "The server is busy. Try again in 5 seconds."],
		[401, "Couldn't check the link. Sign in first. Try again."],
	])(
		"says why the link could not be checked, on a %i",
		async (status, text) => {
			useSignedOut();
			mockLink({ verify: () => apiError(status, "x", "sign in first") });
			const { router } = renderApp(`/join#${TOKEN}`);
			const hrefs = visited(router);

			expect(await screen.findByText(text)).toBeInTheDocument();
			expect(hrefs).toEqual([]);
		},
	);

	it("signs in, replaces the link in history and keeps the token nowhere", async () => {
		useSignedOut();
		const calls = mockLink({
			accept: () => {
				signInAs("iryna.audit");
				return undefined;
			},
		});
		const { router } = renderApp(`/join#${TOKEN}`);
		await fill();

		await waitFor(() => expect(router.state.location.pathname).toBe("/hosts"));
		expect(calls.accept).toEqual([{ token: TOKEN, password: PASSWORD }]);
		expect(calls.verify).toHaveLength(1);
		expect(router.history.length).toBe(1);
		expect(router.state.location.href).not.toContain("lsi_");
		expect(urls.join(" ")).not.toContain("lsi_");
		const stored = JSON.stringify({ ...localStorage, ...sessionStorage });
		expect(stored).not.toContain(TOKEN);
		expect(stored).not.toContain(PASSWORD);
	});

	it("opens for someone signed in as another user and forgets their data", async () => {
		useSignedIn();
		mockLink({
			accept: () => {
				signInAs("iryna.audit");
				return undefined;
			},
		});
		const { router, queryClient } = renderApp("/hosts");
		expect(await screen.findByText("admin")).toBeInTheDocument();
		queryClient.setQueryData(["left-by-the-previous-user"], "secret");

		router.history.push(`/join#${TOKEN}`);
		await fill();

		await waitFor(() => expect(router.state.location.pathname).toBe("/hosts"));
		expect(await screen.findByText("iryna.audit")).toBeInTheDocument();
		expect(screen.queryByText("admin")).not.toBeInTheDocument();
		expect(
			queryClient.getQueryData(["left-by-the-previous-user"]),
		).toBeUndefined();
	});

	it("opens on a fresh load with a session of another user", async () => {
		useSignedIn();
		mockLink();
		const { router } = renderApp(`/join#${TOKEN}`);

		await heading("Join Lodestore as iryna.audit");
		expect(screen.getByLabelText("Password")).toBeInTheDocument();
		expect(router.state.location.pathname).toBe("/join");
	});

	it("goes to /login without the token when accept answers 401", async () => {
		useSignedOut();
		mockLink({
			accept: () => apiError(401, "unauthorized", "authentication required"),
		});
		const { router } = renderApp(`/join#${TOKEN}`);
		await screen.findByLabelText("Password");
		const hrefs = visited(router);
		await fill();

		await waitFor(() => expect(router.state.location.pathname).toBe("/login"));
		expect(hrefs).toEqual(["/login"]);
		expect(router.history.length).toBe(1);
	});

	it("goes to /login when the session cannot be read after accept", async () => {
		useSignedOut();
		mockLink({
			accept: () => {
				server.use(
					http.get("/api/v1/auth/session", () =>
						apiError(503, "unavailable", "try later"),
					),
				);
				return undefined;
			},
		});
		const { router } = renderApp(`/join#${TOKEN}`);
		await fill();

		await waitFor(() => expect(router.state.location.pathname).toBe("/login"));
	});

	it("starts over for a second link opened in the same tab", async () => {
		useSignedOut();
		let dead = true;
		const calls = mockLink({ accept: () => (dead ? notFound() : undefined) });
		const { router } = renderApp(`/join#${TOKEN}`);
		await fill();
		await broken();

		dead = false;
		router.history.push(`/join#${SECOND}`);

		expect(await screen.findByLabelText("Password")).toHaveValue("");
		expect(calls.verify).toEqual([{ token: TOKEN }, { token: SECOND }]);
		await fill();
		await waitFor(() =>
			expect(calls.accept).toContainEqual({
				token: SECOND,
				password: PASSWORD,
			}),
		);
	});
});
