import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { HttpResponse, http } from "msw";
import { toast } from "sonner";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "@/api/fetcher";
import { failure, toastFailure } from "@/lib/failure";
import {
	apiError,
	auditRefusal,
	DISK_FULL,
	NOT_RECORDED,
	renderApp,
	useSignedIn,
	useSignedOut,
} from "@/test/app";
import { server } from "@/test/server";

const refused = (action?: string, message = NOT_RECORDED) =>
	new ApiError(503, "audit_unavailable", message, undefined, { action });

const shown = (error: unknown) =>
	render(<div>{failure(error, "Couldn't save. Try again.")}</div>).container;

afterEach(() => {
	// Sonner keeps its toasts between renders.
	toast.dismiss();
	sessionStorage.clear();
	vi.restoreAllMocks();
});

describe("failure", () => {
	it("names what did not happen and gives the server's text", () => {
		expect(shown(refused("policy.update")).textContent).toBe(
			`Policy not changed${NOT_RECORDED}`,
		);
	});

	it("draws the cross of a refusal", () => {
		expect(shown(refused("policy.update")).querySelector("svg")).not.toBeNull();
	});

	it.each([undefined, "something.new"])("names no action for %s", (action) => {
		shown(refused(action));
		expect(screen.getByText("Action not started")).toBeInTheDocument();
	});

	it("the_server_text_is_shown_as_it_is", () => {
		const usual = shown(refused("host.run")).textContent ?? "";
		expect(usual.split("Scheduled backups continue.")).toHaveLength(2);
		const full = shown(refused("host.run", DISK_FULL)).textContent ?? "";
		expect(full).toBe(`Backup not started${DISK_FULL}`);
		expect(full).not.toContain("backups");
	});

	it.each([
		new ApiError(503, "unavailable", "busy"),
		new Error("audit_unavailable"),
		undefined,
	])("leaves any other error's text as it was: %s", (error) => {
		expect(shown(error).textContent).toBe("Couldn't save. Try again.");
	});

	it("puts the title and the text apart in a toast", () => {
		const error = vi.spyOn(toast, "error").mockImplementation(() => 0);
		toastFailure(refused("job.rerun"), "Couldn't run it again.");
		expect(error).toHaveBeenLastCalledWith("Job not run again", {
			description: NOT_RECORDED,
			duration: 8000,
		});
		toastFailure(new ApiError(500, "internal", "boom"), "Couldn't run it.");
		expect(error).toHaveBeenLastCalledWith("Couldn't run it.");
	});
});

const PASSWORD = "correct horse battery";

/** The title and the server's text, and nothing of the usual failure. */
async function expectRefusal(title: string) {
	expect(await screen.findByText(title)).toBeInTheDocument();
	expect(screen.getByText(NOT_RECORDED)).toBeInTheDocument();
	expect(screen.queryByText(/Couldn't|Try again in/)).not.toBeInTheDocument();
}

describe("an audit refusal of the account actions", () => {
	it("sign in is not mistaken for a busy server", async () => {
		useSignedOut();
		server.use(
			http.post("/api/v1/auth/login", () => auditRefusal("auth.sign_in")),
		);
		renderApp("/login");
		const user = userEvent.setup();
		await user.type(await screen.findByLabelText("Username"), "admin");
		await user.type(screen.getByLabelText("Password"), PASSWORD);
		await user.click(screen.getByRole("button", { name: "Sign in" }));

		await expectRefusal("Not signed in");
		expect(screen.getByRole("button", { name: "Sign in" })).toBeEnabled();
	});

	it("is shown by the setup form", async () => {
		useSignedOut(true);
		server.use(
			http.post(
				"/api/v1/setup/verify",
				() => new HttpResponse(null, { status: 204 }),
			),
			http.post("/api/v1/setup", () => auditRefusal("auth.setup")),
		);
		renderApp("/setup?token=lsi_first");
		const user = userEvent.setup();
		await user.type(await screen.findByLabelText("Password"), PASSWORD);
		await user.type(screen.getByLabelText("Confirm password"), PASSWORD);
		await user.click(
			screen.getByRole("button", { name: "Create administrator" }),
		);

		await expectRefusal("Administrator not created");
	});

	it("is shown by the join page", async () => {
		useSignedOut();
		server.use(
			http.post("/api/v1/auth/link/verify", () =>
				HttpResponse.json({
					kind: "invite",
					username: "iryna",
					role: "viewer",
					invited_by: "olena",
					expires_at: 0,
				}),
			),
			http.post("/api/v1/auth/link/accept", () =>
				auditRefusal("auth.accept_link"),
			),
		);
		renderApp("/join#lsi_first");
		const user = userEvent.setup();
		await user.type(await screen.findByLabelText("Password"), PASSWORD);
		await user.type(screen.getByLabelText("Confirm password"), PASSWORD);
		await user.click(screen.getByRole("button", { name: /set password/i }));

		await expectRefusal("Password not set");
	});

	it("is shown by the password dialog", async () => {
		useSignedIn();
		server.use(
			http.get("/api/v1/tokens", () => HttpResponse.json([])),
			http.post("/api/v1/tokens", () =>
				apiError(403, "step_up_required", "password required"),
			),
			http.post("/api/v1/auth/step-up", () => auditRefusal("auth.step_up")),
		);
		renderApp("/settings/tokens");
		const user = userEvent.setup();
		await screen.findByRole("heading", { name: "API tokens", level: 1 });
		await user.click(
			screen.getAllByRole("button", { name: "Create token" })[0],
		);
		const form = await screen.findByRole("dialog", {
			name: "Create API token",
		});
		await user.type(within(form).getByLabelText("Name"), "ci");
		await user.click(
			within(form).getByRole("checkbox", { name: "policies:read" }),
		);
		await user.click(
			within(form).getByRole("button", { name: "Create token" }),
		);
		const dialog = await screen.findByRole("dialog", {
			name: "Confirm your password",
		});
		await user.type(within(dialog).getByLabelText("Password"), PASSWORD);
		await user.click(within(dialog).getByRole("button", { name: "Confirm" }));

		await expectRefusal("Password not confirmed");
	});

	it("is shown when signing out", async () => {
		useSignedIn();
		server.use(
			http.post("/api/v1/auth/logout", () => auditRefusal("auth.sign_out")),
		);
		renderApp("/overview");
		const user = userEvent.setup();
		await user.click(await screen.findByRole("button", { name: /admin/ }));
		await user.click(await screen.findByRole("menuitem", { name: "Sign out" }));

		await expectRefusal("Not signed out");
	});

	it("is shown instead of the public demo's first page", async () => {
		server.use(
			http.get("/api/v1/server/status", () =>
				HttpResponse.json({ setup_required: false, demo_mode: true }),
			),
			http.get("/api/v1/auth/session", () =>
				apiError(401, "unauthorized", "authentication required"),
			),
			http.post("/api/v1/auth/demo", () => auditRefusal("auth.sign_in")),
		);
		renderApp("/hosts");

		await expectRefusal("Not signed in");
	});
});
