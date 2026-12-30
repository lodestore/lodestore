import { screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { renderApp, useSignedIn } from "@/test/app";
import { server } from "@/test/server";

afterEach(() => server.events.removeAllListeners());

function recordRequests() {
	const paths: string[] = [];
	server.events.on("request:start", ({ request }) => {
		paths.push(new URL(request.url).pathname);
	});
	return paths;
}

const tabNames = () =>
	within(screen.getByRole("tablist", { name: "Settings sections" }))
		.getAllByRole("tab")
		.map((tab) => tab.textContent);

describe("a page the role does not open", () => {
	for (const path of [
		"/settings/notifications",
		"/settings/notifications/new",
		"/settings/notifications/x",
	]) {
		it(`explains the refusal on ${path} and asks for nothing`, async () => {
			useSignedIn({ role: "viewer" });
			const paths = recordRequests();
			const { router } = renderApp(path);

			const alert = await screen.findByRole("alert");
			expect(alert).toHaveTextContent(
				"Your role does not include the settings:read scope.",
			);
			expect(
				within(alert).getByRole("link", { name: "Go to Overview" }),
			).toHaveAttribute("href", "/overview");
			expect(
				screen.getByRole("heading", {
					level: 1,
					name: /Notifications|channel/,
				}),
			).toBeInTheDocument();
			expect(router.state.location.pathname).toBe(path);
			expect(screen.queryByRole("button", { name: "Add channel" })).toBeNull();
			expect(paths.filter((p) => p.includes("/notifications"))).toEqual([]);
		});
	}
});

describe("settings tabs by role", () => {
	for (const [role, tabs] of [
		[
			"admin",
			[
				"Repositories",
				"Notifications",
				"Users",
				"API tokens",
				"Audit log",
				"Account",
			],
		],
		["operator", ["Repositories", "API tokens", "Account"]],
		["viewer", ["Repositories", "API tokens", "Account"]],
	] as const) {
		it(`shows ${role} the sections the role opens`, async () => {
			useSignedIn({ role });
			renderApp("/settings/tokens");
			await screen.findByRole("tablist", { name: "Settings sections" });
			expect(tabNames()).toEqual([...tabs]);
		});
	}
});
