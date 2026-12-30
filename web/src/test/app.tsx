import { QueryClient } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { render, waitFor } from "@testing-library/react";
import { HttpResponse, http } from "msw";
import { StrictMode } from "react";
import { afterEach, expect } from "vitest";
import { createAppRouter } from "@/router";
import { server } from "./server";

export const repository = {
	id: "repo-1",
	name: "main",
	backend: "s3",
	guarantee_level: "create_only_enforced",
	guarantee_accepted: "create_only_enforced",
	guarantee_checked_at: null,
	guarantee_notes: [],
	location_display: "s3://bucket/prefix",
	hosts_count: 0,
	agent_key_state: "verified",
	cleanup: { state: "off", at: null },
};

export const serverInfo = {
	version: "0.1.0",
	unlock_key_source: "env",
	public_url: "http://localhost:8080",
	grpc_public_address: "backup.example.com:8443",
	agent_arches: ["x86_64"],
	project_key: "RWR4L6XuZIijjGDS/pggnqvsOKeXTnAUspdDGzyF983eIpcnS+mKEREI",
	demo_mode: false,
};

export function apiError(status: number, code: string, message: string) {
	return HttpResponse.json({ code, message }, { status });
}

export const DISK_FULL =
	"The server could not write this action to the audit log: the database disk is full. Free up space, then try again.";
export const NOT_RECORDED =
	"The server could not write this action to the audit log. Check the server log, then try again. Scheduled backups continue.";

/** The 503 of an action the server could not record. */
export function auditRefusal(action: string, message = NOT_RECORDED) {
	return HttpResponse.json(
		{ code: "audit_unavailable", action, message },
		{ status: 503 },
	);
}

const viewerScopes = [
	"hosts:read",
	"policies:read",
	"jobs:read",
	"metrics:read",
	"snapshots:read",
	"repos:read",
	"tokens:read",
	"tokens:write",
];

export const roleScopes = {
	admin: [
		"hosts:read",
		"hosts:write",
		"alerts:write",
		"agents:update",
		"policies:read",
		"policies:write",
		"hooks:write",
		"jobs:read",
		"jobs:run",
		"metrics:read",
		"snapshots:read",
		"snapshots:delete",
		"restore:download",
		"restore:host",
		"restore:in-place",
		"restore:guest",
		"restore:guest-in-place",
		"restore:db",
		"restore:db-in-place",
		"repos:read",
		"repos:write",
		"settings:read",
		"settings:write",
		"catalog:write",
		"tokens:read",
		"tokens:write",
		"hosts:enroll",
		"restore:preview",
		"users:read",
		"users:write",
		"audit:read",
	],
	operator: [
		...viewerScopes,
		"alerts:write",
		"policies:write",
		"jobs:run",
		"restore:download",
		"restore:host",
		"restore:guest",
		"restore:db",
		"restore:preview",
	],
	viewer: viewerScopes,
	demo: [
		"hosts:read",
		"policies:read",
		"jobs:read",
		"snapshots:read",
		"restore:download",
		"repos:read",
		"settings:read",
		"tokens:read",
		"restore:preview",
	],
};

export function useSignedIn(
	options: {
		repositories?: unknown[];
		info?: Partial<typeof serverInfo>;
		csrf?: string;
		role?: keyof typeof roleScopes;
	} = {},
) {
	const role = options.role ?? "admin";
	server.use(
		http.get("/api/v1/auth/session", () =>
			HttpResponse.json({
				username: "admin",
				csrf_token: options.csrf ?? "csrf-1",
				role,
				scopes: roleScopes[role],
			}),
		),
		http.get("/api/v1/server/status", () =>
			HttpResponse.json({ setup_required: false, demo_mode: false }),
		),
		http.get("/api/v1/server/info", () =>
			HttpResponse.json({ ...serverInfo, ...options.info }),
		),
		http.get("/api/v1/repositories", () =>
			HttpResponse.json(options.repositories ?? [repository]),
		),
	);
}

export function useSignedOut(setupRequired = false) {
	server.use(
		http.get("/api/v1/auth/session", () =>
			apiError(401, "unauthorized", "authentication required"),
		),
		http.get("/api/v1/server/status", () =>
			HttpResponse.json({ setup_required: setupRequired, demo_mode: false }),
		),
	);
}

const mounted: [ReturnType<typeof createAppRouter>, HTMLElement][] = [];

// Runs before cleanup() in setup.ts (after-hooks run in reverse order): a load still running at unmount resumes after jsdom teardown.
afterEach(async () => {
	await waitFor(() => {
		for (const [router, container] of mounted) {
			if (container.isConnected) expect(router.state.status).toBe("idle");
		}
	});
	mounted.length = 0;
});

export function renderApp(path: string, strict = false) {
	window.matchMedia ??= ((query: string) => ({
		matches: false,
		media: query,
		addEventListener: () => {},
		removeEventListener: () => {},
	})) as unknown as typeof window.matchMedia;
	const queryClient = new QueryClient({
		defaultOptions: { queries: { retry: false } },
	});
	const router = createAppRouter(
		createMemoryHistory({ initialEntries: [path] }),
		queryClient,
	);
	const tree = <RouterProvider router={router} />;
	const { container } = render(strict ? <StrictMode>{tree}</StrictMode> : tree);
	mounted.push([router, container]);
	return { router, queryClient };
}
