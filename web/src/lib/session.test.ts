import { describe, expect, it } from "vitest";
import { holds, safeNext } from "./session";

describe("holds", () => {
	it("answers from the session's scopes, and no before it is loaded", () => {
		const session = {
			username: "vera",
			csrf_token: "c",
			role: "viewer" as const,
			scopes: ["hosts:read"],
		};
		expect(holds(session, "hosts:read")).toBe(true);
		expect(holds(session, "repos:write")).toBe(false);
		expect(holds(undefined, "hosts:read")).toBe(false);
	});

	it("shows a demo visitor every action but the users and the audit log", () => {
		const session = {
			username: "admin",
			csrf_token: "c",
			role: "demo" as const,
			scopes: ["hosts:read"],
		};
		expect(holds(session, "repos:write")).toBe(true);
		expect(holds(session, "restore:in-place")).toBe(true);
		expect(holds(session, "users:read")).toBe(false);
		expect(holds(session, "users:write")).toBe(false);
		expect(holds(session, "audit:read")).toBe(false);
	});
});

describe("safeNext", () => {
	it.each(["/hosts", "/hosts?tab=jobs", "/%2F/x"])("keeps %s", (next) => {
		expect(safeNext(next)).toBe(next);
	});

	it.each([
		"//evil.example",
		"/\\evil.example",
		"/\t/evil.example",
		"/\n/evil.example",
		"/\r/evil.example",
		"https://evil.example",
		"hosts",
		undefined,
		42,
	])("drops %j", (next) => {
		expect(safeNext(next)).toBeUndefined();
	});
});
