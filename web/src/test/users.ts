import { HttpResponse, http } from "msw";
import type { ApiTokenItem, UserItem } from "@/api/gen/model";
import { server } from "./server";

export const HOUR = 3_600_000;
export const DAY = 24 * HOUR;
export const LINK = "https://backup.example.com/join#lsi_7Qm2xV9dKfR4tY8wZ1cN";

export function makeUser(
	username: string,
	over: Partial<UserItem> = {},
): UserItem {
	return {
		id: `id-${username}`,
		username,
		role: "operator",
		state: "active",
		link_expires_at: null,
		last_sign_in_at: Date.now() - DAY,
		api_tokens: 0,
		...over,
	};
}

/** The signed-in user of `useSignedIn` is `admin`. */
export const me = makeUser("admin", { role: "admin", api_tokens: 3 });

const link = () => ({ url: LINK, expires_at: Date.now() + 3 * DAY });

export function mockUsers(initial: UserItem[], tokens: ApiTokenItem[] = []) {
	let items = initial;
	const calls: { method: string; path: string; body?: unknown }[] = [];
	const record = async (request: Request) => {
		const text = await request.clone().text();
		calls.push({
			method: request.method,
			path: new URL(request.url).pathname.replace("/api/v1/users", ""),
			body: text ? JSON.parse(text) : undefined,
		});
	};
	const change = (id: unknown, over: Partial<UserItem>) => {
		items = items.map((u) => (u.id === id ? { ...u, ...over } : u));
	};
	const done = () => new HttpResponse(null, { status: 204 });
	server.use(
		http.get("/api/v1/users", () => HttpResponse.json(items)),
		http.get("/api/v1/tokens", () => HttpResponse.json(tokens)),
		http.post("/api/v1/users", async ({ request }) => {
			await record(request);
			const { username, role } = (await request.json()) as Pick<
				UserItem,
				"username" | "role"
			>;
			const user = makeUser(username, {
				role,
				state: "invited",
				link_expires_at: link().expires_at,
				last_sign_in_at: null,
			});
			items = [...items, user];
			return HttpResponse.json({ user, link: link() }, { status: 201 });
		}),
		http.post("/api/v1/users/:id/invite", async ({ request }) => {
			await record(request);
			return HttpResponse.json(link());
		}),
		http.post("/api/v1/users/:id/password-reset", async ({ request }) => {
			await record(request);
			return HttpResponse.json(link());
		}),
		http.put("/api/v1/users/:id/role", async ({ request, params }) => {
			await record(request);
			const { role } = (await request.json()) as Pick<UserItem, "role">;
			change(params.id, { role, link_expires_at: null });
			return done();
		}),
		http.post("/api/v1/users/:id/disable", async ({ request, params }) => {
			await record(request);
			change(params.id, { state: "disabled" });
			return done();
		}),
		http.post("/api/v1/users/:id/enable", async ({ request, params }) => {
			await record(request);
			change(params.id, { state: "active" });
			return done();
		}),
		http.delete("/api/v1/users/:id", async ({ request, params }) => {
			await record(request);
			items = items.filter((u) => u.id !== params.id);
			return done();
		}),
	);
	return calls;
}
