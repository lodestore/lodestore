import {
	type QueryClient,
	queryOptions,
	useQuery,
} from "@tanstack/react-query";
import { redirect } from "@tanstack/react-router";
import { ApiError, setCsrfToken } from "@/api/fetcher";
import {
	authDemo,
	getInfoQueryOptions,
	getListRepositoriesQueryOptions,
	getSessionQueryOptions,
	getStatusQueryOptions,
	session,
} from "@/api/gen/endpoints";
import type { Scope, SessionInfo } from "@/api/gen/model";

export const sessionQuery = queryOptions({
	...getSessionQueryOptions({ query: { retry: false, staleTime: Infinity } }),
	queryFn: async ({ signal }) => {
		const current = await session(undefined, signal);
		setCsrfToken(current.csrf_token);
		return current;
	},
});

/** Every right a route can ask for: the token scopes and the session-only ones. */
export type AnyScope =
	| Scope
	| "repos:read"
	| "repos:write"
	| "settings:read"
	| "settings:write"
	| "catalog:write"
	| "tokens:read"
	| "tokens:write"
	| "hosts:enroll"
	| "restore:preview"
	| "users:read"
	| "users:write";

/**
 * The demo shows every action except managing users and reading the audit log,
 * which holds other visitors' addresses; the server refuses them.
 */
export function holds(session: SessionInfo | undefined, scope: AnyScope) {
	if (
		session?.role === "demo" &&
		!scope.startsWith("users:") &&
		scope !== "audit:read"
	)
		return true;
	return session?.scopes.includes(scope) ?? false;
}

export function useSession() {
	return useQuery(sessionQuery).data;
}

export function useCan() {
	const session = useSession();
	return (scope: AnyScope) => holds(session, scope);
}

export const statusQuery = getStatusQueryOptions({
	query: { retry: false, staleTime: 30_000 },
});

export const infoQuery = getInfoQueryOptions({
	query: { staleTime: 5 * 60_000 },
});

export const repositoriesQuery = getListRepositoriesQueryOptions({
	query: { staleTime: 30_000 },
});

export function isSetupRequired(error: unknown) {
	return (
		error instanceof ApiError &&
		error.status === 409 &&
		error.code === "setup_required"
	);
}

export function isSignedOut(error: unknown) {
	return (
		(error instanceof ApiError && error.status === 401) ||
		isSetupRequired(error)
	);
}

async function enterDemo(queryClient: QueryClient) {
	await authDemo();
	await queryClient.fetchQuery(sessionQuery);
}

export async function requireSession(
	queryClient: QueryClient,
	location: { href: string },
) {
	const toLogin = () =>
		redirect({
			to: "/login",
			search: { next: location.href, expired: undefined },
		});
	let demo = false;
	if (queryClient.getQueryData(sessionQuery.queryKey) === undefined) {
		const status = await queryClient
			.fetchQuery({ ...statusQuery, staleTime: 0 })
			.catch(() => null);
		if (status?.setup_required) throw toLogin();
		demo = status?.demo_mode === true;
	}
	try {
		await queryClient.ensureQueryData(sessionQuery);
	} catch (error) {
		if (!isSignedOut(error)) throw error;
		if (!demo) throw toLogin();
		await enterDemo(queryClient);
	}
}

export async function redirectIfSignedIn(queryClient: QueryClient) {
	let demo = false;
	try {
		const status = await queryClient.fetchQuery(statusQuery);
		if (status.setup_required) return;
		demo = status.demo_mode === true;
	} catch (error) {
		console.debug("Could not read the server status", error);
	}
	const cached = queryClient.getQueryState(sessionQuery.queryKey);
	if (
		!demo &&
		isSignedOut(cached?.error) &&
		Date.now() - (cached?.errorUpdatedAt ?? 0) < 5_000
	) {
		return;
	}
	try {
		await queryClient.fetchQuery(sessionQuery);
	} catch (error) {
		if (!demo || !isSignedOut(error)) return;
		await enterDemo(queryClient);
	}
	throw redirect({ to: "/hosts" });
}

export function safeNext(next: unknown) {
	return typeof next === "string" && /^\/(?![/\\])\P{Cc}*$/u.test(next)
		? next
		: undefined;
}
