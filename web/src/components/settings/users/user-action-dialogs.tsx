import { useQueryClient } from "@tanstack/react-query";
import { ApiError } from "@/api/fetcher";
import { getListUsersQueryKey } from "@/api/gen/endpoints";
import { holds, sessionQuery } from "@/lib/session";

export const forbidden = (error: unknown) =>
	error instanceof ApiError && error.code === "forbidden";

/**
 * Reloads the list after a change. With `reread` the session is read first, so a
 * user who just lost the list does not ask for it again.
 */
export function useRefreshUsers() {
	const queryClient = useQueryClient();
	return async (reread: boolean) => {
		if (reread) {
			await queryClient.invalidateQueries({ queryKey: sessionQuery.queryKey });
			const session = queryClient.getQueryData(sessionQuery.queryKey);
			if (!holds(session, "users:read")) return;
		}
		await queryClient.invalidateQueries({ queryKey: getListUsersQueryKey() });
	};
}
