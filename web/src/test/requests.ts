import { afterEach } from "vitest";
import { server } from "./server";

/** The paths of the requests sent from now until the test ends. */
export function recordRequests() {
	const paths: string[] = [];
	const record = ({ request }: { request: Request }) => {
		paths.push(new URL(request.url).pathname);
	};
	server.events.on("request:start", record);
	afterEach(() => server.events.removeListener("request:start", record));
	return paths;
}
