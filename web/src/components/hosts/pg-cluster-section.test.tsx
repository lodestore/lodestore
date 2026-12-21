import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { HttpResponse, http } from "msw";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type {
	HostDetail,
	HostSources,
	RecoveryWindowDto,
	SourceGroup,
} from "@/api/gen/model";
import { PgClusterSection } from "@/components/hosts/pg-cluster-section";
import { formatMoment } from "@/lib/format";
import { renderApp, useSignedIn } from "@/test/app";
import {
	at,
	mockRecoveryWindow,
	PG_NOW,
	pgGroup,
	recoveryWindow,
} from "@/test/pg";
import { server } from "@/test/server";

const ID = "db010000-0000-4000-8000-000000000000";

globalThis.ResizeObserver ??= class {
	observe() {}
	unobserve() {}
	disconnect() {}
};

const makeHost = (): HostDetail =>
	({
		id: ID,
		hostname: "db-01",
		os: "linux",
		arch: "amd64",
		distro: null,
		version: "0.1.0",
		status: "online",
		labels: [],
		repository_id: "repo-1",
		enrolled_at: PG_NOW - 30 * 86_400_000,
		last_seen_at: PG_NOW - 20_000,
		cert_not_after: PG_NOW + 60 * 86_400_000,
		cert_issued_at: PG_NOW - 30 * 86_400_000,
		next_renewal_at: PG_NOW + 30 * 86_400_000,
		repository_name: "main",
		kernel: "6.8.0",
		uptime_s: 3_600,
		mounts: [],
		source_types: ["postgres"],
	}) as HostDetail;

function sourcesWith(...groups: SourceGroup[]): HostSources {
	return {
		collected_at: PG_NOW - 180_000,
		truncated: false,
		scope: null,
		groups,
		items: [],
		files: { paths: ["/etc"], policies: ["daily"], last_snapshot_at: null },
	} as HostSources;
}

async function openSources(
	groups: SourceGroup[],
	window?: RecoveryWindowDto | number,
) {
	const host = makeHost();
	useSignedIn();
	server.use(
		http.get(`/api/v1/hosts/${ID}`, () => HttpResponse.json(host)),
		http.get(`/api/v1/hosts/${ID}/sources`, () =>
			HttpResponse.json(sourcesWith(...groups)),
		),
	);
	if (window !== undefined) mockRecoveryWindow(ID, window);
	const app = renderApp(`/hosts/${ID}?tab=sources`);
	await screen.findByRole("heading", { level: 1, name: "db-01" });
	return app;
}

function renderSection(onRestoreToMoment?: () => void) {
	const queryClient = new QueryClient({
		defaultOptions: { queries: { retry: false } },
	});
	render(
		<QueryClientProvider client={queryClient}>
			<PgClusterSection
				host={makeHost()}
				group={pgGroup()}
				onRestoreToMoment={onRestoreToMoment}
			/>
		</QueryClientProvider>,
	);
}

const section = () => screen.findByRole("region", { name: /postgres:5432/ });

beforeEach(() => {
	vi.setSystemTime(PG_NOW);
});

afterEach(() => {
	vi.useRealTimers();
});

describe("PostgreSQL cluster section on the Sources tab", () => {
	it("names the cluster and states the facts of the window", async () => {
		await openSources([pgGroup()], recoveryWindow());
		const box = within(await section());

		expect(
			box.getByRole("heading", { name: "postgres:5432 · PostgreSQL 16.4" }),
		).toBeInTheDocument();
		expect(
			box.getByText("Whole cluster with WAL · pg-physical policy"),
		).toBeInTheDocument();
		await box.findByText(formatMoment(at(11, 1)));
		expect(box.getByText("Restorable to").nextSibling).toHaveTextContent(
			"40 seconds ago",
		);
		expect(box.getByText("Gaps").nextSibling).toHaveTextContent("1");
		expect(box.getByText("Base backups").nextSibling).toHaveTextContent("8");
	});

	it("has no Restore to a moment button on the Sources tab", async () => {
		await openSources([pgGroup()], recoveryWindow());
		await section();
		await screen.findByText(formatMoment(at(11, 1)));
		expect(
			screen.queryByRole("button", { name: "Restore to a moment" }),
		).not.toBeInTheDocument();
	});

	it("shows no section without a cluster id, without a physical policy or for MySQL", async () => {
		await openSources([
			pgGroup({ server_id: null }),
			pgGroup({ id: "postgres:5433", port: 5433, physical_policies: [] }),
			pgGroup({ id: "mysql:3306", source_type: "mysql", port: 3306 }),
		]);
		await screen.findByRole("table");
		expect(
			screen.queryByRole("region", { name: /postgres|mysql/ }),
		).not.toBeInTheDocument();
	});

	it("shows skeletons until the window arrives", async () => {
		let release: () => void = () => {};
		const gate = new Promise<void>((resolve) => {
			release = resolve;
		});
		const host = makeHost();
		useSignedIn();
		server.use(
			http.get(`/api/v1/hosts/${ID}`, () => HttpResponse.json(host)),
			http.get(`/api/v1/hosts/${ID}/sources`, () =>
				HttpResponse.json(sourcesWith(pgGroup())),
			),
			http.get(
				`/api/v1/hosts/${ID}/postgres/:sysid/recovery-window`,
				async () => {
					await gate;
					return HttpResponse.json(recoveryWindow());
				},
			),
		);
		renderApp(`/hosts/${ID}?tab=sources`);
		const box = within(await section());
		expect(box.queryByText("Restorable from")).not.toBeInTheDocument();
		release();
		await box.findByText("Restorable from");
	});

	it("reports a failed load and retries on request", async () => {
		const user = userEvent.setup();
		await openSources([pgGroup()], 500);
		const box = within(await section());
		await box.findByText("Couldn't load the recovery window");

		mockRecoveryWindow(ID, recoveryWindow());
		await user.click(
			box.getByRole("button", { name: "Retry loading the recovery window" }),
		);
		await box.findByText("Restorable from");
	});

	it("renders the restore button only with a handler", async () => {
		mockRecoveryWindow(ID, recoveryWindow());
		renderSection();
		await screen.findByText("Restorable from");
		expect(
			screen.queryByRole("button", { name: "Restore to a moment" }),
		).not.toBeInTheDocument();
	});

	it("calls the handler of the restore button", async () => {
		const user = userEvent.setup();
		const open = vi.fn();
		mockRecoveryWindow(ID, recoveryWindow());
		renderSection(open);
		const button = screen.getByRole("button", { name: "Restore to a moment" });
		await waitFor(() => expect(button).toBeEnabled());
		await user.click(button);
		expect(open).toHaveBeenCalledOnce();
	});
});
