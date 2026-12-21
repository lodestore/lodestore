import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { HttpResponse, http } from "msw";
import { afterEach, describe, expect, it } from "vitest";
import type {
	HostDetail,
	HostSources,
	SnapshotItem,
	WalDay,
} from "@/api/gen/model";
import { formatBytes, formatMoment, formatMonthDay } from "@/lib/format";
import { sourceTypeLabel } from "@/lib/source-type";
import { renderApp, useSignedIn } from "@/test/app";
import { PG_SYSID, pgGroup } from "@/test/pg";
import { server } from "@/test/server";

const HOST = "db010000-0000-4000-8000-000000000000";
const DAY_MS = 86_400_000;
const PAGE = 50;
const CLUSTER_REF = `postgres-cluster/${PG_SYSID}`;
const WAL_REF = `postgres-wal/${PG_SYSID}`;

globalThis.ResizeObserver ??= class {
	observe() {}
	unobserve() {}
	disconnect() {}
};
Element.prototype.hasPointerCapture ??= () => false;
Element.prototype.setPointerCapture ??= () => {};
Element.prototype.releasePointerCapture ??= () => {};
Element.prototype.scrollIntoView ??= () => {};

const startOfToday = new Date().setHours(0, 0, 0, 0);
const startOfYesterday = new Date(startOfToday - DAY_MS / 2).setHours(
	0,
	0,
	0,
	0,
);
const startOfTomorrow = new Date(startOfToday + DAY_MS * 1.5).setHours(
	0,
	0,
	0,
	0,
);

const host = {
	id: HOST,
	hostname: "db-01",
	os: "linux",
	arch: "amd64",
	distro: null,
	version: "0.1.0",
	status: "online",
	labels: [],
	repository_id: "repo-1",
	enrolled_at: Date.now() - 30 * DAY_MS,
	last_seen_at: Date.now() - 20_000,
	cert_not_after: Date.now() + 60 * DAY_MS,
	cert_issued_at: Date.now() - 30 * DAY_MS,
	next_renewal_at: Date.now() + 30 * DAY_MS,
	repository_name: "main",
	kernel: "6.8.0",
	uptime_s: 3_600,
	mounts: [],
	source_types: ["postgres"],
} as HostDetail;

function snapshot(over: Partial<SnapshotItem> = {}): SnapshotItem {
	return {
		id: "a1b2c3d4e5f60718293a4b5c6d7e8f90",
		hostname: "db-01",
		time: Date.now() - 7_200_000,
		paths: ["/etc"],
		tags: [],
		policy_name: "etc",
		policy_deleted: false,
		unreliable: false,
		received_at: Date.now() - 7_100_000,
		verified_by: "server",
		source_type: "files",
		source_label: null,
		incomplete: false,
		errors_total: 0,
		warnings_total: 0,
		stats: {
			bytes_added: 100,
			bytes_read: 2048,
			bytes_total: 2048,
			dirs: 1,
			files_new: 2,
			files_changed: 0,
			files_unchanged: 1,
		},
		...over,
	};
}

const baseBackup = (over: Partial<SnapshotItem> = {}) =>
	snapshot({
		id: "cc00000011112222",
		source_type: "postgres-cluster",
		source_ref: CLUSTER_REF,
		source_label: "postgres-16",
		policy_name: "pg-physical",
		received_at: Date.now() - 3_600_000,
		paths: [],
		...over,
	});

function walDay(over: Partial<WalDay> = {}): WalDay {
	return {
		batches: 862,
		bytes_total: 5_368_709_120,
		day: "today",
		first_time: startOfToday,
		from: startOfToday,
		last_received_at: Date.now() - 60_000,
		last_time: Date.now() - 60_000,
		policy_name: "pg-physical",
		source_ref: WAL_REF,
		sysid: PG_SYSID,
		to: startOfTomorrow,
		...over,
	};
}

const yesterday = () =>
	walDay({
		batches: 1_412,
		bytes_total: 10_737_418_240,
		day: "yesterday",
		from: startOfYesterday,
		to: startOfToday,
		last_received_at: Date.now() - 2 * 3_600_000,
	});

const batch = (i: number) =>
	snapshot({
		id: `b${String(i).padStart(7, "0")}00000000`,
		source_type: "postgres-wal",
		source_ref: WAL_REF,
		source_label: "WAL batch",
		policy_name: "pg-physical",
		received_at: Date.now() - i * 1_000,
		paths: [],
	});

let queries: URLSearchParams[] = [];

interface Mocks {
	items?: SnapshotItem[];
	walDays?: WalDay[];
	groups?: boolean;
	batches?: number;
	counts?: { source_type: string; count: number }[];
}

function mock({
	items = [],
	walDays = [],
	groups = true,
	batches = 0,
	counts = [{ source_type: "postgres-cluster", count: items.length }],
}: Mocks) {
	queries = [];
	server.use(
		http.get(`/api/v1/hosts/${HOST}`, () => HttpResponse.json(host)),
		http.get(`/api/v1/hosts/${HOST}/policies`, () => HttpResponse.json([])),
		http.get(`/api/v1/hosts/${HOST}/sources`, () =>
			HttpResponse.json({
				collected_at: Date.now(),
				truncated: false,
				scope: null,
				groups: groups ? [pgGroup()] : [],
				items: [],
				files: { paths: [], policies: [], last_snapshot_at: null },
			} as HostSources),
		),
		http.get(`/api/v1/hosts/${HOST}/snapshots`, ({ request }) => {
			const params = new URL(request.url).searchParams;
			queries.push(params);
			const page = Number(params.get("page") ?? 1);
			if (params.get("source_type") === "postgres-wal") {
				const all = Array.from({ length: batches }, (_, i) => batch(i + 1));
				return HttpResponse.json({
					items: all.slice((page - 1) * PAGE, page * PAGE),
					page,
					page_size: PAGE,
					total: batches,
					source_counts: counts,
					wal_days: [],
				});
			}
			const folded = params.get("fold_wal") === "true";
			return HttpResponse.json({
				items,
				page,
				page_size: PAGE,
				total: items.length,
				source_counts: counts,
				wal_days: folded ? walDays : [],
			});
		}),
	);
}

async function openSnapshots(mocks: Mocks, search = "") {
	mock(mocks);
	useSignedIn();
	renderApp(`/hosts/${HOST}?tab=snapshots${search}`);
	await screen.findByRole("heading", { level: 1, name: "db-01" });
}

const rowsOf = (table: HTMLElement) =>
	within(table).getAllByRole("row").slice(1);

describe("snapshots tab: WAL days", () => {
	afterEach(() => {
		queries = [];
	});

	it("folds the batches into one row per day, newest first", async () => {
		await openSnapshots({
			items: [baseBackup(), snapshot()],
			walDays: [walDay(), yesterday()],
		});
		const table = await screen.findByRole("table");
		await waitFor(() => expect(rowsOf(table)).toHaveLength(4));
		await waitFor(() =>
			expect(rowsOf(table)[0]).toHaveTextContent("WAL · postgres:5432"),
		);
		const [today, base, files, past] = rowsOf(table);
		expect(today).toHaveTextContent(`${formatMoment(startOfToday)} → now`);
		expect(today).toHaveTextContent("WAL · postgres:5432");
		expect(today).toHaveTextContent("862 batches · pg-physical");
		expect(today).toHaveTextContent(formatBytes(5_368_709_120));
		expect(base).toHaveTextContent("postgres:5432 · base backup");
		expect(files).toHaveTextContent("a1b2c3d4");
		expect(past).toHaveTextContent(formatMonthDay(startOfYesterday));
		expect(past).toHaveTextContent("1,412 batches · pg-physical");
		const folded = queries.find((q) => q.get("fold_wal") === "true");
		expect(folded?.get("tz")).toBe(
			Intl.DateTimeFormat().resolvedOptions().timeZone,
		);
	});

	it("shows the cluster labels in full and still truncates other sources", async () => {
		await openSnapshots({
			items: [baseBackup(), snapshot()],
			walDays: [walDay()],
		});
		const table = await screen.findByRole("table");
		const all = (text: string) => within(table).getAllByText(text);
		await waitFor(() =>
			expect(all("postgres:5432 · base backup")).toHaveLength(2),
		);
		const cluster = [
			...all("postgres:5432 · base backup"),
			...all("WAL · postgres:5432"),
			...all("862 batches · pg-physical"),
		];
		expect(cluster).toHaveLength(5);
		for (const label of cluster) {
			expect(label).not.toHaveClass("truncate");
			expect(label).toHaveClass("whitespace-normal", "wrap-break-word");
		}
		const files = within(rowsOf(table)[2]);
		for (const label of [
			...files.getAllByText("etc"),
			...files.getAllByText(sourceTypeLabel("files")),
		]) {
			expect(label).toHaveClass("truncate");
		}
	});

	it("does not fold when a source type is selected", async () => {
		await openSnapshots(
			{
				items: [baseBackup()],
				walDays: [walDay()],
				counts: [
					{ source_type: "files", count: 1 },
					{ source_type: "postgres", count: 1 },
				],
			},
			"&type=postgres",
		);
		await screen.findByText("cc000000");
		expect(queries.length).toBeGreaterThan(0);
		for (const q of queries) {
			expect(q.get("source_type")).toBe("postgres");
			expect(q.has("fold_wal")).toBe(false);
			expect(q.has("tz")).toBe(false);
		}
	});

	it("names the cluster generically when the host no longer lists it", async () => {
		await openSnapshots({
			items: [baseBackup()],
			walDays: [walDay()],
			groups: false,
		});
		const table = await screen.findByRole("table");
		await waitFor(() =>
			expect(table).toHaveTextContent("WAL · PostgreSQL cluster"),
		);
		expect(table).toHaveTextContent("postgres-16 · base backup");
	});

	it("shows the table when only WAL days exist and the empty state when nothing does", async () => {
		await openSnapshots({ walDays: [walDay()], counts: [] });
		const table = await screen.findByRole("table");
		expect(table).toHaveTextContent("862 batches");
		expect(screen.queryByText("No snapshots yet")).not.toBeInTheDocument();
	});

	it("keeps the empty state with no snapshots and no WAL days", async () => {
		await openSnapshots({ counts: [] });
		expect(await screen.findByText("No snapshots yet")).toBeInTheDocument();
	});

	it("labels the cluster type", () => {
		expect(sourceTypeLabel("postgres-cluster")).toBe("PostgreSQL cluster");
	});

	it("expands a day into batches and pages through them", async () => {
		await openSnapshots({ walDays: [yesterday()], batches: 120, counts: [] });
		const label = `Show the WAL batches of ${formatMonthDay(startOfYesterday)}`;
		const toggle = await screen.findByRole("button", { name: label });
		expect(toggle).toHaveAttribute("aria-expanded", "false");

		await userEvent.click(toggle);
		expect(
			screen.getByRole("button", {
				name: `Hide the WAL batches of ${formatMonthDay(startOfYesterday)}`,
			}),
		).toHaveAttribute("aria-expanded", "true");
		expect(await screen.findByText("b0000001")).toBeInTheDocument();
		const request = queries.find(
			(q) => q.get("source_type") === "postgres-wal",
		);
		expect(request?.get("source_ref")).toBe(WAL_REF);
		expect(request?.get("from")).toBe(String(startOfYesterday));
		expect(request?.get("to")).toBe(String(startOfToday));
		expect(request?.get("page")).toBe("1");

		const summary = await screen.findByText("Showing 1–50 of 120");
		const bar = summary.closest("tr") as HTMLElement;
		await userEvent.click(within(bar).getByRole("button", { name: "Next" }));
		expect(
			await screen.findByText("Showing 51–100 of 120"),
		).toBeInTheDocument();
		expect(screen.getByText("b0000051")).toBeInTheDocument();
		expect(
			queries.some((q) => q.get("source_type") && q.get("page") === "2"),
		).toBe(true);

		await userEvent.click(
			screen.getByRole("button", {
				name: `Hide the WAL batches of ${formatMonthDay(startOfYesterday)}`,
			}),
		);
		expect(screen.queryByText("b0000051")).not.toBeInTheDocument();
	});

	it("reports a failed expansion and retries", async () => {
		await openSnapshots({ walDays: [yesterday()], batches: 2, counts: [] });
		server.use(
			http.get(`/api/v1/hosts/${HOST}/snapshots`, ({ request }) =>
				new URL(request.url).searchParams.get("source_type") === "postgres-wal"
					? HttpResponse.json({ code: "x", message: "boom" }, { status: 500 })
					: HttpResponse.json({
							items: [],
							page: 1,
							page_size: PAGE,
							total: 0,
							source_counts: [],
							wal_days: [yesterday()],
						}),
			),
		);
		await userEvent.click(
			await screen.findByRole("button", { name: /^Show the WAL batches of/ }),
		);
		expect(
			await screen.findByText(/Couldn't load snapshots\./),
		).toBeInTheDocument();
		expect(
			screen.getByRole("button", { name: "Retry loading" }),
		).toBeInTheDocument();
	});
});
