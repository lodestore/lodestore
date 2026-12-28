import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { HttpResponse, http } from "msw";
import { beforeEach, describe, expect, it } from "vitest";
import type {
	FleetHost,
	HostDetail,
	HostPolicy,
	JobSummary,
	SnapshotItem,
} from "@/api/gen/model";
import { renderApp, useSignedIn } from "@/test/app";
import { alertFixture, fleetHost, useAlerts } from "@/test/fleet";
import { server } from "@/test/server";

const DAY = 86_400_000;

globalThis.ResizeObserver ??= class {
	observe() {}
	unobserve() {}
	disconnect() {}
};

function makeDetail(name: string, over: Partial<HostDetail> = {}): HostDetail {
	return {
		id: `${name.replace(/\W/g, "").padEnd(8, "0")}-0000-4000-8000-000000000000`,
		hostname: name,
		os: "linux",
		arch: "arm64",
		distro: null,
		version: "0.1.0",
		status: "online",
		labels: [],
		repository_id: "repo-1",
		enrolled_at: Date.now() - 30 * DAY,
		last_seen_at: Date.now() - 20_000,
		cert_not_after: Date.now() + 60 * DAY,
		cert_issued_at: Date.now() - 30 * DAY,
		next_renewal_at: Date.now() + 30 * DAY,
		repository_name: "main",
		kernel: "6.8.0-45-generic",
		uptime_s: 3 * 86_400 + 4 * 3_600,
		mounts: [],
		source_types: [],
		...over,
	};
}

const jobsHostIdParams: Array<string | null> = [];
const snapshotQueries: URLSearchParams[] = [];

type Mocks = {
	policies?: HostPolicy[];
	jobs?: JobSummary[];
	snapshots?: SnapshotItem[];
};

// One time for all, so that the table keeps the order the tests give.
const TAKEN_AT = Date.now() - 7_200_000;

function makeSnapshot(over: Partial<SnapshotItem> = {}): SnapshotItem {
	return {
		id: "a1b2c3d4e5f60718293a4b5c6d7e8f90",
		hostname: "web-1",
		time: TAKEN_AT,
		paths: ["/etc"],
		tags: [],
		policy_name: "etc",
		policy_deleted: false,
		unreliable: false,
		received_at: TAKEN_AT + 100_000,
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

function makeJob(host: HostDetail, over: Partial<JobSummary> = {}): JobSummary {
	return {
		id: "job-1",
		kind: "backup",
		host_id: host.id,
		hostname: host.hostname,
		policy_name: "etc",
		policy_exists: true,
		source: "manual",
		origin: "manual",
		snapshot_suspicious: false,
		state: "succeeded",
		queued_at: Date.now() - 3_600_000,
		started_at: Date.now() - 3_500_000,
		finished_at: Date.now() - 3_400_000,
		host_online: true,
		incomplete: false,
		warnings_total: 0,
		errors_total: 0,
		stats: {
			bytes_total: 2048,
			files_new: 2,
			files_changed: 0,
			files_unchanged: 1,
		},
		...over,
	};
}

function mockDetail(detail: HostDetail, mocks: Mocks = {}) {
	server.use(
		http.get(`/api/v1/hosts/${detail.id}`, () => HttpResponse.json(detail)),
		http.get(`/api/v1/hosts/${detail.id}/policies`, () =>
			HttpResponse.json(mocks.policies ?? []),
		),
		http.get(`/api/v1/hosts/${detail.id}/snapshots`, ({ request }) => {
			const all = mocks.snapshots ?? [];
			const params = new URL(request.url).searchParams;
			snapshotQueries.push(params);
			const page = Number(params.get("page") ?? 1);
			const type = params.get("source_type");
			const shown = type ? all.filter((s) => s.source_type === type) : all;
			const source_counts = [...new Set(all.map((s) => s.source_type))].map(
				(source_type) => ({
					source_type,
					count: all.filter((s) => s.source_type === source_type).length,
				}),
			);
			return HttpResponse.json({
				items: shown.slice((page - 1) * 50, page * 50),
				page,
				page_size: 50,
				wal_days: [],
				total: shown.length,
				source_counts,
			});
		}),
		http.get("/api/v1/jobs", ({ request }) => {
			const hostId = new URL(request.url).searchParams.get("host_id");
			jobsHostIdParams.push(hostId);
			const items = (mocks.jobs ?? []).filter(
				(job) => hostId === null || job.host_id === hostId,
			);
			return HttpResponse.json({
				items,
				page: 1,
				page_size: 50,
				total: items.length,
			});
		}),
	);
}

async function openHost(detail: HostDetail, search = "", mocks: Mocks = {}) {
	mockDetail(detail, mocks);
	useSignedIn();
	const view = renderApp(`/hosts/${detail.id}${search}`);
	await screen.findByRole(
		"heading",
		{ level: 1, name: detail.hostname },
		{ timeout: 5000 },
	);
	return view;
}

function mockHealth(detail: HostDetail, over: Partial<FleetHost> = {}) {
	server.use(
		http.get(`/api/v1/fleet/hosts/${detail.id}`, () =>
			HttpResponse.json(
				fleetHost("healthy", {
					id: detail.id,
					hostname: detail.hostname,
					...over,
				}),
			),
		),
	);
}

describe("Host page", () => {
	it("shows the host name, status, last seen and breadcrumb", async () => {
		const host = makeDetail("web-1");
		await openHost(host);

		const heading = screen.getByRole("heading", { level: 1 });
		expect(heading).toHaveTextContent("web-1");
		expect(heading).toHaveAttribute("data-page-title");
		expect(screen.getAllByText("Agent online").length).toBeGreaterThan(0);
		expect(screen.getByText(/^Last seen /)).toBeInTheDocument();
		const crumbs = screen.getByRole("navigation", { name: "breadcrumb" });
		expect(within(crumbs).getByRole("link", { name: "Hosts" })).toHaveAttribute(
			"href",
			"/hosts",
		);
		expect(
			screen.getByRole("button", { name: "Edit labels" }),
		).toBeInTheDocument();
		expect(
			screen.getByRole("button", { name: "Revoke host" }),
		).toBeInTheDocument();
	});

	it("shows the overview state and the agent status", async () => {
		const host = makeDetail("web-1");
		mockHealth(host, { state: "failed" });
		await openHost(host);
		expect(
			(await screen.findByText("Failed")).closest("[data-status]"),
		).toHaveAttribute("data-status", "failed");
		expect(screen.getByText("Agent online")).toBeInTheDocument();
	});

	it("shows the protected state and an offline agent", async () => {
		const host = makeDetail("web-2", { status: "offline" });
		mockHealth(host);
		await openHost(host);
		expect(
			(await screen.findByText("Protected")).closest("[data-status]"),
		).toHaveAttribute("data-status", "protected");
		expect(screen.getByText("Agent offline")).toBeInTheDocument();
	});

	it("names the host in the silence trigger", async () => {
		const host = makeDetail("web-1");
		mockHealth(host);
		await openHost(host);
		const trigger = await screen.findByRole("button", {
			name: "Silence alerts for web-1",
		});
		expect(trigger).toHaveTextContent("Silence alerts");
	});

	it("keeps the header buttons one size", async () => {
		const host = makeDetail("web-1");
		mockHealth(host);
		await openHost(host);
		for (const name of [
			"Silence alerts for web-1",
			"Edit labels",
			"Revoke host",
		]) {
			expect(await screen.findByRole("button", { name })).toHaveAttribute(
				"data-size",
				"default",
			);
		}
	});

	it("links the repository to its settings page", async () => {
		await openHost(makeDetail("web-1"));
		expect(await screen.findByRole("link", { name: "main" })).toHaveAttribute(
			"href",
			"/settings/repositories/repo-1",
		);
	});

	it("limits filesystems to 20 rows and expands on request", async () => {
		const host = makeDetail("web-1", {
			mounts: Array.from({ length: 60 }, (_, i) => ({
				path: `/mnt/fs${String(i).padStart(2, "0")}`,
				fs_type: "ext4",
				total_bytes: 100 * 1024 ** 3,
				free_bytes: (100 - i) * 1024 ** 3,
			})),
		});
		await openHost(host);

		const table = await screen.findByRole("table");
		expect(within(table).getAllByRole("row")).toHaveLength(21);
		expect(within(table).getAllByRole("row")[1]).toHaveTextContent("/mnt/fs59");
		expect(within(table).getAllByRole("row")[1]).toHaveTextContent("59%");

		await userEvent.click(
			screen.getByRole("button", { name: "Show all 60 filesystems" }),
		);
		expect(within(table).getAllByRole("row")).toHaveLength(61);
		expect(screen.queryByRole("button", { name: /Show all/ })).toBeNull();
	});

	it("shows a dash for missing facts and hides empty cards", async () => {
		await openHost(makeDetail("fresh-1", { kernel: null, uptime_s: null }));

		expect(await screen.findByText("Kernel")).toBeInTheDocument();
		expect(screen.getAllByText("—").length).toBeGreaterThanOrEqual(3);
		expect(screen.queryByRole("heading", { name: "Storage" })).toBeNull();
		expect(screen.queryByRole("heading", { name: "Labels" })).toBeNull();
	});

	it("reports a load failure and retries", async () => {
		const host = makeDetail("web-1");
		server.use(
			http.get(`/api/v1/hosts/${host.id}`, () =>
				HttpResponse.json({ code: "x", message: "boom" }, { status: 500 }),
			),
		);
		useSignedIn();
		renderApp(`/hosts/${host.id}`);
		expect(
			await screen.findByText(/Couldn't load this host\./),
		).toBeInTheDocument();

		mockDetail(host);
		await userEvent.click(
			screen.getByRole("button", { name: "Retry loading" }),
		);
		expect(await screen.findByText("Kernel")).toBeInTheDocument();
		await waitFor(() =>
			expect(screen.queryByText(/Couldn't load this host\./)).toBeNull(),
		);
	});

	it("shows all labels on the Labels card", async () => {
		await openHost(
			makeDetail("web-1", {
				labels: [
					{ key: "env", value: "prod" },
					{ key: "team", value: "core" },
				],
			}),
		);
		expect(
			await screen.findByRole("heading", { name: "Labels" }),
		).toBeInTheDocument();
		expect(screen.getByText("env=prod")).toBeInTheDocument();
		expect(screen.getByText("team=core")).toBeInTheDocument();
	});

	it("renders a non-ASCII host name and label value in full", async () => {
		await openHost(
			makeDetail("сервер-бэкапов.пример", {
				labels: [{ key: "team", value: "Платформа" }],
			}),
		);
		expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(
			"сервер-бэкапов.пример",
		);
		expect(await screen.findByText("team=Платформа")).toBeInTheDocument();
	});

	it("shows an unknown uptime as a dash when the agent reports zero", async () => {
		await openHost(makeDetail("mac-1", { uptime_s: 0 }));
		const label = await screen.findByText("Uptime");
		expect(label.nextElementSibling).toHaveTextContent("—");
	});

	it("falls back to Overview for an unknown tab", async () => {
		await openHost(makeDetail("web-1"), "?tab=bogus");
		expect(await screen.findByText("Kernel")).toBeInTheDocument();
		expect(screen.getByRole("tab", { name: "Overview" })).toHaveAttribute(
			"aria-selected",
			"true",
		);
	});

	it("keeps the tab in the search parameters", async () => {
		const { router } = await openHost(makeDetail("web-1"));
		await userEvent.click(screen.getByRole("tab", { name: "Jobs" }));
		await waitFor(() =>
			expect(router.state.location.search).toEqual({ tab: "jobs" }),
		);
		expect(
			await screen.findByText("No jobs on this host yet"),
		).toBeInTheDocument();
	});

	it("shows a revoked banner and no actions for a revoked host", async () => {
		await openHost(makeDetail("old-1", { status: "revoked" }));
		expect(screen.getByText(/This host is revoked\./)).toBeInTheDocument();
		expect(document.querySelector("[data-status=revoked]")).not.toBeNull();
		expect(screen.queryByText("Protected")).toBeNull();
		expect(screen.queryByRole("button", { name: "Edit labels" })).toBeNull();
		expect(screen.queryByRole("button", { name: "Revoke host" })).toBeNull();
		expect(screen.queryByRole("button", { name: /Run backup/ })).toBeNull();
		expect(screen.getByRole("tab", { name: "Snapshots" })).toBeInTheDocument();
	});

	it("shows Host not found with a way back for an unknown id", async () => {
		server.use(
			http.get("/api/v1/hosts/missing", () =>
				HttpResponse.json(
					{ code: "not_found", message: "no" },
					{ status: 404 },
				),
			),
		);
		useSignedIn();
		renderApp("/hosts/missing");
		expect(
			await screen.findByRole("heading", { level: 1, name: "Host not found" }),
		).toBeInTheDocument();
		expect(screen.getByRole("link", { name: "Back to Hosts" })).toHaveAttribute(
			"href",
			"/hosts",
		);
		expect(screen.queryByText(/Couldn't load this host/)).toBeNull();
	});

	it("shows skeletons while the host loads", async () => {
		const host = makeDetail("web-1");
		server.use(
			http.get(`/api/v1/hosts/${host.id}`, async () => {
				await new Promise((resolve) => setTimeout(resolve, 200));
				return HttpResponse.json(host);
			}),
		);
		useSignedIn();
		renderApp(`/hosts/${host.id}`);
		await waitFor(() =>
			expect(document.querySelector("[data-slot=skeleton]")).not.toBeNull(),
		);
		expect(await screen.findByRole("heading", { level: 1 })).toHaveTextContent(
			"web-1",
		);
	});

	it("stays on the page in the revoked state after revoking", async () => {
		const host = makeDetail("web-1");
		let revoked = false;
		server.use(
			http.get(`/api/v1/hosts/${host.id}/policies`, () =>
				HttpResponse.json([]),
			),
			http.get(`/api/v1/hosts/${host.id}`, () =>
				HttpResponse.json({ ...host, status: revoked ? "revoked" : "online" }),
			),
			http.post(`/api/v1/hosts/${host.id}/revoke`, () => {
				revoked = true;
				return new HttpResponse(null, { status: 204 });
			}),
		);
		useSignedIn();
		const { router } = renderApp(`/hosts/${host.id}`);
		await userEvent.click(
			await screen.findByRole("button", { name: "Revoke host" }),
		);
		const dialog = await screen.findByRole("alertdialog");
		await userEvent.click(
			within(dialog).getByRole("button", { name: "Revoke host" }),
		);
		expect(
			await screen.findByText(/This host is revoked\./),
		).toBeInTheDocument();
		expect(router.state.location.pathname).toBe(`/hosts/${host.id}`);
		expect(
			(await screen.findAllByText('Host "web-1" revoked.')).length,
		).toBeGreaterThan(0);
	});

	describe("Run backup", () => {
		const policy = (name: string): HostPolicy => ({ name, last_job: null });
		const created = (host: HostDetail, id: string, isNew = true) => ({
			created: isNew,
			host_id: host.id,
			hostname: host.hostname,
			id,
		});

		it("starts the only policy at once and offers View job", async () => {
			const host = makeDetail("web-1");
			let body: unknown;
			server.use(
				http.post(`/api/v1/hosts/${host.id}/run`, async ({ request }) => {
					body = await request.json();
					return HttpResponse.json({ jobs: [created(host, "job-9")] });
				}),
			);
			await openHost(host, "", { policies: [policy("etc")] });

			await userEvent.click(
				await screen.findByRole("button", { name: "Run backup" }),
			);
			expect(
				(await screen.findAllByText("Backup queued for web-1.")).length,
			).toBeGreaterThan(0);
			expect(body).toEqual({ policies: ["etc"] });
			expect(
				screen.getByRole("button", { name: "View job" }),
			).toBeInTheDocument();
		});

		it("says when the job joined one already waiting", async () => {
			const host = makeDetail("web-1");
			server.use(
				http.post(`/api/v1/hosts/${host.id}/run`, () =>
					HttpResponse.json({ jobs: [created(host, "job-3", false)] }),
				),
			);
			await openHost(host, "", { policies: [policy("etc")] });
			await userEvent.click(
				await screen.findByRole("button", { name: "Run backup" }),
			);
			expect(
				(
					await screen.findAllByText(
						"Already queued for web-1. Showing the existing job.",
					)
				).length,
			).toBeGreaterThan(0);
		});

		it("offers a menu with every policy and All policies for several", async () => {
			const host = makeDetail("web-1");
			let body: unknown;
			server.use(
				http.post(`/api/v1/hosts/${host.id}/run`, async ({ request }) => {
					body = await request.json();
					return HttpResponse.json({
						jobs: [created(host, "a"), created(host, "b", false)],
					});
				}),
			);
			await openHost(host, "", { policies: [policy("etc"), policy("db")] });

			await userEvent.click(
				await screen.findByRole("button", { name: "Run backup" }),
			);
			const items = await screen.findAllByRole("menuitem");
			expect(items.map((item) => item.textContent)).toEqual([
				"etc",
				"db",
				"All policies (2)",
			]);
			await userEvent.click(items[2]);
			expect(
				(
					await screen.findAllByText(
						"2 jobs queued. 1 already queued or running.",
					)
				).length,
			).toBeGreaterThan(0);
			expect(body).toEqual({ policies: null });
			expect(
				screen.getByRole("button", { name: "View jobs" }),
			).toBeInTheDocument();
		});

		it("reports a failed start", async () => {
			const host = makeDetail("web-1");
			server.use(
				http.post(`/api/v1/hosts/${host.id}/run`, () =>
					HttpResponse.json(
						{ code: "x", message: "Policy gone" },
						{ status: 422 },
					),
				),
			);
			await openHost(host, "", { policies: [policy("etc")] });
			await userEvent.click(
				await screen.findByRole("button", { name: "Run backup" }),
			);
			expect(
				(await screen.findAllByText(/Couldn't start the backup\./)).length,
			).toBeGreaterThan(0);
		});

		it("has no button without policies and explains it on the Policies card", async () => {
			await openHost(makeDetail("web-1"));
			const card = (
				await screen.findByRole("heading", { name: "Policies" })
			).closest("[data-slot=card]") as HTMLElement;
			expect(
				await within(card).findByText(/^No policy applies to this host\./),
			).toBeInTheDocument();
			expect(
				within(card).getByRole("link", { name: "Create policy" }),
			).toHaveAttribute("href", "/policies/new");
			expect(screen.queryByRole("button", { name: /Run backup/ })).toBeNull();
		});

		it("lists policies with the status and time of the last job", async () => {
			await openHost(makeDetail("web-1"), "", {
				policies: [
					{
						name: "etc",
						last_job: {
							id: "j",
							state: "failed",
							queued_at: Date.now() - 7_200_000,
							finished_at: Date.now() - 3_700_000,
						},
					},
					policy("db"),
				],
			});
			const card = (
				await screen.findByRole("heading", { name: "Policies" })
			).closest("[data-slot=card]") as HTMLElement;
			expect(
				await within(card).findByRole("link", { name: "etc" }),
			).toHaveAttribute("href", "/policies/etc");
			expect(within(card).getByText("Failed")).toBeInTheDocument();
			expect(within(card).getByText("1 hour ago")).toBeInTheDocument();
			expect(within(card).getByText("Never run")).toBeInTheDocument();
		});

		it("does not ask a revoked host for policies", async () => {
			let asked = false;
			const host = makeDetail("old-1", { status: "revoked" });
			server.use(
				http.get(`/api/v1/hosts/${host.id}/policies`, () => {
					asked = true;
					return HttpResponse.json([]);
				}),
			);
			await openHost(host);
			expect(screen.queryByRole("heading", { name: "Policies" })).toBeNull();
			expect(asked).toBe(false);
		});
	});

	describe("Jobs tab", () => {
		it("shows only this host's jobs without a Host column", async () => {
			const host = makeDetail("web-1");
			const other = makeDetail("web-12");
			jobsHostIdParams.length = 0;
			await openHost(host, "?tab=jobs", {
				jobs: [makeJob(host, { id: "mine" }), makeJob(other, { id: "theirs" })],
			});
			const table = await screen.findByRole("table");
			await waitFor(() =>
				expect(table.querySelectorAll("[data-job]")).toHaveLength(1),
			);
			expect(table.querySelector('[data-job="mine"]')).not.toBeNull();
			expect(
				within(table).queryByRole("columnheader", { name: "Host" }),
			).toBeNull();
			expect(
				screen.getByRole("link", { name: "Open in Jobs" }),
			).toHaveAttribute("href", "/jobs?host=web-1");
			expect(jobsHostIdParams).toContain(host.id);
		});

		it("reruns and cancels jobs from the menu", async () => {
			const host = makeDetail("web-1");
			const reruns: string[] = [];
			const cancels: string[] = [];
			server.use(
				http.post("/api/v1/jobs/:id/rerun", ({ params }) => {
					reruns.push(String(params.id));
					return HttpResponse.json({
						id: "new-1",
						host_id: host.id,
						hostname: host.hostname,
						created: true,
					});
				}),
				http.post("/api/v1/jobs/:id/cancel", ({ params }) => {
					cancels.push(String(params.id));
					return HttpResponse.json(makeJob(host, { id: "run-1" }));
				}),
			);
			const user = userEvent.setup();
			await openHost(host, "?tab=jobs", {
				jobs: [
					makeJob(host, { id: "run-1", state: "running", finished_at: null }),
					makeJob(host, { id: "done-1" }),
				],
			});
			const actions = await screen.findAllByRole("button", {
				name: "Actions for web-1",
			});

			await user.click(actions[0]);
			await user.click(
				await screen.findByRole("menuitem", { name: "Cancel job" }),
			);
			const dialog = await screen.findByRole("alertdialog");
			await user.click(
				within(dialog).getByRole("button", { name: "Cancel job" }),
			);
			await waitFor(() => expect(cancels).toEqual(["run-1"]));

			await user.click(actions[1]);
			await user.click(
				await screen.findByRole("menuitem", { name: "Run again" }),
			);
			await waitFor(() => expect(reruns).toEqual(["done-1"]));
		});

		it("shows an empty state with the illustration", async () => {
			await openHost(makeDetail("web-1"), "?tab=jobs");
			expect(
				await screen.findByText("No jobs on this host yet"),
			).toBeInTheDocument();
			expect(
				document.querySelector('img[src*="preview-host-tabs"]'),
			).not.toBeNull();
		});
	});

	describe("Snapshots tab", () => {
		it("shows policy, stream and incomplete snapshots", async () => {
			await openHost(makeDetail("web-1"), "?tab=snapshots", {
				snapshots: [
					makeSnapshot(),
					makeSnapshot({
						id: "ffeeddcc00112233",
						policy_name: null,
						stdin_name: "app.dump",
						paths: [],
					}),
					makeSnapshot({
						id: "0123456789abcdef",
						paths: ["/var/lib", "/srv"],
						incomplete: true,
					}),
				],
			});
			const table = await screen.findByRole("table");
			const rows = within(table).getAllByRole("row").slice(1);
			expect(rows).toHaveLength(3);
			expect(rows[0]).toHaveTextContent("a1b2c3d4");
			expect(rows[0].querySelectorAll("td")[1].textContent).toBe("a1b2c3d4");
			expect(rows[0]).toHaveTextContent("etc");
			expect(rows[0]).toHaveTextContent("2 hours ago");
			expect(rows[0]).toHaveTextContent("2 KiB");
			expect(rows[0]).toHaveTextContent("3");
			expect(rows[0]).not.toHaveTextContent("Incomplete");
			expect(rows[1]).toHaveTextContent("CLI · app.dump");
			expect(rows[1].querySelectorAll("td")[3]).toHaveTextContent("app.dump");
			expect(rows[2]).toHaveTextContent("/var/lib, /srv");
			expect(rows[2]).toHaveTextContent("Incomplete");
			expect(
				screen.getByText("Open a snapshot in Restore to browse its files."),
			).toBeInTheDocument();
		});

		it("opens a snapshot in Restore from its Browse files link", async () => {
			const detail = makeDetail("web-1");
			server.use(
				http.get("/api/v1/restore/hosts", () => HttpResponse.json([])),
			);
			await openHost(detail, "?tab=snapshots", { snapshots: [makeSnapshot()] });
			const link = await screen.findByRole("link", {
				name: "Browse files in snapshot a1b2c3d4",
			});
			const href = link.getAttribute("href") ?? "";
			expect(href).toContain("/restore?");
			expect(href).toContain(`host=${detail.id}`);
			expect(href).toContain("snapshot=a1b2c3d4e5f60718293a4b5c6d7e8f90");

			await userEvent.click(link);
			expect(
				await screen.findByRole("heading", { level: 1, name: "Restore" }),
			).toBeInTheDocument();
		});

		it("shows an empty state with the illustration", async () => {
			await openHost(makeDetail("web-1"), "?tab=snapshots");
			expect(await screen.findByText("No snapshots yet")).toBeInTheDocument();
			expect(
				document.querySelector('img[src*="preview-host-tabs"]'),
			).not.toBeNull();
		});

		it("pages by 50", async () => {
			await openHost(makeDetail("web-1"), "?tab=snapshots", {
				snapshots: Array.from({ length: 60 }, (_, i) =>
					makeSnapshot({ id: `${String(i).padStart(2, "0")}aaaaaaaaaaaa` }),
				),
			});
			const table = await screen.findByRole("table");
			expect(within(table).getAllByRole("row")).toHaveLength(51);
			expect(screen.getByText("Showing 1-50 of 60")).toBeInTheDocument();

			await userEvent.click(screen.getByRole("button", { name: "Next" }));
			expect(
				await screen.findByText("Showing 51-60 of 60"),
			).toBeInTheDocument();
			await waitFor(() =>
				expect(within(table).getAllByRole("row")).toHaveLength(11),
			);
		});

		it("steps back when the list shrinks below the current page", async () => {
			const host = makeDetail("web-1");
			await openHost(host, "?tab=snapshots", {
				snapshots: Array.from({ length: 60 }, (_, i) =>
					makeSnapshot({ id: `${String(i).padStart(2, "0")}aaaaaaaaaaaa` }),
				),
			});
			await userEvent.click(
				await screen.findByRole("button", { name: "Next" }),
			);
			expect(
				await screen.findByText("Showing 51-60 of 60"),
			).toBeInTheDocument();

			server.use(
				http.get(`/api/v1/hosts/${host.id}/snapshots`, ({ request }) => {
					const page = Number(new URL(request.url).searchParams.get("page"));
					return HttpResponse.json({
						items: page === 1 ? [makeSnapshot({ id: "00aaaaaaaaaaaa" })] : [],
						page,
						page_size: 50,
						wal_days: [],
						total: 1,
						source_counts: [],
					});
				}),
				http.post("/api/v1/repositories/repo-1/catalog/sync", () =>
					HttpResponse.json({ added: 0, skipped: 0, total: 1 }),
				),
			);
			await userEvent.click(
				screen.getByRole("button", { name: "Check storage for new snapshots" }),
			);
			expect(await screen.findByText("Showing 1-1 of 1")).toBeInTheDocument();
		});

		it("syncs the catalog of the host's repository and reloads", async () => {
			const host = makeDetail("web-1");
			let synced = 0;
			let listed = 0;
			await openHost(host, "?tab=snapshots");
			server.use(
				http.get(`/api/v1/hosts/${host.id}/snapshots`, () => {
					listed += 1;
					return HttpResponse.json({
						items: [],
						page: 1,
						page_size: 50,
						wal_days: [],
						total: 0,
						source_counts: [],
					});
				}),
				http.post("/api/v1/repositories/repo-1/catalog/sync", () => {
					synced += 1;
					return HttpResponse.json({ added: 2, skipped: 0, total: 2 });
				}),
			);
			await userEvent.click(
				await screen.findByRole("button", {
					name: "Check storage for new snapshots",
				}),
			);
			expect(
				(await screen.findAllByText("Catalog updated. 2 new snapshots."))
					.length,
			).toBeGreaterThan(0);
			expect(synced).toBe(1);
			await waitFor(() => expect(listed).toBeGreaterThan(0));
		});

		it("reports a storage failure", async () => {
			server.use(
				http.post("/api/v1/repositories/repo-1/catalog/sync", () =>
					HttpResponse.json(
						{ code: "storage", message: "Storage unreachable" },
						{ status: 502 },
					),
				),
			);
			await openHost(makeDetail("web-1"), "?tab=snapshots");
			await userEvent.click(
				await screen.findByRole("button", {
					name: "Check storage for new snapshots",
				}),
			);
			expect(
				(await screen.findAllByText(/Couldn't update the catalog\./)).length,
			).toBeGreaterThan(0);
		});

		it("reports a load failure and retries", async () => {
			const host = makeDetail("web-1");
			await openHost(host);
			server.use(
				http.get(`/api/v1/hosts/${host.id}/snapshots`, () =>
					HttpResponse.json({ code: "x", message: "boom" }, { status: 500 }),
				),
			);
			await userEvent.click(screen.getByRole("tab", { name: "Snapshots" }));
			expect(
				await screen.findByText(/Couldn't load snapshots\./),
			).toBeInTheDocument();

			server.use(
				http.get(`/api/v1/hosts/${host.id}/snapshots`, () =>
					HttpResponse.json({
						items: [makeSnapshot()],
						page: 1,
						page_size: 50,
						wal_days: [],
						total: 1,
						source_counts: [],
					}),
				),
			);
			await userEvent.click(
				screen.getByRole("button", { name: "Retry loading" }),
			);
			expect(await screen.findByText("a1b2c3d4")).toBeInTheDocument();
		});

		describe("source type", () => {
			const vm = (id: string, over: Partial<SnapshotItem> = {}) =>
				makeSnapshot({
					id,
					source_type: "proxmox-vm",
					source_label: "VM 101 · web",
					policy_name: "vms",
					...over,
				});
			const mixed = [
				makeSnapshot({ id: "11aaaaaaaaaaaa" }),
				makeSnapshot({ id: "12aaaaaaaaaaaa" }),
				makeSnapshot({ id: "13aaaaaaaaaaaa" }),
				vm("21bbbbbbbbbbbb"),
				vm("22bbbbbbbbbbbb", { source_label: null }),
			];

			beforeEach(() => {
				snapshotQueries.length = 0;
			});

			it("hides the source filter for one source type", async () => {
				await openHost(makeDetail("web-1"), "?tab=snapshots", {
					snapshots: [makeSnapshot()],
				});
				const table = await screen.findByRole("table");
				expect(screen.queryByRole("radiogroup")).toBeNull();
				expect(screen.queryByRole("combobox")).toBeNull();
				expect(
					within(table).getAllByRole("row")[1].querySelectorAll("td")[2],
				).toHaveTextContent(/^etc$/);
			});

			it("filters snapshots by source type", async () => {
				const { router } = await openHost(
					makeDetail("web-1"),
					"?tab=snapshots",
					{ snapshots: mixed },
				);
				const group = await screen.findByRole("radiogroup", {
					name: "Source type",
				});
				expect(
					within(group).getByRole("radio", { name: /^All\s*5$/ }),
				).toBeChecked();
				expect(
					within(group).getByRole("radio", { name: /^Files\s*3$/ }),
				).toBeInTheDocument();
				await userEvent.click(
					within(group).getByRole("radio", { name: /^Virtual machines\s*2$/ }),
				);
				await waitFor(() =>
					expect(snapshotQueries.at(-1)?.get("source_type")).toBe("proxmox-vm"),
				);
				expect(router.state.location.search).toMatchObject({
					type: "proxmox-vm",
				});
				const table = screen.getByRole("table");
				await waitFor(() =>
					expect(within(table).getAllByRole("row")).toHaveLength(3),
				);
				expect(
					screen.getByRole("radio", { name: /^All\s*5$/ }),
				).toBeInTheDocument();
			});

			it("keeps the type when the active item is pressed again", async () => {
				await openHost(makeDetail("web-1"), "?tab=snapshots&type=files", {
					snapshots: mixed,
				});
				const files = await screen.findByRole("radio", { name: /^Files\s*3$/ });
				expect(files).toBeChecked();
				await userEvent.click(files);
				expect(files).toBeChecked();
			});

			it("resets the page when the source type changes", async () => {
				const many = [
					...Array.from({ length: 60 }, (_, i) =>
						makeSnapshot({ id: `${String(i).padStart(2, "0")}aaaaaaaaaaaa` }),
					),
					vm("99bbbbbbbbbbbb"),
				];
				await openHost(makeDetail("web-1"), "?tab=snapshots", {
					snapshots: many,
				});
				await userEvent.click(
					await screen.findByRole("button", { name: "Next" }),
				);
				await waitFor(() =>
					expect(snapshotQueries.at(-1)?.get("page")).toBe("2"),
				);
				await userEvent.click(
					screen.getByRole("radio", { name: /^Virtual machines\s*1$/ }),
				);
				await waitFor(() =>
					expect(snapshotQueries.at(-1)?.get("source_type")).toBe("proxmox-vm"),
				);
				expect(snapshotQueries.at(-1)?.get("page")).toBe("1");
			});

			it("falls back to all for an unknown type", async () => {
				await openHost(makeDetail("web-1"), "?tab=snapshots&type=oracle", {
					snapshots: mixed,
				});
				expect(
					await screen.findByRole("radio", { name: /^All\s*5$/ }),
				).toBeChecked();
				expect(snapshotQueries.every((q) => !q.has("source_type"))).toBe(true);
			});

			it("offers a select with the total for narrow containers", async () => {
				await openHost(makeDetail("web-1"), "?tab=snapshots", {
					snapshots: mixed,
				});
				expect(
					await screen.findByRole("combobox", { name: /Source type/ }),
				).toHaveTextContent("Source type: All (5)");
			});

			it("shows the instance label in the source column", async () => {
				await openHost(makeDetail("web-1"), "?tab=snapshots", {
					snapshots: mixed,
				});
				const table = await screen.findByRole("table");
				const cell = (row: number) =>
					within(table).getAllByRole("row")[row].querySelectorAll("td")[2];
				expect(cell(1)).toHaveTextContent("Files");
				expect(cell(1)).toHaveTextContent("etc");
				expect(cell(4)).toHaveTextContent("VM 101 · web");
				expect(cell(4)).toHaveTextContent("vms");
				expect(cell(5)).toHaveTextContent("Virtual machines");
				expect(cell(5)).toHaveTextContent("vms");
			});
		});
	});

	describe("health", () => {
		it("shows alerts for this host", async () => {
			const host = makeDetail("web-1");
			mockHealth(host);
			useAlerts([
				alertFixture("a1", { host: { id: host.id, hostname: "web-1" } }),
			]);
			await openHost(host);
			expect(
				await screen.findByRole("heading", { name: "Alerts for this host" }),
			).toBeInTheDocument();
			expect(await screen.findByText(/Backup failed on/)).toBeInTheDocument();
		});

		it("hides the alerts card without alerts", async () => {
			const host = makeDetail("web-1");
			mockHealth(host);
			await openHost(host);
			expect(
				await screen.findByRole("heading", { name: "Backup health" }),
			).toBeInTheDocument();
			expect(
				screen.queryByRole("heading", { name: "Alerts for this host" }),
			).toBeNull();
		});

		it("shows backup health facts", async () => {
			const host = makeDetail("web-1");
			mockHealth(host, {
				last_success_at: Date.now() - 3_600_000,
				overdue_after_secs: 2 * 86_400,
				silenced: true,
				silenced_until: null,
			});
			await openHost(host);
			const card = (
				await screen.findByRole("heading", { name: "Backup health" })
			).closest("[data-slot=card]") as HTMLElement;
			expect(within(card).getByText("Last successful backup")).toBeVisible();
			expect(within(card).getByText("2 days")).toBeVisible();
			expect(within(card).getByText("Silenced until removed")).toBeVisible();
		});

		it("shows placeholders when nothing is scheduled", async () => {
			const host = makeDetail("web-1");
			mockHealth(host);
			await openHost(host);
			const card = (
				await screen.findByRole("heading", { name: "Backup health" })
			).closest("[data-slot=card]") as HTMLElement;
			expect(within(card).getByText("Never")).toBeVisible();
			expect(within(card).getByText("Not set")).toBeVisible();
			expect(within(card).getByText("Active")).toBeVisible();
		});

		it("hides health cards when the fleet request fails", async () => {
			const host = makeDetail("web-1");
			server.use(
				http.get(`/api/v1/fleet/hosts/${host.id}`, () =>
					HttpResponse.json({ code: "x", message: "boom" }, { status: 500 }),
				),
			);
			await openHost(host);
			expect(await screen.findByText("Kernel")).toBeInTheDocument();
			expect(
				screen.queryByRole("heading", { name: "Backup health" }),
			).toBeNull();
			expect(
				screen.queryByRole("button", { name: "Silence alerts for web-1" }),
			).toBeNull();
		});

		it("silences from the host header", async () => {
			const host = makeDetail("web-1");
			mockHealth(host);
			let body: unknown;
			server.use(
				http.put(`/api/v1/hosts/${host.id}/silence`, async ({ request }) => {
					body = await request.json();
					return HttpResponse.json({
						host_id: host.id,
						created_at: Date.now(),
						created_by: "admin",
						until: Date.now() + DAY,
					});
				}),
			);
			await openHost(host);
			const user = userEvent.setup();
			await user.click(
				await screen.findByRole("button", { name: "Silence alerts for web-1" }),
			);
			await user.click(
				await screen.findByRole("menuitem", { name: "For 1 day" }),
			);
			expect(
				await screen.findByText("Alerts for web-1 are silenced for 1 day."),
			).toBeInTheDocument();
			expect(body).toEqual({ duration: "day" });
		});
	});
});

describe("Host page by role", () => {
	// Every button of the page but the two of the application header.
	const names = () =>
		within(screen.getByRole("main"))
			.queryAllByRole("button")
			.map((b) => b.getAttribute("aria-label") ?? b.textContent ?? "")
			.filter((name) => !/^(Toggle sidebar|Search)/.test(name));

	it.each([
		["viewer", []],
		["operator", ["Run backup", "Silence alerts for web-1"]],
		[
			"admin",
			["Run backup", "Silence alerts for web-1", "Edit labels", "Revoke host"],
		],
	] as const)(
		"offers %s only the actions of the role",
		async (role, actions) => {
			const host = makeDetail("web-1", { source_types: ["postgres"] });
			mockHealth(host);
			mockDetail(host, { policies: [{ name: "etc", last_job: null }] });
			useSignedIn({ role });
			renderApp(`/hosts/${host.id}`);

			await screen.findByRole("link", { name: "etc" });
			await screen.findByText("Protected");
			expect(screen.getByRole("tab", { name: "Sources" })).toBeInTheDocument();
			expect(
				screen.getByRole("tab", { name: "Snapshots" }),
			).toBeInTheDocument();
			await waitFor(() =>
				expect(names().sort()).toEqual(["Copy agent ID", ...actions].sort()),
			);
		},
	);

	it.each([
		["viewer", 0],
		["operator", 1],
	] as const)("links %s to a new policy %i times", async (role, links) => {
		const host = makeDetail("web-1");
		mockDetail(host);
		useSignedIn({ role });
		renderApp(`/hosts/${host.id}`);

		await screen.findByText(/^No policy applies to this host/);
		expect(
			screen.queryAllByRole("link", { name: "Create policy" }),
		).toHaveLength(links);
	});
});
