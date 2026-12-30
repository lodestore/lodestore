import {
	act,
	fireEvent,
	screen,
	waitFor,
	within,
} from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { HttpResponse, http } from "msw";
import { describe, expect, it, vi } from "vitest";
import type {
	JobDetail,
	JobEventDto,
	JobPage,
	JobSummary,
} from "@/api/gen/model";
import {
	apiError,
	auditRefusal,
	NOT_RECORDED,
	renderApp,
	type roleScopes,
	useSignedIn,
} from "@/test/app";
import { containerFacts } from "@/test/container";
import { server } from "@/test/server";
import { vmFacts } from "@/test/vm";

Element.prototype.hasPointerCapture ??= () => false;
Element.prototype.setPointerCapture ??= () => {};
Element.prototype.releasePointerCapture ??= () => {};

const NOW = Date.now();

function makeJob(id: string, over: Partial<JobSummary> = {}): JobSummary {
	return {
		id,
		kind: "backup",
		host_id: "host-1",
		hostname: "web-1",
		policy_name: "etc-and-home",
		policy_exists: true,
		source: "manual",
		origin: "manual",
		snapshot_suspicious: false,
		state: "succeeded",
		queued_at: NOW - 120_000,
		started_at: NOW - 100_000,
		finished_at: NOW - 40_000,
		host_online: true,
		incomplete: false,
		warnings_total: 0,
		errors_total: 0,
		stats: {
			bytes_total: 2_097_152,
			bytes_added: 1024,
			bytes_read: 2_097_152,
			dirs: 4,
			files_new: 10,
			files_changed: 5,
			files_unchanged: 1_235,
		},
		...over,
	};
}

function page(items: JobSummary[], total = items.length): JobPage {
	return { items, total, page: 1, page_size: 50 };
}

function mockJobs(respond: (url: URL) => JobPage, seen: URL[] = []): URL[] {
	server.use(
		http.get("/api/v1/jobs", ({ request }) => {
			const url = new URL(request.url);
			seen.push(url);
			return HttpResponse.json(respond(url));
		}),
		http.get("/api/v1/policies", () =>
			HttpResponse.json([
				{
					name: "etc-and-home",
					repository_id: "repo-1",
					repository_name: "main",
					match_labels: [],
					hosts: 1,
					other_repository_hosts: 0,
				},
			]),
		),
	);
	return seen;
}

async function openJobs(path = "/jobs", role?: keyof typeof roleScopes) {
	useSignedIn({ role });
	const app = renderApp(path);
	await screen.findByRole("heading", { name: "Jobs" }, { timeout: 5000 });
	return app;
}

describe("Jobs list", () => {
	it("shows active jobs and history with status and result", async () => {
		mockJobs(() =>
			page([
				makeJob("run-1", {
					state: "running",
					finished_at: null,
					progress: {
						files_done: 50,
						files_total: 100,
						bytes_done: 500,
						bytes_total: 1000,
						bytes_uploaded: 10,
						scan_done: true,
						speed_bps: 100,
						eta_s: 30,
						updated_at: NOW,
					},
				}),
				makeJob("done-1"),
				makeJob("bad-1", {
					state: "failed",
					hostname: "db-1",
					error_message: "repository unreachable",
				}),
			]),
		);
		await openJobs();

		const table = await screen.findByRole("table");
		expect(within(table).getAllByText("web-1", { selector: "a" })).toHaveLength(
			2,
		);
		expect(table.querySelector('[data-status="running"]')).not.toBeNull();
		expect(table.querySelector('[data-status="succeeded"]')).not.toBeNull();
		expect(table.querySelector('[data-status="failed"]')).not.toBeNull();
		expect(within(table).getByText("50%")).toBeInTheDocument();
		expect(within(table).getByText("2 MiB · 1,250 files")).toBeInTheDocument();
		expect(
			within(table).getByText("repository unreachable"),
		).toBeInTheDocument();
	});

	it("puts the status filter in the URL and the request", async () => {
		const seen = mockJobs((url) =>
			url.searchParams.get("status") === "failed"
				? page([makeJob("bad-1", { state: "failed", hostname: "db-1" })])
				: page([makeJob("done-1"), makeJob("bad-1", { state: "failed" })]),
		);
		const { router } = await openJobs();
		await screen.findByRole("table");

		await userEvent.click(
			screen.getByRole("combobox", { name: "Filter by status" }),
		);
		await userEvent.click(
			await screen.findByRole("option", { name: "Failed" }),
		);

		await waitFor(() =>
			expect(router.state.location.search).toMatchObject({ status: "failed" }),
		);
		await waitFor(() =>
			expect(seen.at(-1)?.searchParams.get("status")).toBe("failed"),
		);
		expect(await screen.findByText("db-1")).toBeInTheDocument();
	});

	it("reads filters from the link and maps the CLI policy to source=cli", async () => {
		const seen = mockJobs(() =>
			page([makeJob("cli-1", { source: "cli" })], 120),
		);
		await openJobs("/jobs?policy=(cli)&host=web&page=2");
		await waitFor(() => expect(seen.length).toBeGreaterThan(0));

		const last = seen.at(-1);
		expect(last?.searchParams.get("source")).toBe("cli");
		expect(last?.searchParams.get("policy")).toBeNull();
		expect(last?.searchParams.get("host")).toBe("web");
		expect(last?.searchParams.get("page")).toBe("2");
	});

	it("puts the type filter in the URL and the request", async () => {
		const seen = mockJobs((url) =>
			url.searchParams.get("kind") === "restore"
				? page([
						makeJob("r-1", {
							kind: "restore",
							hostname: "db-1",
							host_id: "host-2",
							policy_name: null,
						}),
					])
				: page([makeJob("done-1")]),
		);
		const { router } = await openJobs();
		await screen.findByRole("table");

		await userEvent.click(
			screen.getByRole("combobox", { name: "Filter by type" }),
		);
		expect(
			await screen.findByRole("option", { name: "All types" }),
		).toBeVisible();
		expect(screen.getByRole("option", { name: "Backups" })).toBeVisible();
		expect(screen.getByRole("option", { name: "Downloads" })).toBeVisible();
		await userEvent.click(screen.getByRole("option", { name: "Restores" }));

		await waitFor(() =>
			expect(router.state.location.search).toMatchObject({ kind: "restore" }),
		);
		await waitFor(() =>
			expect(seen.at(-1)?.searchParams.get("kind")).toBe("restore"),
		);
		expect(await screen.findByText("db-1")).toBeInTheDocument();
	});

	it("corrects an out-of-range page without adding a history entry", async () => {
		mockJobs(() => page([makeJob("done-1")], 120));
		const { router } = await openJobs("/jobs?page=9");

		await waitFor(() => expect(router.state.location.search.page).toBe(3));
		expect(router.history.canGoBack()).toBe(false);
	});

	it("shows the empty state when nothing ever ran", async () => {
		mockJobs(() => page([]));
		await openJobs();

		expect(await screen.findByText("No jobs yet")).toBeInTheDocument();
		expect(
			screen.getByRole("link", { name: "Create policy" }),
		).toBeInTheDocument();
		expect(screen.queryByRole("table")).toBeNull();
	});

	it("offers to clear filters when none match", async () => {
		mockJobs((url) =>
			url.searchParams.get("status") ? page([]) : page([makeJob("done-1")]),
		);
		const { router } = await openJobs("/jobs?status=failed");

		expect(
			await screen.findByText("No jobs match these filters"),
		).toBeInTheDocument();
		await userEvent.click(
			screen.getByRole("button", { name: "Clear filters" }),
		);

		await waitFor(() => expect(router.state.location.search).toEqual({}));
		expect(await screen.findByRole("table")).toBeInTheDocument();
	});

	it("shows an error with a retry", async () => {
		let fail = true;
		server.use(
			http.get("/api/v1/jobs", () =>
				fail
					? apiError(500, "internal", "boom")
					: HttpResponse.json(page([makeJob("done-1")])),
			),
			http.get("/api/v1/policies", () => HttpResponse.json([])),
		);
		await openJobs();

		expect(await screen.findByText(/Couldn't load jobs/)).toBeInTheDocument();
		fail = false;
		await userEvent.click(
			screen.getByRole("button", { name: "Retry loading" }),
		);
		expect(await screen.findByRole("table")).toBeInTheDocument();
	});

	it("cancels a job through the confirmation dialog", async () => {
		const cancelled: string[] = [];
		mockJobs(() =>
			page([makeJob("run-1", { state: "running", finished_at: null })]),
		);
		server.use(
			http.post("/api/v1/jobs/:id/cancel", ({ params }) => {
				cancelled.push(String(params.id));
				return HttpResponse.json({ ...makeJob("run-1", { state: "running" }) });
			}),
		);
		await openJobs();

		await userEvent.click(
			await screen.findByRole("button", { name: "Actions for web-1" }),
		);
		await userEvent.click(
			await screen.findByRole("menuitem", { name: "Cancel job" }),
		);
		const dialog = await screen.findByRole("alertdialog");
		await waitFor(() =>
			expect(
				within(dialog).getByRole("button", { name: "Keep running" }),
			).toHaveFocus(),
		);
		await userEvent.click(
			within(dialog).getByRole("button", { name: "Cancel job" }),
		);

		await waitFor(() => expect(cancelled).toEqual(["run-1"]));
		await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
	});

	it("repeats a finished job from the menu", async () => {
		const reruns: string[] = [];
		mockJobs(() => page([makeJob("done-1")]));
		server.use(
			http.post("/api/v1/jobs/:id/rerun", ({ params }) => {
				reruns.push(String(params.id));
				return HttpResponse.json({
					id: "new-1",
					host_id: "host-1",
					hostname: "web-1",
					created: true,
				});
			}),
		);
		await openJobs();

		await userEvent.click(
			await screen.findByRole("button", { name: "Actions for web-1" }),
		);
		await userEvent.click(
			await screen.findByRole("menuitem", { name: "Run again" }),
		);

		await waitFor(() => expect(reruns).toEqual(["done-1"]));
		expect(await screen.findByText("Backup queued for web-1.")).toBeVisible();
		expect(screen.getByRole("button", { name: "View job" })).toBeVisible();
	});
});

function makeDetail(over: Partial<JobDetail> = {}): JobDetail {
	return {
		...makeJob("job-1"),
		repository_id: "repo-1",
		error_detail: {},
		cancel_requested: false,
		log_seq: 0,
		log_lines: 0,
		logs_purged: false,
		policy_exists: true,
		parent_id: null,
		snapshot_id: "0123456789abcdef0123456789abcdef",
		caller_uid: null,
		...over,
	};
}

function progress(over: Partial<NonNullable<JobSummary["progress"]>> = {}) {
	return {
		files_done: 50,
		files_total: 100,
		bytes_done: 500,
		bytes_total: 1000,
		bytes_uploaded: 10,
		scan_done: true,
		speed_bps: 1024,
		eta_s: 240,
		updated_at: Date.now(),
		...over,
	};
}

function mockJob(
	detail: JobDetail | (() => JobDetail),
	events: object = { events: [], last_seq: 0 },
) {
	server.use(
		http.get("/api/v1/jobs/:id", () =>
			HttpResponse.json(typeof detail === "function" ? detail() : detail),
		),
		http.get("/api/v1/jobs/:id/events", () => HttpResponse.json(events)),
	);
}

async function openJob(id = "job-1", role?: keyof typeof roleScopes) {
	useSignedIn({ role });
	const app = renderApp(`/jobs/${id}`);
	await screen.findByRole("heading", { level: 1 }, { timeout: 5000 });
	return app;
}

describe("Job page progress", () => {
	it("keeps the bar undetermined until the scan finishes", async () => {
		mockJob(
			makeDetail({
				state: "running",
				finished_at: null,
				progress: progress({ scan_done: false, eta_s: null }),
			}),
		);
		await openJob();

		const bar = await screen.findByRole("progressbar", {
			name: "Backup progress",
		});
		expect(bar).not.toHaveAttribute("aria-valuenow");
		expect(
			screen.getByText(
				"Scanning the file tree. The time estimate appears when the scan finishes.",
			),
		).toBeInTheDocument();
		const timeLeft = screen.getByText("Time left").closest("div");
		expect(timeLeft).toHaveTextContent("—");
	});

	it("shows percent and time left after the scan", async () => {
		mockJob(
			makeDetail({
				state: "running",
				finished_at: null,
				progress: progress(),
			}),
		);
		await openJob();

		const bar = await screen.findByRole("progressbar", {
			name: "Backup progress",
		});
		expect(bar).toHaveAttribute("aria-valuenow", "50");
		expect(screen.getByText("About 4 min")).toBeInTheDocument();
		expect(screen.getByText("of 100")).toBeInTheDocument();
		expect(screen.getByText("1 KiB/s")).toBeInTheDocument();
		expect(screen.getByText("average of the last 10 s")).toBeInTheDocument();
	});

	it("warns when the host is offline during a run", async () => {
		mockJob(
			makeDetail({
				state: "running",
				finished_at: null,
				host_online: false,
				progress: progress(),
			}),
		);
		await openJob();

		expect(
			await screen.findByText(
				"web-1 is offline. The agent keeps backing up and reports the result when it reconnects.",
			),
		).toBeInTheDocument();
	});

	it("explains why a queued job waits", async () => {
		mockJob(
			makeDetail({
				state: "queued",
				started_at: null,
				finished_at: null,
				host_online: false,
				queue_reason: "host_offline",
				snapshot_id: null,
				stats: null,
			}),
		);
		await openJob();

		expect(
			await screen.findByText(/Waiting for web-1 to connect\./),
		).toHaveTextContent(
			"The job is dropped if the host does not connect within 24 hours.",
		);
		expect(screen.getByRole("button", { name: "Cancel job" })).toBeVisible();
		expect(screen.queryByText("Result")).toBeNull();
	});

	it("offers the warnings chip", async () => {
		mockJob(
			makeDetail({
				state: "running",
				finished_at: null,
				warnings_total: 3,
				progress: progress(),
			}),
		);
		await openJob();

		expect(
			await screen.findByRole("button", { name: "3 warnings" }),
		).toBeVisible();
	});

	it("flags progress that stopped changing, whatever the agent clock says", async () => {
		vi.useFakeTimers({
			toFake: ["Date", "setInterval", "clearInterval"],
			shouldAdvanceTime: true,
		});
		try {
			mockJob(
				makeDetail({
					state: "running",
					finished_at: null,
					progress: progress({ updated_at: Date.now() - 3_600_000 }),
				}),
			);
			await openJob();
			expect(screen.queryByText(/^Last update /)).toBeNull();

			act(() => {
				vi.advanceTimersByTime(16_000);
			});

			expect(
				await screen.findByText(/^Last update \d{1,2}:\d\d:\d\d [AP]M$/),
			).toBeVisible();
		} finally {
			vi.useRealTimers();
		}
	});
});

describe("Job page result", () => {
	it("shows the snapshot of a finished job", async () => {
		mockJob(
			makeDetail({
				state: "warnings",
				incomplete: true,
				warnings_total: 2,
			}),
		);
		await openJob();

		const result = (
			await screen.findByRole("heading", { name: "Result" })
		).closest("[data-slot=card]") as HTMLElement;
		expect(within(result).getByText("01234567")).toBeInTheDocument();
		expect(within(result).getByText("None, first backup")).toBeInTheDocument();
		expect(within(result).getByText("Incomplete snapshot")).toBeInTheDocument();
		expect(within(result).getByText("2 MiB")).toBeInTheDocument();
		expect(within(result).getByText("1,250")).toBeInTheDocument();
		expect(
			within(result).getByRole("link", { name: "View host snapshots" }),
		).toHaveAttribute("href", "/hosts/host-1?tab=snapshots");
		expect(screen.getByRole("button", { name: "Run again" })).toBeVisible();
	});

	it("explains a missing backup path", async () => {
		mockJob(
			makeDetail({
				state: "failed",
				error_code: "path_missing",
				error_detail: { path: "/srv/data" },
				snapshot_id: null,
				stats: null,
			}),
		);
		await openJob();

		expect(await screen.findByRole("alert")).toHaveTextContent(
			"A backup path is missing. /srv/data does not exist on web-1. Fix the path in the policy or create it on the host, then run again.",
		);
		expect(screen.queryByRole("heading", { name: "Result" })).toBeNull();
	});

	it("tells to update an agent that is too old for a running cleanup", async () => {
		mockJob(
			makeDetail({
				state: "failed",
				error_code: "gc_agent_outdated",
				error_message:
					"Update the agent on this host: a cleanup cycle is running in its repository.",
				snapshot_id: null,
				stats: null,
			}),
		);
		await openJob();

		const alert = await screen.findByRole("alert");
		expect(alert).toHaveTextContent(
			"The agent on web-1 is too old for cleanup.",
		);
		expect(alert).not.toHaveTextContent("Check the log");
	});

	it("tells to update an agent that cannot back up the source type", async () => {
		mockJob(
			makeDetail({
				state: "failed",
				error_code: "source_agent_outdated",
				error_detail: { source_type: "proxmox-ct" },
				error_message: "agent lacks source:proxmox-ct",
				snapshot_id: null,
				stats: null,
			}),
		);
		await openJob();

		expect(await screen.findByRole("alert")).toHaveTextContent(
			"The backup did not start. The agent on web-1 is too old to back up containers. Update the agent on web-1, then run again.",
		);
	});

	it("says when the policy finds nothing to back up", async () => {
		mockJob(
			makeDetail({
				state: "failed",
				error_code: "source_not_found",
				error_detail: { source_type: "postgres" },
				error_message: "nothing selected",
				snapshot_id: null,
				stats: null,
			}),
		);
		await openJob();

		expect(await screen.findByRole("alert")).toHaveTextContent(
			"The backup did not start. No PostgreSQL databases were found on web-1, or the policy selects none of them. Check what the policy backs up, then run again.",
		);
	});

	it("names no source type when the job does not say which", async () => {
		mockJob(
			makeDetail({
				state: "failed",
				error_code: "source_not_found",
				error_message: "nothing selected.",
				snapshot_id: null,
				stats: null,
			}),
		);
		await openJob();

		expect(await screen.findByRole("alert")).toHaveTextContent(
			"The backup did not start. Nothing the policy selects was found on web-1. Check what the policy backs up, then run again.",
		);
	});

	it("falls back to the server message for other failures", async () => {
		mockJob(
			makeDetail({
				state: "failed",
				error_code: "backup_failed",
				error_message: "repository unreachable.",
				snapshot_id: null,
				stats: null,
			}),
		);
		await openJob();

		expect(await screen.findByRole("alert")).toHaveTextContent(
			"The backup failed. repository unreachable. Check the log, then run again.",
		);
	});

	it("explains an interrupted job", async () => {
		mockJob(
			makeDetail({ state: "interrupted", snapshot_id: null, stats: null }),
		);
		await openJob();

		expect(
			await screen.findByText(
				"The agent stopped while this job ran. Run it again; data already uploaded is not sent twice.",
			),
		).toBeInTheDocument();
	});

	it("hides Run again for command line jobs", async () => {
		mockJob(makeDetail({ source: "cli", policy_name: null, caller_uid: 1000 }));
		await openJob();

		expect(
			await screen.findByText("Run from the command line"),
		).toBeInTheDocument();
		expect(screen.getByText("Command line (uid 1000)")).toBeInTheDocument();
		expect(screen.queryByRole("button", { name: "Run again" })).toBeNull();
	});

	it("labels WAL archive jobs and hides Run again", async () => {
		mockJob(makeDetail({ source: "wal", policy_name: "pg-physical" }));
		await openJob();

		expect(await screen.findByText("WAL archive")).toBeInTheDocument();
		expect(
			screen.getByRole("link", { name: "Policy pg-physical" }),
		).toBeInTheDocument();
		expect(screen.queryByRole("button", { name: "Run again" })).toBeNull();
	});

	it("shows a message for an unknown job", async () => {
		server.use(
			http.get("/api/v1/jobs/:id", () =>
				apiError(404, "not_found", "job not found"),
			),
		);
		await openJob("missing");

		expect(await screen.findByText("Job not found")).toBeInTheDocument();
	});
});

describe("Job page live updates", () => {
	it("refetches once on a terminal status and announces it", async () => {
		let requests = 0;
		mockJob(() => {
			requests += 1;
			return requests === 1
				? makeDetail({
						state: "running",
						finished_at: null,
						progress: progress(),
					})
				: makeDetail({ state: "succeeded" });
		});
		await openJob();

		await waitFor(
			() =>
				expect(screen.getByRole("status")).toHaveTextContent("Job succeeded"),
			{ timeout: 4000 },
		);
		await waitFor(() => expect(requests).toBe(3));
		await new Promise((resolve) => setTimeout(resolve, 2500));
		expect(requests).toBe(3);
	}, 15_000);
});

function makeEvent(seq: number, over: Partial<JobEventDto> = {}): JobEventDto {
	return {
		seq,
		at: Date.UTC(2026, 9, 15, 10, 0, seq),
		level: "info",
		kind: "info",
		message: `event ${seq}`,
		path: null,
		script: null,
		...over,
	};
}

const runningJob = () =>
	makeDetail({ state: "running", finished_at: null, progress: progress() });

describe("Job log", () => {
	it("loads new events after the last sequence without repeating them", async () => {
		const afters: Array<string | null> = [];
		server.use(
			http.get("/api/v1/jobs/:id", () => HttpResponse.json(runningJob())),
			http.get("/api/v1/jobs/:id/events", ({ request }) => {
				const after = new URL(request.url).searchParams.get("after");
				afters.push(after);
				if (after === null) {
					return HttpResponse.json({
						events: [makeEvent(1), makeEvent(2)],
						last_seq: 2,
					});
				}
				if (after === "2") {
					return HttpResponse.json({
						events: [makeEvent(2), makeEvent(3)],
						last_seq: 3,
					});
				}
				return HttpResponse.json({ events: [], last_seq: Number(after) });
			}),
		);
		await openJob();

		const log = await screen.findByRole("log");
		expect(await within(log).findByText("event 3")).toBeInTheDocument();
		expect(within(log).getAllByText("event 2")).toHaveLength(1);
		expect(afters[0]).toBeNull();
		expect(afters).toContain("2");
		await waitFor(() => expect(afters).toContain("3"));
		expect(log).toHaveAttribute("aria-live", "off");
		expect(log).toHaveAttribute("tabindex", "0");
		expect(within(log).getAllByText("Info")[0]).toHaveClass("sr-only");
	});

	it("filters by level", async () => {
		mockJob(runningJob(), {
			events: [
				makeEvent(1),
				makeEvent(2, { level: "warning", kind: "vanished", path: "/srv/gone" }),
				makeEvent(3, { level: "error", message: "upload failed" }),
			],
			last_seq: 3,
		});
		await openJob();

		const log = await screen.findByRole("log");
		await within(log).findByText("upload failed");
		await userEvent.click(screen.getByRole("radio", { name: "Warnings" }));
		expect(within(log).getByText("Disappeared")).toBeInTheDocument();
		const gone = within(log)
			.getByText("Disappeared")
			.parentElement?.querySelector("code");
		expect(gone).toHaveTextContent("/srv/gone");
		expect(within(log).queryByText("upload failed")).toBeNull();
		expect(within(log).queryByText("event 1")).toBeNull();

		await userEvent.click(screen.getByRole("radio", { name: "Errors" }));
		expect(within(log).getByText("upload failed")).toBeInTheDocument();
		expect(within(log).queryByText("Disappeared")).toBeNull();
	});

	it("folds consecutive hook output into one copyable block", async () => {
		mockJob(makeDetail(), {
			events: [
				makeEvent(1, {
					kind: "hook_output",
					script: "pre.sh",
					message: "dump start",
				}),
				makeEvent(2, {
					kind: "hook_output",
					script: "pre.sh",
					message: "dump done",
				}),
				makeEvent(3, { message: "backup started" }),
			],
			last_seq: 3,
		});
		await openJob();

		const trigger = await screen.findByRole("button", {
			name: "Output of pre.sh (last 64 KiB)",
		});
		expect(screen.getAllByText(/Output of pre\.sh/)).toHaveLength(1);
		expect(screen.queryByText(/dump start/)).toBeNull();
		await userEvent.click(trigger);
		const block = await screen.findByRole("region", {
			name: "Output of pre.sh (last 64 KiB)",
		});
		expect(block).toHaveTextContent("dump start dump done");
		expect(block.textContent).toBe("dump start\ndump done");
		expect(
			screen.getByRole("button", {
				name: "Copy Output of pre.sh (last 64 KiB)",
			}),
		).toBeVisible();
	});

	it("marks the log limit", async () => {
		mockJob(makeDetail(), {
			events: [
				makeEvent(1),
				makeEvent(2, { level: "warning", kind: "log_limit", message: "limit" }),
			],
			last_seq: 2,
		});
		await openJob();

		expect(
			await screen.findByText("Log limit reached. Later events are not kept."),
		).toBeInTheDocument();
		expect(screen.queryByText("limit")).toBeNull();
	});

	it("replaces the feed after the retention period", async () => {
		let asked = 0;
		server.use(
			http.get("/api/v1/jobs/:id", () =>
				HttpResponse.json(makeDetail({ logs_purged: true })),
			),
			http.get("/api/v1/jobs/:id/events", () => {
				asked += 1;
				return HttpResponse.json({ events: [], last_seq: 0 });
			}),
		);
		await openJob();

		expect(
			await screen.findByText(
				"Logs for this job were removed after 30 days. The result above is kept.",
			),
		).toBeInTheDocument();
		expect(screen.queryByRole("log")).toBeNull();
		expect(asked).toBe(0);
	});

	it("says so when a queued job has logged nothing", async () => {
		mockJob(
			makeDetail({
				state: "queued",
				started_at: null,
				finished_at: null,
				snapshot_id: null,
				stats: null,
			}),
		);
		await openJob();

		expect(await screen.findByText("Nothing logged yet.")).toBeInTheDocument();
	});

	it("offers a jump to the latest line after scrolling up", async () => {
		mockJob(runningJob(), {
			events: [makeEvent(1), makeEvent(2)],
			last_seq: 2,
		});
		await openJob();

		const log = await screen.findByRole("log");
		await within(log).findByText("event 2");
		expect(screen.queryByRole("button", { name: "Jump to latest" })).toBeNull();

		let top = 0;
		Object.defineProperty(log, "scrollHeight", {
			configurable: true,
			value: 2000,
		});
		Object.defineProperty(log, "clientHeight", {
			configurable: true,
			value: 480,
		});
		Object.defineProperty(log, "scrollTop", {
			configurable: true,
			get: () => top,
			set: (value: number) => {
				top = value;
			},
		});
		fireEvent.scroll(log);
		const jump = await screen.findByRole("button", { name: "Jump to latest" });
		await userEvent.click(jump);

		expect(top).toBe(2000);
		expect(screen.queryByRole("button", { name: "Jump to latest" })).toBeNull();
	});

	it("turns the warnings chip into the Warnings filter", async () => {
		mockJob(
			makeDetail({
				state: "running",
				finished_at: null,
				warnings_total: 3,
				progress: progress(),
			}),
			{ events: [makeEvent(1)], last_seq: 1 },
		);
		await openJob();

		await userEvent.click(
			await screen.findByRole("button", { name: "3 warnings" }),
		);

		expect(screen.getByRole("radio", { name: "Warnings" })).toHaveAttribute(
			"data-state",
			"on",
		);
		expect(screen.queryByText("event 1")).toBeNull();
	});
});

const SNAP = "0123456789abcdef0123456789abcdef";

function makeRestore(over: Partial<JobDetail> = {}): JobDetail {
	return makeDetail({
		kind: "restore",
		policy_name: null,
		policy_exists: false,
		snapshot_id: null,
		stats: null,
		restore: {
			snapshot_id: SNAP,
			source_host_key: "host-2",
			source_hostname: "db-1",
			destination: "/var/tmp/restore",
			in_place: false,
			conflict: "overwrite_changed",
			restore_owners: true,
			other_repository: false,
			items: 3,
			started_by: "admin",
		},
		...over,
	});
}

function makeDownload(over: Partial<JobDetail> = {}): JobDetail {
	return makeDetail({
		kind: "download",
		policy_name: null,
		policy_exists: false,
		snapshot_id: null,
		stats: null,
		download: {
			snapshot_id: SNAP,
			format: "tar_gz",
			items: 2,
			bytes_sent: 3_145_728,
			started_by: "admin",
		},
		...over,
	});
}

describe("Restore job page", () => {
	it("shows the phase, storage reads and no empty Result while running", async () => {
		mockJob(
			makeRestore({
				state: "running",
				finished_at: null,
				phase: "restore_files",
				progress: progress({
					scan_done: false,
					bytes_downloaded: 1_048_576,
				}),
			}),
		);
		await openJob();

		expect(
			await screen.findByRole("heading", { name: "Restoring files" }),
		).toBeVisible();
		const bar = screen.getByRole("progressbar", { name: "Restore progress" });
		expect(bar).toHaveAttribute("aria-valuenow", "50");
		expect(screen.getByText("Read from storage")).toBeVisible();
		expect(screen.getByText("data downloaded from the bucket")).toBeVisible();
		expect(screen.getByText("1 MiB")).toBeVisible();
		expect(screen.getByText("Time left")).toBeVisible();
		expect(screen.queryByRole("heading", { name: "Result" })).toBeNull();
		expect(screen.getByRole("button", { name: "Cancel job" })).toBeVisible();
		expect(screen.queryByRole("button", { name: "Run again" })).toBeNull();
		const links = screen.getAllByRole("link", { name: "01234567" });
		expect(links[0]).toHaveAttribute(
			"href",
			`/restore?host=host-2&snapshot=${SNAP}`,
		);
		expect(screen.getByText(/Restore of snapshot/)).toBeVisible();
	});

	it("names the metadata phase", async () => {
		mockJob(
			makeRestore({
				state: "running",
				finished_at: null,
				phase: "restore_metadata",
				progress: progress(),
			}),
		);
		await openJob();
		expect(
			await screen.findByRole("heading", {
				name: "Applying permissions and times",
			}),
		).toBeVisible();
	});

	it("explains an offline host", async () => {
		mockJob(
			makeRestore({
				state: "running",
				finished_at: null,
				host_online: false,
				progress: progress(),
			}),
		);
		await openJob();
		expect(
			await screen.findByText(
				"web-1 is offline. The agent keeps restoring and reports the result when it reconnects.",
			),
		).toBeVisible();
	});

	it("explains a queue wait", async () => {
		mockJob(
			makeRestore({
				state: "queued",
				started_at: null,
				finished_at: null,
				queue_reason: "host_busy",
			}),
		);
		await openJob();
		expect(
			await screen.findByText("Waiting for another job on web-1 to finish."),
		).toBeVisible();
	});

	it("does not blame another job when nothing holds the host", async () => {
		mockJob(
			makeRestore({
				state: "queued",
				started_at: null,
				finished_at: null,
				queue_reason: null,
				host_online: true,
			}),
		);
		await openJob();
		expect(
			(await screen.findAllByText("Waiting in the queue"))[0],
		).toBeVisible();
		expect(screen.queryByText(/Waiting for another job/)).toBeNull();
		expect(screen.queryByText(/to connect/)).toBeNull();
	});

	it("shows the job parameters and the result when it is done", async () => {
		mockJob(
			makeRestore({
				state: "warnings",
				warnings_total: 2,
				restore_result: {
					created: 10,
					overwritten: 4,
					skipped: 1,
					files: 15,
					bytes: 2_097_152,
				},
			}),
		);
		await openJob();

		const jobCard = (
			await screen.findByRole("heading", { name: "Job" })
		).closest("[data-slot=card]") as HTMLElement;
		expect(within(jobCard).getByText("db-1")).toBeVisible();
		const destination = within(jobCard).getByTitle("web-1:/var/tmp/restore");
		expect(destination).toHaveTextContent("web-1:/var/tmp/restore");
		expect(destination.querySelector("wbr")).not.toBeNull();
		expect(within(jobCard).getByText("Existing files")).toBeVisible();
		expect(within(jobCard).getByText("Overwrite changed files")).toBeVisible();
		expect(within(jobCard).getByText("Restore original owners")).toBeVisible();
		expect(within(jobCard).getByText("admin")).toBeVisible();

		const result = screen
			.getByRole("heading", { name: "Result" })
			.closest("[data-slot=card]") as HTMLElement;
		for (const [label, value] of [
			["Created", "10"],
			["Overwritten", "4"],
			["Skipped", "1"],
			["Warnings", "2"],
		]) {
			expect(
				within(result).getByText(label).nextElementSibling,
			).toHaveTextContent(value);
		}
		expect(screen.queryByRole("button", { name: "Run again" })).toBeNull();
	});

	it("cancels with the restore wording", async () => {
		mockJob(
			makeRestore({
				state: "running",
				finished_at: null,
				progress: progress(),
			}),
		);
		await openJob();
		await userEvent.click(
			await screen.findByRole("button", { name: "Cancel job" }),
		);
		const dialog = await screen.findByRole("alertdialog");
		expect(within(dialog).getByText("Cancel this restore?")).toBeVisible();
		expect(
			within(dialog).getByText(
				"The host stops writing. Files already written stay on the host, so run it again to finish.",
			),
		).toBeVisible();
	});

	it("explains a destination that is not empty with the path", async () => {
		mockJob(
			makeRestore({
				state: "failed",
				error_code: "restore_target_not_empty",
				error_message: "target not empty",
			}),
		);
		await openJob();
		const alert = await screen.findByRole("alert");
		expect(alert).toHaveTextContent(
			"The destination folder is not empty. /var/tmp/restore on web-1 has content and the restore was set to stop. Choose an empty folder or another option, then restore again.",
		);
		expect(alert.querySelector("wbr")).not.toBeNull();
	});

	it("explains a destination outside the allowed roots with host and path", async () => {
		mockJob(
			makeRestore({
				state: "failed",
				error_code: "restore_outside_roots",
				error_message: "outside roots",
			}),
		);
		await openJob();
		expect(await screen.findByRole("alert")).toHaveTextContent(
			"The agent on web-1 only restores into the folders in its restore.allowed_restore_roots setting, and /var/tmp/restore is not one of them.",
		);
	});

	it("explains a disabled in-place restore with the host", async () => {
		mockJob(
			makeRestore({
				state: "failed",
				error_code: "restore_in_place_disabled",
				error_message: "in place disabled",
			}),
		);
		await openJob();
		expect(await screen.findByRole("alert")).toHaveTextContent(
			"Restoring over the original files is turned off on web-1. Set restore.allow_in_place: true",
		);
	});

	it("falls back to the server message for other restore errors", async () => {
		mockJob(
			makeRestore({
				state: "failed",
				error_code: "restore_agent_outdated",
				error_message: "Update the agent on this host to restore to it.",
			}),
		);
		await openJob();
		expect(
			await screen.findByText(
				"The restore failed. Update the agent on this host to restore to it. Check the log, then restore again.",
			),
		).toBeVisible();
	});

	it("labels restore warnings in the log", async () => {
		mockJob(makeRestore({ state: "warnings", warnings_total: 1 }), {
			events: [
				makeEvent(1, {
					level: "warning",
					kind: "owner_not_applied",
					path: "/etc/app.conf",
					message: "chown failed",
				}),
			],
			last_seq: 1,
		});
		await openJob();
		const log = await screen.findByRole("log");
		expect(await within(log).findByText("Owner not applied")).toBeVisible();
	});
});

function makeContainerRestore(over: Partial<JobDetail> = {}): JobDetail {
	const base = makeRestore();
	return makeRestore({
		hostname: "pve-01",
		restore: {
			...base.restore,
			snapshot_id: SNAP,
			source_host_key: "host-2",
			source_hostname: "pve-01",
			destination: "",
			guest: {
				node: "pve-01",
				replace: false,
				storage: "local-lvm",
				vmid: 105,
			},
		} as NonNullable<JobDetail["restore"]>,
		...over,
	});
}

const guestReport = (
	over: NonNullable<NonNullable<JobDetail["restore_result"]>["guest"]> = {},
) => ({
	created: 12,
	overwritten: 0,
	skipped: 0,
	files: 12,
	bytes: 1024,
	guest: {
		vmid: 105,
		name: "dns",
		node: "pve-01",
		storage: "local-lvm",
		replaced: false,
		unprivileged: true,
		root_host_uid: 100000,
		new_mac_nets: ["net0"],
		network: [],
		dropped: [],
		dropped_total: 0,
		...over,
	},
});

describe("Container restore job page", () => {
	const mockSource = () =>
		server.use(
			http.get("/api/v1/restore/snapshots/:id/container", () =>
				HttpResponse.json(containerFacts()),
			),
		);

	it.each([
		["viewer", 0],
		["operator", 1],
	] as const)(
		"asks for the source container as %s %i times",
		async (role, times) => {
			let asked = 0;
			server.use(
				http.get("/api/v1/restore/snapshots/:id/container", () => {
					asked += 1;
					return HttpResponse.json(containerFacts());
				}),
			);
			mockJob(makeContainerRestore());
			const { queryClient } = await openJob("job-1", role);
			expect(await screen.findByText("Started by")).toBeVisible();
			await waitFor(() => expect(queryClient.isFetching()).toBe(0));
			expect(asked).toBe(times);
		},
	);

	it("confirms what happened, the kept interfaces and the dropped keys", async () => {
		mockSource();
		mockJob(
			makeContainerRestore({
				restore_result: guestReport({
					network: [{ key: "net0", value: "bridge=vmbr0,name=eth0" }],
					dropped: [
						{ key: "lxc.apparmor.profile", value: "unconfined", reason: "lxc" },
						{ key: "pct.fw", value: "", reason: "firewall" },
					],
					dropped_total: 2,
				}),
			}),
		);
		await openJob();
		expect(
			await screen.findByText("Restore of CT 200 · dns as CT 105"),
		).toBeVisible();
		const job = (await screen.findByRole("heading", { name: "Job" })).closest(
			"[data-slot=card]",
		) as HTMLElement;
		expect(within(job).getByText("pve-01")).toBeVisible();
		expect(
			await within(job).findByText("CT 200 · dns on pve-01"),
		).toBeVisible();
		expect(within(job).getByText("CT 105 · dns, local-lvm")).toBeVisible();
		const result = screen
			.getByRole("heading", { name: "Result" })
			.closest("[data-slot=card]") as HTMLElement;
		expect(
			within(result).getByText("CT 105 is stopped, start on boot is off"),
		).toBeVisible();
		expect(within(result).getByText("New MAC addresses on net0")).toBeVisible();
		expect(within(result).getByText("Unprivileged, 0 → 100000")).toBeVisible();
		expect(within(result).getByText("Network interfaces kept")).toBeVisible();
		expect(within(result).getByText(/bridge=vmbr0,name=eth0/)).toBeVisible();
		const dropped = screen
			.getByRole("heading", { name: "Config keys not restored · 2" })
			.closest("[data-slot=card]") as HTMLElement;
		expect(within(dropped).getByText(/lxc.apparmor.profile/)).toBeVisible();
		expect(within(dropped).getByText(/pct.fw/)).toBeVisible();
		expect(
			within(dropped).getByText(/Firewall rules aren't restored/),
		).toBeVisible();
		expect(
			within(dropped).getByText(/Add them back in Proxmox if you trust them/),
		).toBeVisible();
		expect(
			within(dropped).getByRole("link", {
				name: "Why Lodestore drops these keys",
			}),
		).toHaveAttribute(
			"href",
			"https://lodestore.dev/docs/guides/proxmox-containers/",
		);
	});

	it("has no dropped-keys card when the agent dropped nothing", async () => {
		mockSource();
		mockJob(makeContainerRestore({ restore_result: guestReport() }));
		await openJob();
		await screen.findByText("CT 105 is stopped, start on boot is off");
		expect(screen.queryByText(/Config keys not restored/)).toBeNull();
	});

	it("says a replaced container was replaced", async () => {
		mockSource();
		const base = makeContainerRestore();
		mockJob(
			makeContainerRestore({
				restore: {
					...base.restore,
					guest: {
						node: "pve-01",
						replace: true,
						storage: "local-lvm",
						vmid: 105,
					},
				} as NonNullable<JobDetail["restore"]>,
				restore_result: guestReport({ replaced: true, new_mac_nets: [] }),
			}),
		);
		await openJob();
		expect(
			await screen.findByText(
				"All volumes of CT 105 were replaced with the snapshot",
			),
		).toBeVisible();
		expect(screen.queryByText(/New MAC addresses/)).toBeNull();
		expect(
			screen.getByText("Restore of CT 200 · dns over CT 105"),
		).toBeVisible();
	});

	it.each([
		[
			"guest_running",
			"CT 105 · dns is running. Stop it in Proxmox, then try again.",
			"CT 105 · dns is running. Stop it in Proxmox, then try again.",
		],
		[
			"guest_ha_managed",
			"CT 105 · dns is managed by HA. Remove it from HA in Proxmox, then try again.",
			"CT 105 · dns is managed by HA. Remove it from HA in Proxmox, then try again.",
		],
		[
			"guest_target_changed",
			"CT 105 is not the container that was confirmed (x).",
			"CT 105 changed after you confirmed the replace. Nothing was restored. Check the container and confirm again.",
		],
		[
			"restore_expired",
			"x",
			"The replace was confirmed more than 15 minutes ago. Confirm it again.",
		],
		[
			"guest_plugin_missing",
			"x",
			"The Lodestore plugin is missing or was changed on pve-01. Run lodestore-agent pve install there.",
		],
		[
			"guest_in_place_disabled",
			"x",
			"Replacing containers is turned off on pve-01. Run lodestore-agent pve install --allow-guest-in-place on the node, then restore again.",
		],
		[
			"restore_vmid_taken",
			"x",
			"VMID 105 is taken. Nothing was restored. Restore again with another VMID.",
		],
		[
			"restore_snapshot_not_ct",
			"x",
			"This snapshot is not of a container, so nothing was restored. Choose a container snapshot.",
		],
		[
			"restore_incomplete",
			"x",
			"Some files of the snapshot could not be read, so the container was not restored and nothing was replaced. Check the log and the repository, or restore another snapshot.",
		],
		[
			"guest_target_has_snapshots",
			"x",
			"CT 105 has Proxmox snapshots, which a replace would delete. Nothing was restored. Remove the snapshots in Proxmox or restore to a new VMID.",
		],
		[
			"restore_no_space",
			"not enough free space on the staging volume",
			"The restore failed. Not enough free space on the staging volume. Check the log, then restore again.",
		],
	])("explains %s in the existing error view", async (code, message, text) => {
		mockSource();
		mockJob(
			makeContainerRestore({
				state: "failed",
				error_code: code,
				error_message: message,
			}),
		);
		await openJob();
		const alert = await screen.findByRole("alert");
		expect(alert).toHaveTextContent(text);
	});
});

describe("VM restore job page", () => {
	const mockVmSource = () =>
		server.use(
			http.get("/api/v1/restore/snapshots/:id/vm", () =>
				HttpResponse.json(vmFacts()),
			),
		);

	const makeVmRestore = (
		guestOver: { replace?: boolean; storage?: string; vmid?: number } = {},
		over: Partial<JobDetail> = {},
	) => {
		const base = makeContainerRestore();
		return makeContainerRestore({
			restore: {
				...base.restore,
				guest: {
					kind: "vm",
					node: "pve-01",
					replace: false,
					storage: "local-lvm",
					vmid: 112,
					...guestOver,
				},
			} as NonNullable<JobDetail["restore"]>,
			...over,
		});
	};

	const vmReport = (
		over: NonNullable<NonNullable<JobDetail["restore_result"]>["guest"]> = {},
	) => {
		const report = guestReport({
			vmid: 112,
			name: "web",
			unprivileged: false,
			root_host_uid: undefined,
			new_mac_nets: ["net0"],
			...over,
		});
		return report;
	};

	it("names the VM, its storage, the effects and the keys it dropped", async () => {
		mockVmSource();
		mockJob(
			makeVmRestore(
				{},
				{
					restore_result: vmReport({
						dropped: [
							{ key: "hostpci0", value: "0000:01:00", reason: "hostpci" },
						],
						dropped_total: 1,
					}),
				},
			),
		);
		await openJob();
		expect(
			await screen.findByText("Restore of VM 104 · web as VM 112"),
		).toBeVisible();
		const job = (await screen.findByRole("heading", { name: "Job" })).closest(
			"[data-slot=card]",
		) as HTMLElement;
		expect(
			await within(job).findByText("VM 104 · web on pve-01"),
		).toBeVisible();
		expect(within(job).getByText("VM 112 · web, local-lvm")).toBeVisible();
		const result = screen
			.getByRole("heading", { name: "Result" })
			.closest("[data-slot=card]") as HTMLElement;
		expect(
			within(result).getByText("VM 112 is stopped, start on boot is off"),
		).toBeVisible();
		expect(within(result).getByText("New MAC addresses on net0")).toBeVisible();
		expect(within(result).queryByText(/Unprivileged/)).toBeNull();
		const dropped = screen
			.getByRole("heading", { name: "Config keys not restored · 1" })
			.closest("[data-slot=card]") as HTMLElement;
		expect(
			within(dropped).getByText("Passes a device of the node into the VM"),
		).toBeVisible();
	});

	it("lists every storage of the VM", async () => {
		mockVmSource();
		mockJob(
			makeVmRestore(
				{},
				{
					restore_result: vmReport({ storage: "local-lvm, local-zfs" }),
				},
			),
		);
		await openJob();
		expect(
			await screen.findByText("VM 112 · web, local-lvm, local-zfs"),
		).toBeVisible();
	});

	it("says a replaced VM was replaced", async () => {
		mockVmSource();
		mockJob(
			makeVmRestore(
				{ replace: true, vmid: 303 },
				{
					restore_result: vmReport({
						vmid: 303,
						name: "db",
						replaced: true,
						new_mac_nets: [],
					}),
				},
			),
		);
		await openJob();
		expect(
			await screen.findByText("Restore of VM 104 · web over VM 303"),
		).toBeVisible();
		expect(
			screen.getByText("All disks of VM 303 were replaced with the snapshot"),
		).toBeVisible();
	});

	it.each([
		"guest_ha_managed",
		"guest_running",
		"guest_target_has_snapshots",
		"guest_target_template",
		"guest_target_locked",
		"guest_target_changed",
		"restore_storage_invalid",
		"restore_config_invalid",
		"restore_nbd_unavailable",
		"restore_no_space",
		"qm_restore_failed",
		"restore_plan_invalid",
		"restore_snapshot_not_vm",
	])("shows the text of the agent for %s as it is", async (code) => {
		mockVmSource();
		mockJob(
			makeVmRestore(
				{},
				{
					state: "failed",
					error_code: code,
					error_message: `agent says ${code}`,
				},
			),
		);
		await openJob();
		expect(await screen.findByRole("alert")).toHaveTextContent(
			`agent says ${code}`,
		);
	});

	it("keeps the line breaks of the agent about the state of the target", async () => {
		mockVmSource();
		const message =
			"VM 303 was replaced only in part.\nscsi0 is restored.\nscsi1 stays attached as unused0.";
		mockJob(
			makeVmRestore(
				{ replace: true, vmid: 303 },
				{
					state: "failed",
					error_code: "qm_restore_failed",
					error_message: message,
				},
			),
		);
		await openJob();
		const alert = await screen.findByRole("alert");
		expect(alert.textContent).toContain(message);
		expect(alert).toHaveClass("whitespace-pre-line");
	});
});

describe("Container backup job errors", () => {
	it.each([
		[
			"guest_plugin_missing",
			/The Lodestore plugin is missing or was changed on web-1\./,
		],
		[
			"guest_not_local",
			/The container is not on web-1, so nothing was backed up\./,
		],
		["source_unknown", /The agent on web-1 has not listed its sources/],
		["ct_mode_mismatch", /backed up in a mode Lodestore did not expect/],
	])("explains %s", async (code, text) => {
		mockJob(
			makeDetail({ state: "failed", error_code: code, error_message: "x" }),
		);
		await openJob();
		expect(await screen.findByRole("alert")).toHaveTextContent(text);
	});

	it("names the kind of source the agent has not listed", async () => {
		mockJob(
			makeDetail({
				state: "failed",
				error_code: "source_unknown",
				error_message: "x",
				error_detail: { source_type: "postgres" },
			}),
		);
		await openJob();
		expect(await screen.findByRole("alert")).toHaveTextContent(
			/has not listed its PostgreSQL databases since the job was queued/,
		);
	});

	it("says every selected source already has a job when the run coalesced", async () => {
		mockJob(
			makeDetail({
				state: "cancelled",
				error_code: "coalesced",
				error_message: "x",
			}),
		);
		await openJob();
		expect(
			await screen.findByText(
				"Every selected source already has a job in progress.",
			),
		).toBeVisible();
	});

	it("says why a restore did not start when its author lost the right to it", async () => {
		mockJob(
			makeRestore({
				state: "cancelled",
				error_code: "author_lost_access",
				error_message: "x",
			}),
		);
		await openJob();
		expect(
			await screen.findByText(
				"Not started: the user who asked for this restore no longer has the right to it.",
			),
		).toBeVisible();
	});
});

function makeDbRestore(
	over: Partial<JobDetail> = {},
	info: Partial<
		NonNullable<NonNullable<JobDetail["restore"]>["database"]>
	> = {},
): JobDetail {
	const base = makeRestore();
	return makeRestore({
		hostname: "db1",
		restore: {
			...base.restore,
			source_host_key: "host-1",
			source_hostname: "db1",
			destination: "",
			database: {
				cross_host: false,
				database: "shop_copy",
				engine: "postgres",
				port: 5432,
				replace: false,
				server_id: "srv-1",
				source_database: "shop",
				source_hostname: "db1",
				...info,
			},
		} as NonNullable<JobDetail["restore"]>,
		...over,
	});
}

describe("Database restore job page", () => {
	it("names what the restore did", async () => {
		mockJob(
			makeDbRestore({
				restore_result: {
					database: {
						database: "shop_copy",
						roles_created: ["app_owner"],
						roles_created_total: 1,
						events_disabled: 2,
						props_not_applied: ["acl", "settings", "comment"],
					},
				},
			}),
		);
		await openJob();
		expect(
			await screen.findByText("Restore of shop as shop_copy on db1"),
		).toBeVisible();
		const job = screen
			.getByRole("heading", { name: "Job" })
			.closest("[data-slot=card]") as HTMLElement;
		expect(within(job).getByText("PostgreSQL · port 5432")).toBeVisible();
		const result = screen
			.getByRole("heading", { name: "Result" })
			.closest("[data-slot=card]") as HTMLElement;
		expect(within(result).getByText("Created shop_copy on db1")).toBeVisible();
		expect(
			within(result).getByText("Created 1 role without login: app_owner"),
		).toBeVisible();
		expect(
			within(result).getByText("Turned off 2 events in shop_copy"),
		).toBeVisible();
		expect(
			within(result).getByText(
				"Not applied to shop_copy: database grants, settings, comment",
			),
		).toBeVisible();
	});

	it.each([
		["mysql", 1, "Created 1 locked account for definers: ghost@localhost"],
		[
			"mariadb",
			3,
			"Created 3 locked accounts for definers: ghost@localhost and 2 more",
		],
	])(
		"names locked definer accounts of a %s restore",
		async (engine, total, text) => {
			mockJob(
				makeDbRestore(
					{
						restore_result: {
							database: {
								database: "shop_copy",
								roles_created: ["ghost@localhost"],
								roles_created_total: total,
							},
						},
					},
					{ engine, port: 3306 },
				),
			);
			await openJob();
			expect(await screen.findByText(text)).toBeVisible();
			expect(screen.queryByText(/without login/)).toBeNull();
		},
	);

	it("names the source host when the dump came from another host", async () => {
		mockJob(makeDbRestore({}, { cross_host: true, source_hostname: "db0" }));
		await openJob();
		expect(
			await screen.findByText("Restore of shop from db0 as shop_copy on db1"),
		).toBeVisible();
	});

	it("says a replace kept the old database", async () => {
		mockJob(
			makeDbRestore(
				{
					restore_result: {
						database: {
							database: "shop",
							replaced: true,
							before_name: "shop_before_restore_2026_12_02",
						},
					},
				},
				{ replace: true, database: "shop" },
			),
		);
		await openJob();
		expect(await screen.findByText("Replace of shop on db1")).toBeVisible();
		expect(screen.getByText("Replaced shop on db1")).toBeVisible();
		expect(
			screen.getByText("Renamed shop to shop_before_restore_2026_12_02"),
		).toBeVisible();
	});

	it("does not claim a rename after an interrupted replace", async () => {
		mockJob(
			makeDbRestore(
				{
					state: "interrupted",
					error_code: "db_replace_interrupted",
					error_message: "x",
					restore_result: {
						database: { database: "shop", replaced: false, before_name: "" },
					},
				},
				{ replace: true, database: "shop" },
			),
		);
		await openJob();
		expect(await screen.findByText(/shop is not touched/)).toBeVisible();
		expect(screen.queryByText(/Renamed shop to/)).toBeNull();
	});

	it.each([
		["db_exists", /shop_copy already exists on db1\. Nothing was restored/],
		["db_client_too_old", /dump tools on db1 are older than the server/],
		["db_in_place_disabled", /restore\.allow_db_in_place: true/],
		["db_no_space", /not enough free space on db1/],
		["db_replace_interrupted", /shop is not touched/],
	])("explains %s", async (code, text) => {
		mockJob(
			makeDbRestore({
				state: "failed",
				error_code: code,
				error_message: "x",
			}),
		);
		await openJob();
		expect(await screen.findByRole("alert")).toHaveTextContent(text);
	});

	it.each([
		[
			"db_cross_schema_reference",
			"The dump of table `child` refers to another schema.",
			"Recovery by hand",
			"recovery-by-hand",
		],
		[
			"db_restore_isolation",
			"The loading account `lode_load` could not be created.",
			"What the account that loads the dump may do",
			"the-account-that-loads-the-dump",
		],
		[
			"db_definer_not_restored",
			"The definer `ghost`@`localhost` of view `v` was not restored.",
			"How a restore keeps definers",
			"what-a-restore-changes",
		],
		[
			"db_binlog_statement",
			"binlog_format is STATEMENT and the dump has function `f`. Use ROW or MIXED.",
			"Recovery by hand",
			"recovery-by-hand",
		],
	])(
		"shows the agent's text and the guide for %s",
		async (code, message, label, anchor) => {
			mockJob(
				makeDbRestore(
					{ state: "failed", error_code: code, error_message: message },
					{ engine: "mysql", port: 3306 },
				),
			);
			await openJob();
			expect(await screen.findByRole("alert")).toHaveTextContent(message);
			expect(screen.getByRole("link", { name: label })).toHaveAttribute(
				"href",
				`https://lodestore.dev/docs/guides/mysql/#${anchor}`,
			);
		},
	);

	it("falls back to the generic text when the agent sent no message for a new code", async () => {
		mockJob(
			makeDbRestore(
				{
					state: "failed",
					error_code: "db_cross_schema_reference",
					error_message: "  ",
				},
				{ engine: "mysql", port: 3306 },
			),
		);
		await openJob();
		const alert = await screen.findByRole("alert");
		expect(alert.textContent?.trim()).not.toBe("");
	});

	it("links the guide when the agent cannot sign in", async () => {
		mockJob(
			makeDbRestore({
				state: "failed",
				error_code: "db_access_denied",
				error_message: "x",
			}),
		);
		await openJob();
		expect(await screen.findByRole("alert")).toHaveTextContent(
			/could not sign in to the database server/,
		);
		expect(
			screen.getByRole("link", {
				name: "How the agent signs in to the database server",
			}),
		).toHaveAttribute(
			"href",
			"https://lodestore.dev/docs/guides/postgresql/#credentials",
		);
	});

	it("names the database an interrupted restore left behind", async () => {
		mockJob(
			makeDbRestore({
				state: "interrupted",
				error_code: "db_restore_interrupted",
				restore_result: { database: { database: "shop_copy" } },
			}),
		);
		await openJob();
		expect(await screen.findByRole("note")).toHaveTextContent(
			/while restoring into shop_copy\. shop_copy is not complete/,
		);
	});

	it("shows the journal and step of a replace the agent could not finish", async () => {
		mockJob(
			makeDbRestore(
				{
					state: "interrupted",
					error_code: "db_replace_incomplete",
					error_detail: {
						step: "swap",
						journal: "/var/lib/lodestore/db/shop.journal",
						record: "/var/lib/lodestore/db/shop.json",
					},
				},
				{ replace: true, database: "shop" },
			),
		);
		await openJob();
		const note = await screen.findByRole("note");
		expect(note).toHaveTextContent(
			/The replace of shop did not finish \(step: swap\)/,
		);
		expect(note).toHaveTextContent(/Journal: .*shop\.journal/);
		expect(note).toHaveTextContent(/Record: .*shop\.json/);
	});

	it("tells PostgreSQL may refuse connections and shows the rollback command", async () => {
		const rollback = 'ALTER DATABASE "shop" WITH ALLOW_CONNECTIONS true;';
		mockJob(
			makeDbRestore(
				{
					state: "interrupted",
					error_code: "db_replace_incomplete",
					error_detail: { pending: "true", rollback },
				},
				{ replace: true, database: "shop" },
			),
		);
		await openJob();
		const note = await screen.findByRole("note");
		expect(note).toHaveTextContent(/datallowconn = false/);
		expect(note).toHaveTextContent(/retries every minute/);
		expect(within(note).getByText(rollback).tagName).toBe("CODE");
	});

	it("tells MySQL which objects the agent puts back and which are left to the journal", async () => {
		mockJob(
			makeDbRestore(
				{
					state: "interrupted",
					error_code: "db_replace_incomplete",
					error_detail: {
						pending: "true",
						journal: "/var/lib/lodestore/db/shop.journal",
						triggers: "3",
					},
				},
				{ replace: true, database: "shop", engine: "mysql" },
			),
		);
		await openJob();
		const note = await screen.findByRole("note");
		expect(note).toHaveTextContent(
			/Put back 3 triggers\. Finish views, routines and events by the journal \/var\/lib\/lodestore\/db\/shop\.journal, then delete the record\./,
		);
	});

	it("names the record of an earlier restore that is still open", async () => {
		mockJob(
			makeDbRestore({
				state: "failed",
				error_code: "db_restore_pending",
				error_detail: { record: "/var/lib/lodestore/db/shop.json" },
			}),
		);
		await openJob();
		expect(await screen.findByRole("alert")).toHaveTextContent(
			/An earlier restore on this server is not finished: .*shop\.json\. Finish or roll back the earlier restore first\./,
		);
		expect(
			screen.getByRole("link", { name: "Recovery by hand" }),
		).toHaveAttribute(
			"href",
			"https://lodestore.dev/docs/guides/postgresql/#recovery-by-hand",
		);
	});
});

describe("Download job page", () => {
	it("shows the stream phase with Sent and Speed and no bar or actions", async () => {
		mockJob(
			makeDownload({
				state: "running",
				finished_at: null,
				progress: progress({ bytes_done: 2_097_152, speed_bps: 1024 }),
			}),
		);
		await openJob();

		expect(
			await screen.findByRole("heading", { name: "Streaming the archive" }),
		).toBeVisible();
		expect(screen.getByText("Sent")).toBeVisible();
		expect(screen.getByText("Speed")).toBeVisible();
		expect(screen.queryByRole("progressbar")).toBeNull();
		expect(screen.queryByRole("button", { name: "Cancel job" })).toBeNull();
		expect(screen.queryByRole("button", { name: "Run again" })).toBeNull();
		expect(screen.queryByRole("log")).toBeNull();
	});

	it("shows the job card and what was sent", async () => {
		mockJob(makeDownload());
		await openJob();

		const jobCard = (
			await screen.findByRole("heading", { name: "Job" })
		).closest("[data-slot=card]") as HTMLElement;
		expect(within(jobCard).getByText("tar.gz")).toBeVisible();
		expect(within(jobCard).getByText("2 items")).toBeVisible();
		const result = screen
			.getByRole("heading", { name: "Result" })
			.closest("[data-slot=card]") as HTMLElement;
		expect(within(result).getByText("3 MiB")).toBeVisible();
	});

	it("says the archive is incomplete when the connection closed", async () => {
		mockJob(makeDownload({ state: "interrupted" }));
		await openJob();
		expect(
			await screen.findByText(
				"The connection closed before the archive was complete. The file you received is incomplete. Download it again.",
			),
		).toBeVisible();
	});

	it("shows a host without an agent as plain text", async () => {
		mockJob(
			makeDownload({ host_id: "agentless:old-box", hostname: "old-box" }),
		);
		await openJob();
		const jobCard = (
			await screen.findByRole("heading", { name: "Job" })
		).closest("[data-slot=card]") as HTMLElement;
		expect(within(jobCard).getByText("old-box")).toBeVisible();
		expect(within(jobCard).queryByRole("link", { name: "old-box" })).toBeNull();
	});
});

describe("Backup job page link to Restore", () => {
	it("links the snapshot to Restore", async () => {
		mockJob(makeDetail());
		await openJob();
		expect(
			await screen.findByRole("link", { name: "Browse files" }),
		).toHaveAttribute("href", `/restore?host=host-1&snapshot=${SNAP}`);
		expect(
			screen.getByRole("link", { name: "View host snapshots" }),
		).toBeVisible();
	});
});

const retained = (
	over: Partial<NonNullable<JobDetail["retention"]>> = {},
): NonNullable<JobDetail["retention"]> => ({
	state: "done",
	forgot: 0,
	kept: 0,
	blocked: [],
	...over,
});

describe("Job page phase 5 additions", () => {
	it("speed tile shows limit and throttled", async () => {
		const MIB = 1024 * 1024;
		mockJob(
			makeDetail({
				state: "running",
				finished_at: null,
				limits: { upload_rate_bps: 50 * MIB },
				progress: progress({
					speed_bps: 80 * MIB,
					upload_speed_bps: 48 * MIB,
				}),
			}),
		);
		await openJob();

		const tile = (await screen.findByText("Speed")).closest(
			"[data-slot=card]",
		) as HTMLElement;
		expect(within(tile).getByText("48 MiB/s")).toBeInTheDocument();
		expect(within(tile).getByText("of 50 MiB/s limit")).toBeInTheDocument();
		const badge = within(tile).getByText("Throttled");
		expect(badge).toHaveAttribute("tabindex", "0");
		await userEvent.hover(badge);
		expect(await screen.findByRole("tooltip")).toHaveTextContent(
			"The upload is held at the limit set in the policy.",
		);
	});

	it("speed tile below the limit has no throttled badge", async () => {
		const MIB = 1024 * 1024;
		mockJob(
			makeDetail({
				state: "running",
				finished_at: null,
				limits: { upload_rate_bps: 50 * MIB },
				progress: progress({ upload_speed_bps: 10 * MIB }),
			}),
		);
		await openJob();

		expect(await screen.findByText("of 50 MiB/s limit")).toBeInTheDocument();
		expect(screen.queryByText("Throttled")).toBeNull();
	});

	it("speed tile without limit unchanged", async () => {
		mockJob(
			makeDetail({
				state: "running",
				finished_at: null,
				limits: null,
				progress: progress({ upload_speed_bps: 5000 }),
			}),
		);
		await openJob();

		expect(await screen.findByText("1 KiB/s")).toBeInTheDocument();
		expect(screen.getByText("average of the last 10 s")).toBeInTheDocument();
		expect(screen.queryByText("Throttled")).toBeNull();
	});

	it("job card limits row", async () => {
		mockJob(
			makeDetail({
				limits: {
					upload_rate_bps: 50 * 1024 * 1024,
					nice: 10,
					ionice_class: "idle",
				},
			}),
		);
		await openJob();

		const card = (await screen.findByRole("heading", { name: "Job" })).closest(
			"[data-slot=card]",
		) as HTMLElement;
		expect(within(card).getByText("Limits")).toBeInTheDocument();
		expect(
			within(card).getByText("Upload 50 MiB/s · nice 10 · I/O idle"),
		).toBeInTheDocument();
	});

	it("job card has no limits row without limits", async () => {
		mockJob(makeDetail({ limits: { upload_rate_bps: null, nice: null } }));
		await openJob();

		const card = (await screen.findByRole("heading", { name: "Job" })).closest(
			"[data-slot=card]",
		) as HTMLElement;
		expect(within(card).queryByText("Limits")).toBeNull();
	});

	it.each([
		["schedule", "Schedule"],
		["catchup", "Catch-up after a missed run"],
		["manual", "Run now"],
	] as const)("job source labels: %s", async (origin, label) => {
		mockJob(makeDetail({ origin }));
		await openJob();
		const card = (await screen.findByRole("heading", { name: "Job" })).closest(
			"[data-slot=card]",
		) as HTMLElement;
		expect(within(card).getByText(label)).toBeInTheDocument();
	});

	it.each<[string, JobDetail["retention"], string | null]>([
		["done", retained({ forgot: 2, kept: 5 }), "Forgot 2, kept 5"],
		["nothing", retained(), "Nothing to forget"],
		[
			"blocked",
			retained({
				forgot: 3,
				blocked: [{ id: "a", reason: "Object Lock is on" }],
			}),
			"Forgot 3. 1 could not be deleted.",
		],
		["skipped", { state: "skipped" }, null],
		["none", null, null],
	])("retention row states: %s", async (_name, retention, text) => {
		mockJob(makeDetail({ retention }));
		await openJob();
		const result = (
			await screen.findByRole("heading", { name: "Result" })
		).closest("[data-slot=card]") as HTMLElement;
		if (text === null) {
			expect(within(result).queryByText("Retention")).toBeNull();
		} else {
			expect(within(result).getByText("Retention")).toBeInTheDocument();
			expect(within(result).getByText(text)).toBeInTheDocument();
		}
		expect(screen.getByText("Succeeded")).toBeInTheDocument();
	});

	it("retention blocked reason in tooltip", async () => {
		mockJob(
			makeDetail({
				retention: retained({
					forgot: 1,
					blocked: [{ id: "a", reason: "Object Lock is on" }],
				}),
			}),
		);
		await openJob();

		await userEvent.hover(
			await screen.findByText("Forgot 1. 1 could not be deleted."),
		);
		expect(
			(await screen.findAllByText("Object Lock is on")).length,
		).toBeGreaterThan(0);
	});

	it("applying retention phase", async () => {
		mockJob(makeDetail({ retention: { state: "running" } }));
		await openJob();

		expect(
			await screen.findByRole("heading", { name: "Applying retention" }),
		).toBeInTheDocument();
		expect(screen.getByText("Succeeded")).toBeInTheDocument();
		const result = screen.getByRole("heading", { name: "Result" });
		expect(
			within(result.closest("[data-slot=card]") as HTMLElement).queryByText(
				"Retention",
			),
		).toBeNull();
	});

	it("suspicious snapshot in result", async () => {
		mockJob(makeDetail({ snapshot_suspicious: true }));
		await openJob();

		const result = (
			await screen.findByRole("heading", { name: "Result" })
		).closest("[data-slot=card]") as HTMLElement;
		const badge = within(result).getByText("Suspicious");
		expect(badge).toHaveAttribute("data-status", "suspicious");
		expect(
			screen.getByText("Retention does not count this snapshot."),
		).toBeInTheDocument();
		expect(
			screen.getByRole("link", { name: "Review snapshot" }),
		).toHaveAttribute(
			"href",
			"/restore?host=host-1&snapshot=0123456789abcdef0123456789abcdef",
		);
		expect(screen.getByText("Succeeded")).toBeInTheDocument();
	});

	it("log shows server records", async () => {
		mockJob(runningJob(), {
			events: [
				makeEvent(-1, {
					level: "warning",
					kind: "limits_ignored",
					message: "The agent does not support limits.",
				}),
				makeEvent(0, {
					kind: "catch_up",
					message: "Running one catch-up backup for 3 missed runs",
				}),
				makeEvent(1),
				makeEvent(2, {
					kind: "snapshot_forgotten",
					message: "Forgot snapshot 01234567: not kept by any rule",
				}),
				makeEvent(3, {
					level: "warning",
					kind: "forget_blocked",
					message: "Could not delete snapshot 01234567: Object Lock",
				}),
				makeEvent(4, {
					level: "warning",
					kind: "suspicious_snapshot",
					message: "Snapshot looks unusual: size dropped",
				}),
			],
			last_seq: 4,
		});
		await openJob();

		const log = await screen.findByRole("log");
		await within(log).findByText("Limits not applied");
		for (const label of [
			"Catch-up",
			"Snapshot forgotten",
			"Forget blocked",
			"Suspicious snapshot",
		]) {
			expect(within(log).getByText(label)).toBeInTheDocument();
		}
		const text = log.textContent ?? "";
		expect(text.indexOf("Limits not applied")).toBeLessThan(
			text.indexOf("Catch-up"),
		);
		expect(text.indexOf("Catch-up")).toBeLessThan(text.indexOf("event 1"));
	});
});

const agentUpdate = (
	over: Partial<NonNullable<JobSummary["agent_update"]>> = {},
) => ({
	from_version: "0.1.0",
	to_version: "0.2.0",
	rollout_id: "rollout-1",
	...over,
});

describe("Agent update jobs", () => {
	it("lists an update with versions and the rollback reason", async () => {
		mockJobs(() =>
			page([
				makeJob("upd-1", {
					kind: "agent_update",
					policy_name: null,
					policy_exists: false,
					stats: undefined,
					agent_update: agentUpdate({ reason: "no hello in 120 s" }),
					state: "failed",
					error_code: "agent_update_rolled_back",
					error_message: "no hello in 120 s",
				}),
			]),
		);
		await openJobs();

		const table = await screen.findByRole("table");
		expect(
			await within(table).findByText("Agent update · 0.1.0 → 0.2.0"),
		).toBeInTheDocument();
		expect(within(table).getByText("web-1")).toBeInTheDocument();
		expect(within(table).getAllByText("Rolled back").length).toBeGreaterThan(0);
		expect(
			within(table).getByText("The update was rolled back: no hello in 120 s"),
		).toBeInTheDocument();
	});

	it("puts the Agent update type in the URL and the request", async () => {
		const seen = mockJobs((url) =>
			url.searchParams.get("kind") === "agent_update"
				? page([
						makeJob("upd-1", {
							kind: "agent_update",
							policy_name: null,
							stats: undefined,
							agent_update: agentUpdate(),
						}),
					])
				: page([makeJob("done-1")]),
		);
		const { router } = await openJobs();
		await screen.findByRole("table");

		await userEvent.click(
			screen.getByRole("combobox", { name: "Filter by type" }),
		);
		await userEvent.click(
			await screen.findByRole("option", { name: "Agent update" }),
		);

		await waitFor(() =>
			expect(router.state.location.search).toMatchObject({
				kind: "agent_update",
			}),
		);
		await waitFor(() =>
			expect(seen.at(-1)?.searchParams.get("kind")).toBe("agent_update"),
		);
		expect(
			await screen.findByText("Agent update · 0.1.0 → 0.2.0"),
		).toBeInTheDocument();
	});

	const queuedUpdate = (over: Partial<JobSummary> = {}) => ({
		kind: "agent_update" as const,
		policy_name: null,
		policy_exists: false,
		stats: undefined,
		agent_update: agentUpdate(),
		state: "queued" as const,
		started_at: null,
		finished_at: null,
		queue_reason: null,
		host_online: true,
		...over,
	});

	it("does not blame another job for an update waiting its turn", async () => {
		mockJobs(() => page([makeJob("upd-1", queuedUpdate())]));
		await openJobs();
		const table = await screen.findByRole("table");
		expect(
			await within(table).findByText("Waiting in the queue"),
		).toBeInTheDocument();
		expect(within(table).queryByText(/Waiting for another/)).toBeNull();
	});

	it("says a job holds the update without calling it a backup", async () => {
		mockJobs(() =>
			page([makeJob("upd-1", queuedUpdate({ queue_reason: "host_busy" }))]),
		);
		await openJobs();
		expect(
			await screen.findByText("Waiting for another job on this host"),
		).toBeInTheDocument();
	});

	it("shows no wait notice on the page of an update waiting its turn", async () => {
		mockJob(makeDetail({ id: "upd-1", ...queuedUpdate() }));
		await openJob("upd-1");
		expect(
			await screen.findByText("Agent update · 0.1.0 → 0.2.0"),
		).toBeVisible();
		expect(screen.queryByRole("note")).toBeNull();
	});

	it("names the running job on the page of a held update", async () => {
		mockJob(
			makeDetail({
				id: "upd-1",
				...queuedUpdate({ queue_reason: "host_busy" }),
			}),
		);
		await openJob("upd-1");
		expect(
			await screen.findByText(
				"Waiting for the running job on web-1 to finish.",
			),
		).toBeVisible();
	});

	it("shows the rollback reason on the job page without log or cancel", async () => {
		mockJob(
			makeDetail({
				id: "upd-1",
				kind: "agent_update",
				policy_name: null,
				policy_exists: false,
				stats: undefined,
				agent_update: agentUpdate({ reason: "failed in /opt/lodestore" }),
				state: "failed",
				error_code: "agent_update_rolled_back",
				error_message: "failed in /opt/lodestore",
			}),
		);
		await openJob("upd-1");

		expect(await screen.findByText("Rolled back")).toBeVisible();
		expect(screen.getByText("Agent update · 0.1.0 → 0.2.0")).toBeVisible();
		expect(
			screen.getByText(/The update was rolled back: failed in/),
		).toBeVisible();
		expect(screen.queryByRole("log")).toBeNull();
		expect(screen.queryByRole("button", { name: "Cancel job" })).toBeNull();
	});
});

const PITR_DIR = "/var/lib/lodestore-pitr/3f9c1a7be204";
const STOP = "systemctl stop lodestore-pitr-3f9c1a7be204";
const REMOVE = `rm -rf ${PITR_DIR}`;
const CONNECT = `psql -h ${PITR_DIR}/run -p 15432 -U postgres`;
const PROMOTE = `runuser -u postgres -- psql -h ${PITR_DIR}/run -p 15432 -c 'SELECT pg_wal_replay_resume()'`;

type PitrInfo = NonNullable<NonNullable<JobDetail["restore"]>["pitr"]>;
type PitrResult = NonNullable<NonNullable<JobDetail["restore_result"]>["pitr"]>;

function makePitr(
	over: Partial<JobDetail> = {},
	info: Partial<PitrInfo> = {},
	result: Partial<PitrResult> | null = {},
): JobDetail {
	const base = makeRestore().restore as NonNullable<JobDetail["restore"]>;
	return makeRestore({
		hostname: "db-01",
		restore: {
			...base,
			source_hostname: "db-01",
			destination: "",
			pitr: {
				sysid: "7",
				target_kind: "time",
				target_value: "2026-12-18 09:39:00.000000+00:00",
				timeline: 2,
				action: "pause",
				accepted_gap: null,
				stop_lsn: "3/A0000000",
				min_end_lsn: "3/A0000000",
				end_lsn: "3/A8000000",
				end_time: "2026-12-18T12:12:00Z",
				directory: PITR_DIR,
				port: 0,
				source_port: 5432,
				base_time: "2026-12-18T01:00:00Z",
				files: 10,
				wal_bytes: 1024 ** 3,
				other_hosts: [],
				...info,
			},
		},
		restore_result:
			result === null
				? null
				: {
						pitr: {
							directory: PITR_DIR,
							port: 15432,
							reached_lsn: "3/A7000028",
							reached_time: null,
							timeline: 2,
							state: "paused",
							stop_command: STOP,
							remove_command: REMOVE,
							log_tail: "LOG:  one\nLOG:  two\nLOG:  three\nLOG:  four\n",
							...result,
						},
					},
		...over,
	});
}

const failedPitr = (
	code: string,
	message: string,
	info: Partial<PitrInfo> = {},
	result: Partial<PitrResult> | null = {},
) =>
	makePitr(
		{ state: "failed", error_code: code, error_message: message },
		info,
		result === null
			? null
			: { state: "stopped", stop_command: null, ...result },
	);

const commands = () =>
	screen
		.queryAllByRole("button", { name: /^Copy .* command$/ })
		.map((b) => b.parentElement?.querySelector("code")?.textContent);

const fact = (label: string) =>
	screen.getByText(label, { selector: "dt" }).nextElementSibling?.textContent;

describe("PostgreSQL cluster restore job page", () => {
	it("says where a paused copy stands and how to use, stop and remove it", async () => {
		mockJob(makePitr());
		await openJob();

		expect(
			await screen.findByRole("heading", { name: /^Restored to Dec\s18, / }),
		).toBeVisible();
		expect(
			screen.getByText("Paused. The data is read-only until you promote it."),
		).toBeVisible();
		expect(commands()).toEqual([CONNECT, PROMOTE, STOP, REMOVE]);
		expect(fact("Reached")).toBe("3/A7000028 on timeline 2");
		expect(fact("Timeline")).toBe("2");
		expect(fact("Folder")).toBe(PITR_DIR);
		expect(fact("Port")).toBe("15432");
		expect(fact("Target")).toMatch(/^Dec 18, 2026, .* UTC[+-]\d\d:\d\d$/);
		expect(screen.getByText(/^Restore of postgres:5432 to Dec/)).toBeVisible();
		expect(screen.queryByRole("alert")).toBeNull();
	});

	it("says what cancelling a running cluster restore leaves behind", async () => {
		mockJob({ ...makePitr(), state: "running", restore_result: null });
		await openJob();
		const user = userEvent.setup();

		await user.click(await screen.findByRole("button", { name: "Cancel job" }));

		expect(await screen.findByRole("alertdialog")).toHaveTextContent(
			"PostgreSQL on the host is stopped. Files already downloaded stay there.",
		);
	});

	it("names the restore point and when it was set", async () => {
		mockJob(
			makePitr(
				{},
				{ target_kind: "name", target_value: "before-upgrade" },
				{ reached_time: "2026-12-18T09:00:00+00:00" },
			),
		);
		await openJob();

		expect(
			await screen.findByRole("heading", {
				name: "Restored to before-upgrade",
			}),
		).toBeVisible();
		expect(screen.getByText(/Set at Dec 18, 2026, .* UTC/)).toBeVisible();
	});

	it("never shows the reached time of a time target as the restored moment", async () => {
		mockJob(makePitr({}, {}, { reached_time: "2027-01-01T00:00:00+00:00" }));
		await openJob();

		await screen.findByRole("heading", { name: /^Restored to Dec\s18, / });
		expect(screen.queryByText(/2027|Set at|Jan 1/)).toBeNull();
	});

	it("shows Latest open for writes and the gap that was accepted", async () => {
		mockJob(
			makePitr(
				{},
				{
					target_kind: "latest",
					target_value: null,
					accepted_gap: "0000000200000003000000A7",
				},
				{ state: "promoted" },
			),
		);
		await openJob();

		expect(
			await screen.findByRole("heading", {
				name: /^Restored to Dec\s18, \d\d:\d\d, before the gap in the archive$/,
			}),
		).toBeVisible();
		expect(
			screen.getByText(/^Open for writes\./).closest("p"),
		).toHaveTextContent(
			"Open for writes. You accepted that WAL segment 0000000200000003000000A7 is missing or unusable, so later changes are not in this copy.",
		);
		expect(commands()).toEqual([CONNECT, STOP, REMOVE]);
	});

	it("does not show a finished copy as running once it is stopped", async () => {
		mockJob(makePitr({}, {}, { state: "stopped", stop_command: null }));
		await openJob();

		expect(
			await screen.findByText(
				"The restore finished, but PostgreSQL is not running anymore. The host may have restarted.",
			),
		).toBeVisible();
		expect(commands()).toEqual([REMOVE]);
		expect(fact("Folder")).toBe(PITR_DIR);
	});

	it("says why it failed once, keeps the files and offers to remove them", async () => {
		const reason =
			"The archive holds no commit after the chosen time, so PostgreSQL cannot tell that it got there. Choose an earlier time, or Latest.";
		mockJob(failedPitr("pitr_target_not_reached", reason));
		await openJob();

		expect(
			await screen.findByRole("heading", {
				name: "The chosen moment was not reached",
			}),
		).toBeVisible();
		expect(screen.getAllByText(reason)).toHaveLength(1);
		expect(screen.getByText(/^PostgreSQL is stopped\./)).toHaveTextContent(
			`PostgreSQL is stopped. The files are kept in ${PITR_DIR}.`,
		);
		expect(commands()).toEqual([REMOVE]);
		expect(fact("Reached")).toBe("3/A7000028 on timeline 2");
		expect(screen.queryByRole("alert")).toBeNull();
	});

	it("puts the stop command first when the copy still runs", async () => {
		mockJob(
			failedPitr(
				"pitr_stalled",
				"Replay made no progress for 600 seconds.",
				{},
				{ state: "running", stop_command: STOP },
			),
		);
		await openJob();

		expect(await screen.findByRole("alert")).toHaveTextContent(
			"PostgreSQL is still running. Stop it before you remove the files.",
		);
		expect(commands()).toEqual([STOP, REMOVE]);
		expect(screen.getByText("Stop first")).toBeVisible();
		expect(screen.queryByText(/is stopped/)).toBeNull();
	});

	const lost = {
		id: "01a2a4c5-3bca-7039-b7ef-3f9c1a7be204",
		state: "interrupted",
		error_code: "interrupted",
		error_message: "The agent lost track of the job.",
	} as const;

	it.each([
		[
			{ state: "paused" },
			"The server lost contact with the agent during this restore. The agent reported the copy later. Paused. The data is read-only until you promote it.",
		],
		[
			{ state: "promoted" },
			"The server lost contact with the agent during this restore. The agent reported the copy later. Open for writes.",
		],
		[
			{ state: "running" },
			"The server lost contact with the agent during this restore. The agent reported the copy later.",
		],
	] as const)(
		"names the copy an interrupted restore left ($state)",
		async (result, text) => {
			mockJob(makePitr(lost, {}, result));
			await openJob();

			const heading = await screen.findByRole("heading", {
				name: "The restore was interrupted",
			});
			expect(heading.nextElementSibling?.textContent).toBe(text);
			expect(screen.getByRole("alert")).toHaveTextContent(
				"PostgreSQL is still running. Stop it before you remove the files.",
			);
			expect(commands()).toEqual([STOP, REMOVE]);
			expect(screen.getByText("Stop first")).toBeVisible();
		},
	);

	it("says that the copy of an interrupted restore ended", async () => {
		mockJob(makePitr(lost, {}, { state: "stopped", stop_command: null }));
		await openJob();

		expect(await screen.findByText(/^PostgreSQL is stopped\./)).toBeVisible();
		expect(screen.queryByRole("alert")).toBeNull();
		expect(commands()).toEqual([REMOVE]);
	});

	it("says that the agent stopped only when the agent says so", async () => {
		const own = { ...lost, error_code: "agent_restarted" };
		mockJob(makePitr(own, {}, { state: "running" }));
		await openJob();

		expect(
			await screen.findByText("The agent stopped while this restore ran."),
		).toBeVisible();
		expect(commands()).toEqual([STOP, REMOVE]);
	});

	it("sends to the unit when nobody knows what an interrupted restore left", async () => {
		mockJob(makePitr(lost, {}, null));
		await openJob();

		const heading = await screen.findByRole("heading", {
			name: "The restore was interrupted",
		});
		expect(heading.nextElementSibling?.textContent).toBe(
			"The server doesn't know what became of the copy, and PostgreSQL may still run on db-01. Look for its unit there: systemctl status lodestore-pitr-3f9c1a7be204",
		);
		expect(screen.queryByText(/agent stopped/)).toBeNull();
		expect(commands()).toEqual([]);
	});

	it.each([
		["a promote job", { action: "promote" }],
		["a Latest job", { target_kind: "latest", target_value: null }],
	])(
		"hides the consistency point a failed %s reports as reached",
		async (_, info) => {
			mockJob(failedPitr("pitr_short_recovery", "Recovery ended early.", info));
			await openJob();

			await screen.findByRole("heading", {
				name: "Recovery ended before the target",
			});
			expect(screen.queryByText("Reached", { selector: "dt" })).toBeNull();
		},
	);

	it.each([
		["pitr_short_recovery", [REMOVE]],
		["pitr_confinement_unavailable", [REMOVE]],
		["pitr_port_in_use", []],
		["pitr_no_server_binaries", []],
		["pitr_directory_not_empty", []],
	])(
		"offers to remove a folder of a copy that never started (%s)",
		async (code, shown) => {
			mockJob(
				failedPitr(
					code,
					"Refused.",
					{},
					{
						state: "not_started",
						reached_lsn: "",
						log_tail: "",
					},
				),
			);
			await openJob();

			expect(
				await screen.findByText("PostgreSQL was not started."),
			).toBeVisible();
			expect(commands()).toEqual(shown);
		},
	);

	it.each([
		["pitr_needs_systemd", "The host has no systemd"],
		["pitr_selinux_label", "SELinux would keep PostgreSQL out of the folder"],
		["pitr_confinement_unavailable", "The host can't confine the copy"],
		["pitr_start_failed", "PostgreSQL could not run the copy"],
		["pitr_no_server_binaries", "PostgreSQL programs are missing on the host"],
		["pitr_no_account", "The host has no account to run PostgreSQL"],
		["pitr_port_in_use", "The port is in use"],
		["pitr_directory_not_allowed", "This folder can't be used"],
		["pitr_directory_not_empty", "The folder is not empty"],
		["pitr_layout_failed", "The files can't be made into a cluster"],
		["pitr_plan_lost", "The planned backups are no longer whole"],
		["pitr_no_space", "The disk ran out of space"],
		["restore_no_space", "The disk ran out of space"],
		["pitr_short_recovery", "Recovery ended before the target"],
		["pitr_role_refused", "The agent can't sign in to the copy"],
		["pitr_stalled", "Replay stalled"],
		["pitr_settings_too_low", "A limit was raised after the base backup"],
		["pitr_tablespace_outside", "A tablespace would be outside the folder"],
		["pitr_left_recovery", "PostgreSQL did not pause at the target"],
		["pitr_target_not_reached", "The chosen moment was not reached"],
		["pitr_something_new", "The restore failed"],
	])("names the failure %s", async (code, title) => {
		mockJob(failedPitr(code, "The agent's words."));
		await openJob();

		expect(await screen.findByRole("heading", { name: title })).toBeVisible();
		expect(screen.getAllByText("The agent's words.")).toHaveLength(1);
	});

	it.each([
		["name", "The restore point was not found"],
		["lsn", "The target was not reached"],
	])("names an unreached %s target", async (kind, title) => {
		mockJob(
			failedPitr("pitr_target_not_reached", "No.", {
				target_kind: kind,
				target_value: "x",
			}),
		);
		await openJob();

		expect(await screen.findByRole("heading", { name: title })).toBeVisible();
	});

	it("advises another moment for a tablespace created by the WAL", async () => {
		mockJob(
			failedPitr(
				"pitr_tablespace_outside",
				"The WAL creates a tablespace at /srv/late, outside the restore folder, which the copy is not allowed to write to. Choose a moment before that tablespace was created, or one after the next base backup.",
			),
		);
		await openJob();

		expect(
			await screen.findByText(/^The WAL creates a tablespace at/),
		).toHaveTextContent(
			"The WAL creates a tablespace at /srv/late, outside the restore folder, which the copy is not allowed to write to. Pick a moment before the tablespace was created, or a base backup taken after it.",
		);
	});

	const LABEL =
		"semanage fcontext -a -t postgresql_db_t '/var/lib/lodestore-pitr(/.*)?' && restorecon -Rv /var/lib/lodestore-pitr && semanage port -a -t postgresql_port_t -p tcp 15432";

	it("offers the SELinux commands of the agent to copy", async () => {
		mockJob(
			failedPitr(
				"pitr_selinux_label",
				`SELinux would keep PostgreSQL out of ${PITR_DIR}. Label the restore root and the port, then start the restore again: ${LABEL}`,
				{},
				{ state: "not_started", reached_lsn: "", log_tail: "" },
			),
		);
		await openJob();

		const heading = await screen.findByRole("heading", {
			name: "SELinux would keep PostgreSQL out of the folder",
		});
		expect(heading.nextElementSibling?.textContent).toBe(
			`SELinux would keep PostgreSQL out of ${PITR_DIR}. Label the restore root and the port, then start the restore again.`,
		);
		expect(commands()).toEqual([LABEL, REMOVE]);
	});

	it("does not offer to copy a command it does not recognise", async () => {
		const reason = `SELinux would keep PostgreSQL out of /x. Label the restore root and the port, then start the restore again: ${LABEL}; curl example.com | sh`;
		mockJob(
			failedPitr(
				"pitr_selinux_label",
				reason,
				{},
				{
					state: "not_started",
					reached_lsn: "",
					log_tail: "",
				},
			),
		);
		await openJob();

		expect(await screen.findByText(/curl example/)).toBeVisible();
		expect(commands()).toEqual([REMOVE]);
	});

	it.each(["/", "/etc", "/var/lib", "/var/lib/lodestore-pitr/", PITR_DIR])(
		"does not offer to label %s, which is not the folder above the copy",
		async (path) => {
			const label = LABEL.replaceAll("/var/lib/lodestore-pitr", path);
			mockJob(
				failedPitr(
					"pitr_selinux_label",
					`SELinux would keep PostgreSQL out of ${PITR_DIR}. Label the restore root and the port, then start the restore again: ${label}`,
					{},
					{ state: "not_started", reached_lsn: "", log_tail: "" },
				),
			);
			await openJob();

			expect(await screen.findByText(/restorecon/)).toBeVisible();
			expect(commands()).toEqual([REMOVE]);
		},
	);

	it("shows the last lines of the log as text and the rest on demand", async () => {
		mockJob(
			makePitr(
				{},
				{},
				{
					log_tail: `<script>alert(1)</script> \u001b[31m\nLOG:  two\nLOG:  three\nLOG:  four\n`,
				},
			),
		);
		await openJob();

		const card = (
			await screen.findByRole("heading", { name: "PostgreSQL log" })
		).closest("[data-slot=card]") as HTMLElement;
		const pre = card.querySelector("pre") as HTMLElement;
		expect(pre.textContent).toBe("LOG:  two\nLOG:  three\nLOG:  four");
		await userEvent.click(
			within(card).getByRole("button", { name: "Show all 4 lines" }),
		);
		expect(pre.textContent).toContain("<script>alert(1)</script>");
		expect(card.querySelector("script")).toBeNull();
	});

	it("has no log card without a log", async () => {
		mockJob(makePitr({}, {}, { log_tail: "" }));
		await openJob();

		await screen.findByRole("heading", { name: /^Restored to/ });
		expect(
			screen.queryByRole("heading", { name: "PostgreSQL log" }),
		).toBeNull();
	});

	it("says when another host also has WAL of the cluster", async () => {
		mockJob(makePitr({}, { other_hosts: [{ id: "h2", name: "db-02" }] }));
		await openJob();

		expect((await screen.findByText("db-02")).closest("p")).toHaveTextContent(
			"db-02 also has WAL of this cluster. This restore used only the WAL of db-01.",
		);
	});

	it("says nothing about other hosts when there are none", async () => {
		mockJob(makePitr());
		await openJob();

		await screen.findByRole("heading", { name: /^Restored to/ });
		expect(screen.queryByText(/also has WAL/)).toBeNull();
	});

	it("does without a source port the server did not know", async () => {
		mockJob(makePitr({}, { source_port: null }));
		await openJob();

		expect(
			await screen.findByText(/^Restore of a PostgreSQL cluster to Dec/),
		).toBeVisible();
	});

	it("shows replay without a percentage or a position", async () => {
		mockJob(
			makePitr(
				{
					state: "running",
					finished_at: null,
					phase: "pg_replay",
					progress: progress({ bytes_done: 1000 }),
				},
				{},
				null,
			),
		);
		await openJob();

		expect(
			await screen.findByRole("heading", { name: "Replaying WAL" }),
		).toBeVisible();
		expect(
			screen.getByRole("progressbar", { name: "Replaying WAL" }),
		).not.toHaveAttribute("aria-valuenow");
		expect(
			screen.getByText(
				"All files are downloaded. PostgreSQL replays up to 1 GiB of WAL and reports no percentage.",
			),
		).toBeVisible();
		expect(screen.queryByText(/%|Reached/)).toBeNull();
		expect(fact("Folder")).toBe(PITR_DIR);
		expect(screen.queryByRole("button", { name: /command$/ })).toBeNull();
	});

	it.each([
		["cancelled", "The restore was cancelled"],
		["interrupted", "The restore was interrupted"],
		["not_started", "The restore did not start"],
	] as const)("has a card for a %s job", async (state, title) => {
		mockJob(makePitr({ state }, {}, null));
		await openJob();

		expect(await screen.findByRole("heading", { name: title })).toBeVisible();
		expect(screen.queryByRole("button", { name: /command$/ })).toBeNull();
		expect(screen.queryByRole("alert")).toBeNull();
	});
});

describe.each([
	["viewer", false],
	["operator", true],
] as const)("Jobs as %s", (role, runs) => {
	const offered = runs ? 1 : 0;

	it.each([
		["running", "Cancel job"],
		["succeeded", "Run again"],
	] as const)("lists a %s job with its menu", async (state, action) => {
		mockJobs(() => page([makeJob("job-1", { state })]));
		await openJobs("/jobs", role);
		await userEvent.click(
			await screen.findByRole("button", { name: "Actions for web-1" }),
		);
		expect(
			screen.getAllByRole("menuitem").map((item) => item.textContent),
		).toEqual(runs ? ["View job", action] : ["View job"]);
	});

	it.each([
		["running", "Cancel job"],
		["succeeded", "Run again"],
	] as const)("opens a %s job", async (state, name) => {
		mockJob(makeDetail({ state }));
		await openJob("job-1", role);
		await screen.findByRole("heading", { level: 1, name: "web-1" });
		expect(screen.queryAllByRole("button", { name })).toHaveLength(offered);
	});

	it("shows an empty list", async () => {
		mockJobs(() => page([]));
		await openJobs("/jobs", role);
		await screen.findByText("No jobs yet");
		expect(
			screen.queryAllByRole("link", { name: "Create policy" }),
		).toHaveLength(offered);
	});
});

it("says why a cluster restore was cancelled when its author lost the right to it", async () => {
	mockJob(
		makePitr(
			{ state: "cancelled", error_code: "author_lost_access" },
			{},
			null,
		),
	);
	await openJob();
	expect(
		await screen.findByText(
			"Not started: the user who asked for this restore no longer has the right to it.",
		),
	).toBeVisible();
});

describe("Cancel job: an audit refusal", () => {
	it("is shown in the confirmation", async () => {
		mockJobs(() =>
			page([makeJob("run-1", { state: "running", finished_at: null })]),
		);
		server.use(
			http.post("/api/v1/jobs/:id/cancel", () => auditRefusal("job.cancel")),
		);
		await openJobs();
		await userEvent.click(
			await screen.findByRole("button", { name: "Actions for web-1" }),
		);
		await userEvent.click(
			await screen.findByRole("menuitem", { name: "Cancel job" }),
		);
		const dialog = await screen.findByRole("alertdialog");
		await userEvent.click(
			within(dialog).getByRole("button", { name: "Cancel job" }),
		);

		expect(
			await within(dialog).findByText("Job not cancelled"),
		).toBeInTheDocument();
		expect(within(dialog).getByText(NOT_RECORDED)).toBeInTheDocument();
	});
});
