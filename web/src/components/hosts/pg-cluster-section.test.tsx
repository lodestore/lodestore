import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { HttpResponse, http } from "msw";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { getListHostPoliciesQueryKey } from "@/api/gen/endpoints";
import type {
	HostDetail,
	HostSources,
	RecoveryWindowDto,
	SessionInfo,
	SourceGroup,
} from "@/api/gen/model";
import { PgClusterSection } from "@/components/hosts/pg-cluster-section";
import { formatMoment } from "@/lib/format";
import { sessionQuery } from "@/lib/session";
import { renderApp, roleScopes, useSignedIn } from "@/test/app";
import {
	archiveNotSetUp,
	archiveOk,
	at,
	gap,
	mockRecoveryWindow,
	PG_NOW,
	pgGroup,
	recoveryWindow,
	recoveryWindowBaseAfterGap,
	recoveryWindowForked,
	SWITCH_LSN,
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

function renderSection(
	onRestoreToMoment?: () => void,
	role: keyof typeof roleScopes = "admin",
) {
	const queryClient = new QueryClient({
		defaultOptions: { queries: { retry: false } },
	});
	queryClient.setQueryData(sessionQuery.queryKey, {
		username: "admin",
		csrf_token: "csrf-1",
		role,
		scopes: roleScopes[role] as SessionInfo["scopes"],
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
	return queryClient;
}

const section = () => screen.findByRole("region", { name: /postgres:5432/ });

function expectRedHeadingOnly(alert: HTMLElement) {
	const part = (slot: string) => alert.querySelector(`[data-slot="${slot}"]`);
	expect(alert.className).not.toContain("destructive");
	expect(alert.querySelector("svg")).toHaveClass("text-destructive");
	expect(part("alert-title")).toHaveClass("text-destructive");
	expect(part("alert-description")).toHaveClass("text-foreground");
	expect(part("alert-description")?.className).not.toContain("destructive");
}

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

	it("offers to restore to a moment on the Sources tab", async () => {
		await openSources([pgGroup()], recoveryWindow());
		await section();
		await screen.findByText(formatMoment(at(11, 1)));
		expect(
			screen.getByRole("button", { name: "Restore to a moment" }),
		).toBeEnabled();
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

describe("by role", () => {
	it.each([
		["viewer", false],
		["operator", true],
	] as const)(
		"shows the %s the window, and a restore only with the right",
		async (role, offered) => {
			mockRecoveryWindow(ID, recoveryWindow());
			renderSection(() => {}, role);
			await screen.findByText("Restorable from");
			expect(
				screen.queryByRole("button", { name: "Restore to a moment" }) !== null,
			).toBe(offered);
		},
	);

	it.each([
		["viewer", false],
		["operator", true],
	] as const)(
		"offers the %s a first backup only with the right to run jobs",
		async (role, offered) => {
			mockRecoveryWindow(
				ID,
				recoveryWindow({
					intervals: [],
					gaps: [],
					bases: [],
					timeline: null,
					timelines: [],
					last_segment: null,
				}),
			);
			// Seeded, so that the button does not wait for a request of its own.
			renderSection(undefined, role).setQueryData(
				getListHostPoliciesQueryKey(ID),
				[{ name: "pg-physical" }],
			);
			await screen.findByText(
				"No base backup yet. The first one runs on the policy schedule.",
			);
			expect(
				screen.queryByRole("button", { name: "Run backup" }) !== null,
			).toBe(offered);
		},
	);
});

describe("timeline and gaps", () => {
	const fact = (box: ReturnType<typeof within>, label: string) =>
		box.getByText(label).nextSibling;

	it("names the approximate time the timeline switched", async () => {
		await openSources([pgGroup()], recoveryWindow());
		const box = within(await section());
		await box.findByText("Timeline");
		expect(fact(box, "Timeline")).toHaveTextContent(
			`2 · since ${formatMoment(at(16, 10, 5))}`,
		);
	});

	it("shows only the timeline number when no WAL segment marks the switch", async () => {
		await openSources([pgGroup()], recoveryWindowBaseAfterGap());
		const el = await section();
		const box = within(el);
		await box.findByText("Timeline");
		expect(fact(box, "Timeline")).toHaveTextContent(/^2$/);
		expect(box.queryByText(/since/)).not.toBeInTheDocument();
		expect(el.textContent).not.toContain(SWITCH_LSN);
	});

	it("has no Timeline fact on a single timeline", async () => {
		await openSources(
			[pgGroup()],
			recoveryWindow({
				timeline: 1,
				timelines: [{ tli: 1, parent: null, switch_lsn: null, usable: true }],
				intervals: recoveryWindow().intervals.slice(0, 2),
			}),
		);
		const box = within(await section());
		await box.findByText("Restorable from");
		expect(box.queryByText("Timeline")).not.toBeInTheDocument();
	});

	it("names a missing segment in a gap alert", async () => {
		await openSources([pgGroup()], recoveryWindow());
		const box = within(await section());
		const alert = await box.findByRole("alert");
		expect(alert).toHaveTextContent(
			`Gap: ${formatMoment(at(14, 9, 12))} → ${formatMoment(at(15, 1))}`,
		);
		expect(alert).toHaveTextContent(
			"WAL segment 0000000100000003000000A7 is missing from the bucket. Moments in this range can't be restored; the next base backup closes the gap.",
		);
		expect(within(alert).getByText("0000000100000003000000A7")).toHaveClass(
			"font-mono",
		);
	});

	it("ends the gap in the alert and in the band label where restoring is possible again", async () => {
		await openSources(
			[pgGroup()],
			recoveryWindow({
				gaps: [gap({ from: at(14, 9, 12), to: at(14, 10) })],
			}),
		);
		const box = within(await section());
		expect(await box.findByRole("alert")).toHaveTextContent(
			`Gap: ${formatMoment(at(14, 9, 12))} → ${formatMoment(at(15, 1))}`,
		);
		expect(
			box.getByRole("img", { name: /^Recovery window/ }),
		).toHaveAccessibleName(
			expect.stringContaining(
				`gap ${formatMoment(at(14, 9, 12))} to ${formatMoment(at(15, 1))}`,
			),
		);
	});

	it("reads a gap with no interval after it as up to now", async () => {
		await openSources(
			[pgGroup()],
			recoveryWindow({
				intervals: recoveryWindow().intervals.slice(0, 1),
			}),
		);
		const box = within(await section());
		expect(await box.findByRole("alert")).toHaveTextContent(
			`Gap: ${formatMoment(at(14, 9, 12))} → now`,
		);
	});

	it("colours only the icon and the title of a gap alert red", async () => {
		await openSources([pgGroup()], recoveryWindow());
		const alert = await within(await section()).findByRole("alert");
		expectRedHeadingOnly(alert);
	});

	it("explains a conflict and a timeline mismatch", async () => {
		const window = recoveryWindow({
			gaps: [
				gap({
					from: at(12, 1),
					to: at(12, 2),
					reason: "conflict",
					name: "000000010000000200000010",
				}),
				gap({
					from: at(13, 1),
					to: at(13, 2),
					reason: "timeline_mismatch",
					name: "000000010000000200000020",
				}),
			],
		});
		await openSources([pgGroup()], window);
		const box = within(await section());
		await box.findAllByRole("alert");
		const text = box.getAllByRole("alert").map((a) => a.textContent);
		expect(text.join("\n")).toContain(
			"Two different copies of WAL segment 000000010000000200000010 were archived.",
		);
		expect(text.join("\n")).toContain(
			"WAL segment 000000010000000200000020 holds WAL of another timeline.",
		);
	});

	it("shows three gaps and reveals the rest on request, newest first", async () => {
		const user = userEvent.setup();
		const window = recoveryWindow({
			gaps: [1, 2, 3, 4, 5].map((d) =>
				gap({ from: at(10 + d, 1), to: at(10 + d, 2), name: `seg${d}` }),
			),
		});
		await openSources([pgGroup()], window);
		const box = within(await section());
		await box.findByText("2 more");
		const titles = () =>
			box.getAllByRole("alert").map((a) => a.textContent ?? "");
		expect(titles()).toHaveLength(3);
		expect(titles()[0]).toContain(formatMoment(at(15, 1)));
		await user.click(box.getByRole("button", { name: "2 more" }));
		expect(titles()).toHaveLength(5);
		expect(box.queryByRole("button", { name: /more/ })).not.toBeInTheDocument();
	});

	it("warns, without red, that two timelines continue after a fork", async () => {
		await openSources([pgGroup()], recoveryWindowForked());
		const box = within(await section());
		const warning = await box.findByRole("status");
		expect(warning).toHaveTextContent("Two timelines continue after a fork");
		expect(warning).toHaveTextContent(
			"Timelines 2 and 3 both have WAL archived after the fork. The window shows timeline 2",
		);
		expect(warning.className).not.toContain("destructive");
		expect(box.getByText("Gaps").nextSibling).toHaveTextContent("1");
		expect(box.getAllByRole("alert")).toHaveLength(1);
		expect(box.queryByText(/000000030000000500000040/)).not.toBeInTheDocument();
	});

	it("has no fork warning on an unambiguous window", async () => {
		await openSources([pgGroup()], recoveryWindow());
		const box = within(await section());
		await box.findByText("Restorable from");
		expect(box.queryByRole("status")).not.toBeInTheDocument();
	});
});

describe("archive block", () => {
	const open = async (window: RecoveryWindowDto) => {
		await openSources([pgGroup()], window);
		const el = await section();
		await within(el).findByText("Restorable from");
		return within(el);
	};
	const row = (box: ReturnType<typeof within>, label: string) =>
		box.getByText(label).nextSibling;

	it("states a healthy archive and its sizes", async () => {
		const box = await open(recoveryWindow());
		expect(row(box, "WAL archive")).toHaveTextContent(
			"Configured · last segment 40 seconds ago · nothing waiting",
		);
		expect(row(box, "pg_wal")).toHaveTextContent(
			"2.1 GiB · 71% of the disk free",
		);
		expect(row(box, "Spool")).toHaveTextContent("96 MiB of 8 GiB");
		expect(
			box.queryByText("Spool shares the file system with pg_wal"),
		).not.toBeInTheDocument();
	});

	it("shows waiting segments in the warning colour, not red", async () => {
		const box = await open(
			recoveryWindow({
				archive: archiveOk({ ready_count: 3, oldest_ready_age_s: 723 }),
			}),
		);
		const waiting = box.getByText(/3 waiting, oldest 12\s+min 3\s+s/);
		expect(waiting).toHaveClass("text-warning");
		expect(waiting).not.toHaveClass("text-destructive");
	});

	it("says so when no segment was archived yet", async () => {
		const box = await open(
			recoveryWindow({ archive: archiveOk({ last_archived: null }) }),
		);
		expect(row(box, "WAL archive")).toHaveTextContent(
			"Configured · no segment archived yet",
		);
	});

	it("warns, without red, that the spool shares the file system", async () => {
		const box = await open(
			recoveryWindow({ archive: archiveOk({ spool_same_fs: true }) }),
		);
		const warning = box.getByRole("status");
		expect(warning).toHaveTextContent(
			"Spool shares the file system with pg_wal",
		);
		expect(warning).toHaveTextContent("wal.spool_dir in agent.yaml");
		expect(warning.className).not.toContain("destructive");
	});

	it("says how many WAL batches the server is still verifying", async () => {
		const since = formatMoment(PG_NOW - 40_000);
		const two = await open(recoveryWindow({ pending_verification: 2 }));
		expect(
			two.getByText(
				`2 WAL batches since ${since} are still being verified by the server.`,
			),
		).toBeInTheDocument();
	});

	it("uses the singular for one batch and says nothing for none", async () => {
		const since = formatMoment(PG_NOW - 40_000);
		const one = await open(recoveryWindow({ pending_verification: 1 }));
		expect(
			one.getByText(
				`1 WAL batch since ${since} is still being verified by the server.`,
			),
		).toBeInTheDocument();
	});

	it("says nothing about verification when no batch waits, and always says the times are approximate", async () => {
		const box = await open(recoveryWindow());
		expect(box.queryByText(/still being verified/)).not.toBeInTheDocument();
		expect(
			box.getByText(
				"Times in the window are approximate: when PostgreSQL closed each WAL segment.",
			),
		).toBeInTheDocument();
	});

	it("marks a stale report in the warning colour", async () => {
		const box = await open(
			recoveryWindow({ archive: archiveOk({ facts_age_s: 900 }) }),
		);
		expect(box.getByText("Reported 15 minutes ago")).toHaveClass(
			"text-warning",
		);
	});

	it("says there is no report yet and still shows the window", async () => {
		const box = await open(recoveryWindow({ archive: null }));
		expect(box.getByText("No report from the agent yet")).toBeInTheDocument();
		expect(box.queryByText("WAL archive")).not.toBeInTheDocument();
	});

	it("shows the reason instead of the archive facts when the agent could not read them", async () => {
		const box = await open(
			recoveryWindow({
				archive: archiveOk({
					unavailable_reason: "pg_stat_archiver is not readable",
				}),
			}),
		);
		expect(
			box.getByText("pg_stat_archiver is not readable"),
		).toBeInTheDocument();
		expect(box.queryByText("pg_wal")).not.toBeInTheDocument();
	});
});

describe("archive not set up", () => {
	it("replaces the facts with the ALTER SYSTEM lines and a restart note", async () => {
		const window = recoveryWindow({
			archive: archiveNotSetUp({ restart_needed: true }),
		});
		await openSources([pgGroup()], window);
		const el = await section();
		const box = within(el);
		const alert = await box.findByRole("alert");

		expect(alert).toHaveTextContent(
			"WAL archiving isn't set up, so base backups are refused",
		);
		expect(alert).toHaveTextContent("then restart PostgreSQL: archive_mode");
		const code = box.getByRole("region", { name: "ALTER SYSTEM lines" });
		expect(code.textContent).toBe(
			window.archive?.alter_system_lines.join("\n"),
		);
		expect(code.className).toContain("whitespace-pre ");
		expect(code.className).not.toContain("whitespace-pre-wrap");
		expect(code.querySelectorAll("wbr")).toHaveLength(0);
		expect(alert).toHaveTextContent(
			"Reported by the agent 2 minutes ago. Lodestore never changes the PostgreSQL configuration itself.",
		);
		expect(box.queryByText("Restorable from")).not.toBeInTheDocument();
		expect(box.queryByText("WAL archive")).not.toBeInTheDocument();
	});

	it("colours only the icon and the title red", async () => {
		await openSources(
			[pgGroup()],
			recoveryWindow({ archive: archiveNotSetUp() }),
		);
		expectRedHeadingOnly(await within(await section()).findByRole("alert"));
	});

	it("asks for a restart while archive_mode is off, before any restart is pending", async () => {
		await openSources(
			[pgGroup()],
			recoveryWindow({
				archive: archiveNotSetUp({ mode_ok: false, restart_needed: false }),
			}),
		);
		const alert = await within(await section()).findByRole("alert");
		expect(alert).toHaveTextContent("then restart PostgreSQL: archive_mode");
	});

	it("leaves the restart out when none is needed", async () => {
		await openSources(
			[pgGroup()],
			recoveryWindow({ archive: archiveNotSetUp({ restart_needed: false }) }),
		);
		const alert = await within(await section()).findByRole("alert");
		expect(alert).not.toHaveTextContent("restart");
	});

	it("keeps the restore button while there is something to restore", async () => {
		mockRecoveryWindow(ID, recoveryWindow({ archive: archiveNotSetUp() }));
		renderSection(() => {});
		await screen.findByText(
			"WAL archiving isn't set up, so base backups are refused",
		);
		expect(
			screen.getByRole("button", { name: "Restore to a moment" }),
		).toBeEnabled();
	});
});

describe("no base backup yet", () => {
	const empty = () =>
		recoveryWindow({
			intervals: [],
			gaps: [],
			bases: [],
			timeline: null,
			timelines: [],
			last_segment: null,
		});

	it("says so, offers a backup and shows no start", async () => {
		server.use(
			http.get(`/api/v1/hosts/${ID}/policies`, () =>
				HttpResponse.json([{ name: "pg-physical" }]),
			),
		);
		await openSources([pgGroup()], empty());
		const box = within(await section());
		await box.findByText(
			"No base backup yet. The first one runs on the policy schedule.",
		);
		expect(box.getByText("Restorable from").nextSibling).toHaveTextContent("—");
		await box.findByRole("button", { name: "Run backup" });
	});

	it("disables the restore button", async () => {
		mockRecoveryWindow(ID, empty());
		renderSection(() => {});
		await screen.findByText(
			"No base backup yet. The first one runs on the policy schedule.",
		);
		expect(
			screen.getByRole("button", { name: "Restore to a moment" }),
		).toBeDisabled();
	});
});

describe("recovery band", () => {
	it("is an image with a text label naming the gap, and cannot be focused", async () => {
		await openSources([pgGroup()], recoveryWindow());
		const band = await within(await section()).findByRole("img", {
			name: /^Recovery window: restorable/,
		});
		expect(band).toHaveAccessibleName(
			expect.stringContaining(`gap ${formatMoment(at(14, 9, 12))} to`),
		);
		expect(band).toHaveAccessibleName(expect.stringMatching(/to now$/));
		expect(band).not.toHaveAttribute("tabindex");
	});

	it("is an empty track without intervals", async () => {
		await openSources(
			[pgGroup()],
			recoveryWindow({ intervals: [], gaps: [], bases: [] }),
		);
		expect(
			await within(await section()).findByRole("img", {
				name: "Recovery window: nothing restorable yet",
			}),
		).toBeInTheDocument();
	});

	it("is absent when the archive is not set up", async () => {
		await openSources(
			[pgGroup()],
			recoveryWindow({ archive: archiveNotSetUp() }),
		);
		await within(await section()).findByText(/archiving isn't set up/);
		expect(screen.queryByRole("img", { name: /Recovery window/ })).toBeNull();
	});
});

describe("recovery band scale", () => {
	it("opens on All for a window shorter than a week and switches to 24 h", async () => {
		const user = userEvent.setup();
		const short = recoveryWindow({
			intervals: recoveryWindow().intervals.slice(1),
			gaps: [],
		});
		await openSources([pgGroup()], short);
		const box = within(await section());
		const scale = await box.findByRole("radiogroup", { name: "Scale" });
		expect(within(scale).getByRole("radio", { name: "All" })).toBeChecked();
		const before = box
			.getByRole("img", { name: /^Recovery window/ })
			.getAttribute("aria-label");
		await user.click(within(scale).getByRole("radio", { name: "24 h" }));
		expect(within(scale).getByRole("radio", { name: "24 h" })).toBeChecked();
		expect(
			box.getByRole("img", { name: /^Recovery window/ }),
		).not.toHaveAccessibleName(before ?? "");
	});

	it("opens on 7 days for a longer window and names the legend", async () => {
		await openSources(
			[pgGroup()],
			recoveryWindow({
				intervals: [
					...recoveryWindow()
						.intervals.slice(0, 1)
						.map((i) => ({
							...i,
							start_time: new Date(PG_NOW - 9 * 86_400_000).toISOString(),
						})),
					...recoveryWindow().intervals.slice(1),
				],
			}),
		);
		const box = within(await section());
		const scale = await box.findByRole("radiogroup", { name: "Scale" });
		expect(within(scale).getByRole("radio", { name: "7 days" })).toBeChecked();
		for (const name of [
			"Restorable",
			"Gap",
			"Base backup",
			"Timeline switch",
		]) {
			expect(box.getByText(name)).toBeInTheDocument();
		}
	});

	it("is absent while the window loads", async () => {
		renderSection();
		expect(screen.queryByRole("radiogroup", { name: "Scale" })).toBeNull();
	});
});
