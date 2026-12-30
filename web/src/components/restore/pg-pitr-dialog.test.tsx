import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { HttpResponse, http } from "msw";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type {
	HostDetail,
	HostSources,
	PgPitrBody,
	RecoveryWindowDto,
	RestoreHost,
} from "@/api/gen/model";
import { formatDuration, formatMoment } from "@/lib/format";
import {
	apiError,
	auditRefusal,
	NOT_RECORDED,
	renderApp,
	useSignedIn,
} from "@/test/app";
import {
	at,
	gap,
	MISSING_SEGMENT,
	mockRecoveryWindow,
	PG_NOW,
	PG_SYSID,
	pgGroup,
	recoveryWindow,
	recoveryWindowForked,
	SWITCH_LSN,
} from "@/test/pg";
import { server } from "@/test/server";

Element.prototype.hasPointerCapture ??= () => false;
Element.prototype.setPointerCapture ??= () => {};
Element.prototype.releasePointerCapture ??= () => {};
Element.prototype.scrollIntoView ??= () => {};
globalThis.ResizeObserver ??= class {
	observe() {}
	unobserve() {}
	disconnect() {}
};

const ID = "db010000-0000-4000-8000-000000000000";
const PITR_ROOT = "/var/lib/lodestore-pitr";
/** The end of the fixture window, cut to the minute. */
const END = at(18, 11, 59);

const pad = (n: number) => String(n).padStart(2, "0");
/** What the date, time and zone fields hold for an instant, in the zone of the test run. */
function fields(ms: number) {
	const d = new Date(ms);
	const east = -d.getTimezoneOffset();
	const offset = `${east < 0 ? "-" : "+"}${pad(Math.floor(Math.abs(east) / 60))}:${pad(Math.abs(east) % 60)}`;
	const date = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
	const time = `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
	return { date, time, offset, rfc: `${date}T${time}${offset}` };
}

const host = {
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
} as HostDetail;

const restoreTarget = (id: string, hostname: string): RestoreHost => ({
	key: id,
	host_id: id,
	hostname,
	agent: true,
	status: "online",
	labels: [],
	repository_id: "repo-1",
	repository_name: "main",
	snapshot_count: 1,
	unverified_count: 0,
	pitr_roots: [PITR_ROOT],
});

async function open(
	options: {
		window?: RecoveryWindowDto | number;
		hosts?: RestoreHost[];
		post?: () => Response | Promise<Response>;
	} = {},
) {
	const posts: PgPitrBody[] = [];
	useSignedIn();
	server.use(
		http.get(`/api/v1/hosts/${ID}`, () => HttpResponse.json(host)),
		http.get(`/api/v1/hosts/${ID}/sources`, () =>
			HttpResponse.json({
				collected_at: PG_NOW - 180_000,
				truncated: false,
				scope: null,
				groups: [pgGroup()],
				items: [],
				files: { paths: ["/etc"], policies: ["daily"] },
			} as HostSources),
		),
		http.get("/api/v1/restore/hosts", () =>
			HttpResponse.json(
				options.hosts ?? [
					restoreTarget("host-db-02", "db-02"),
					restoreTarget(ID, "db-01"),
				],
			),
		),
		http.post("/api/v1/restores/postgres-pitr", async ({ request }) => {
			posts.push((await request.json()) as PgPitrBody);
			return (
				(await options.post?.()) ??
				HttpResponse.json({ job_id: "job-1" }, { status: 201 })
			);
		}),
		http.get("/api/v1/jobs/:id", () =>
			apiError(404, "not_found", "no such job"),
		),
	);
	mockRecoveryWindow(ID, options.window ?? recoveryWindow());
	const app = renderApp(`/hosts/${ID}?tab=sources`);
	const user = userEvent.setup();
	const opener = await screen.findByRole("button", {
		name: "Restore to a moment",
	});
	await waitFor(() => expect(opener).toBeEnabled());
	await user.click(opener);
	const dialog = await screen.findByRole("dialog");
	return { posts, app, user, dialog, view: within(dialog), opener };
}

type Opened = Awaited<ReturnType<typeof open>>;

const button = ({ view }: Opened, name: string) =>
	view.getByRole("button", { name });

beforeEach(() => {
	vi.setSystemTime(PG_NOW);
});

afterEach(() => {
	vi.useRealTimers();
});

describe("PostgreSQL restore to a moment", { timeout: 30_000 }, () => {
	it("creates a job for the end of the window in three steps", async () => {
		const opened = await open();
		const { view, user, posts, app } = opened;
		const end = fields(END);

		expect(
			view.getByRole("heading", {
				name: "Restore db-01 · postgres:5432 to a moment",
			}),
		).toBeVisible();
		expect(view.getByText("Step 1 of 3 · Target")).toBeVisible();
		expect(view.getByRole("radio", { name: "A moment in time" })).toBeChecked();
		await waitFor(() =>
			expect(view.getByLabelText("Date")).toHaveValue(end.date),
		);
		expect(view.getByLabelText("Time")).toHaveValue(end.time);
		expect(view.getByRole("combobox", { name: "Zone" })).toHaveTextContent(
			`UTC${end.offset}`,
		);
		expect(view.getByRole("radio", { name: /Pause/ })).toBeChecked();

		await user.click(button(opened, "Next"));
		expect(view.getByText("Step 2 of 3 · Destination")).toBeVisible();
		await waitFor(() =>
			expect(view.getByRole("combobox")).toHaveTextContent("db-01"),
		);

		await user.click(button(opened, "Next"));
		expect(view.getByText("Step 3 of 3 · Confirm")).toBeVisible();
		const steps = within(view.getByRole("list")).getAllByRole("listitem");
		expect(steps).toHaveLength(3);
		expect(steps[0]).toHaveTextContent(
			`Restores the base backup of ${formatMoment(at(18, 1))}`,
		);
		expect(steps[0]).toHaveTextContent(
			"into a new folder under /var/lib/lodestore-pitr on db-01.",
		);
		expect(steps[1]).toHaveTextContent(
			`Replays WAL up to ${end.date} ${end.time} UTC${end.offset}.`,
		);
		expect(steps[2]).toHaveTextContent(
			"Starts PostgreSQL on the first free port from 15432 with archive_mode = off, then pauses",
		);
		expect(dialogText(opened)).toContain(
			"While this restore runs, scheduled backups of db-01 wait. They start when it finishes.",
		);
		expect(posts).toEqual([]);

		await user.click(button(opened, "Restore"));
		await waitFor(() =>
			expect(app.router.state.location.pathname).toBe("/jobs/job-1"),
		);
		expect(posts).toEqual([
			{
				host_id: ID,
				sysid: PG_SYSID,
				target: { kind: "time", time: end.rfc },
				action: "pause",
				target_host_id: ID,
			},
		]);
	});

	it("does not start the restore on a second Enter at Confirm", async () => {
		const opened = await open();
		const { view, user, posts } = opened;
		await waitFor(() => expect(button(opened, "Next")).toBeEnabled());
		await user.click(button(opened, "Next"));
		await waitFor(() => expect(button(opened, "Next")).toBeEnabled());
		button(opened, "Next").focus();
		await user.keyboard("{Enter}");
		expect(view.getByText("Step 3 of 3 · Confirm")).toBeVisible();

		await user.keyboard("{Enter}");

		expect(button(opened, "Restore")).not.toHaveFocus();
		expect(posts).toEqual([]);
	});

	it("keeps the input on Back and returns focus on Cancel", async () => {
		const opened = await open();
		const { view, user, opener } = opened;
		const moment = fields(at(18, 9, 30));
		fireEvent.change(await view.findByLabelText("Date"), {
			target: { value: moment.date },
		});
		fireEvent.change(view.getByLabelText("Time"), {
			target: { value: moment.time },
		});
		await user.click(view.getByRole("radio", { name: /Promote/ }));
		await user.click(button(opened, "Next"));
		await user.click(button(opened, "Back"));

		expect(view.getByLabelText("Date")).toHaveValue(moment.date);
		expect(view.getByLabelText("Time")).toHaveValue(moment.time);
		expect(view.getByRole("radio", { name: /Promote/ })).toBeChecked();
		expect(dialogText(opened)).toContain(
			"Opens for writes right away. Jobs of pg_cron and foreign servers of this cluster start working too.",
		);

		await user.click(button(opened, "Cancel"));
		await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
		expect(opener).toHaveFocus();
	});

	it("blocks Restore and closing while the request runs", async () => {
		let release: () => void = () => {};
		const gate = new Promise<void>((resolve) => {
			release = resolve;
		});
		const opened = await open({
			post: async () => {
				await gate;
				return HttpResponse.json({ job_id: "job-1" }, { status: 201 });
			},
		});
		const { user, view } = opened;
		await waitFor(() => expect(button(opened, "Next")).toBeEnabled());
		await user.click(button(opened, "Next"));
		await waitFor(() => expect(button(opened, "Next")).toBeEnabled());
		await user.click(button(opened, "Next"));
		await user.click(button(opened, "Restore"));

		await waitFor(() =>
			expect(view.getByRole("button", { name: /Restore/ })).toBeDisabled(),
		);
		expect(button(opened, "Cancel")).toBeDisabled();
		await user.keyboard("{Escape}");
		expect(screen.getByRole("dialog")).toBeInTheDocument();
		release();
		await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
	});
});

/** The fixture window with a hole after its end, WAL behind it. */
const cutShort = (name = "000000020000000600000030", from = PG_NOW - 40_000) =>
	recoveryWindow({
		gaps: [
			...recoveryWindow().gaps,
			gap({
				tli: 2,
				from,
				to: from + 1000,
				name,
				after_lsn: "6/30000000",
				before_lsn: "6/31000000",
			}),
		],
	});

async function typeMoment({ view }: Opened, ms: number) {
	const { date, time } = fields(ms);
	fireEvent.change(await view.findByLabelText("Date"), {
		target: { value: date },
	});
	fireEvent.change(view.getByLabelText("Time"), { target: { value: time } });
}

const rows = ({ view }: Opened) => view.getAllByRole("listitem");
const current = (opened: Opened) =>
	rows(opened).filter((row) => row.getAttribute("aria-current") === "true");
const text = (element: Element) => element.textContent ?? "";

/** Reads the window again, as the section under the dialog does every minute. */
async function reread(opened: Opened, window: RecoveryWindowDto) {
	mockRecoveryWindow(ID, window);
	await opened.app.queryClient.invalidateQueries();
}

async function toConfirm(opened: Opened) {
	await waitFor(() => expect(button(opened, "Next")).toBeEnabled());
	await opened.user.click(button(opened, "Next"));
	await waitFor(() => expect(button(opened, "Next")).toBeEnabled());
	await opened.user.click(button(opened, "Next"));
}

describe("the moment on step 1", { timeout: 30_000 }, () => {
	it("lists the ranges and says what the moment replays", async () => {
		const opened = await open();
		await waitFor(() => expect(rows(opened)).toHaveLength(3));
		expect(text(rows(opened)[0])).toContain(`${formatMoment(at(15, 1))} → now`);
		expect(text(rows(opened)[1])).toContain(
			`Gap · ${formatMoment(at(14, 9, 12))} → ${formatMoment(at(15, 1))}`,
		);
		expect(current(opened)).toEqual([rows(opened)[0]]);
		expect(text(current(opened)[0])).toContain(
			`From the base backup of ${formatMoment(at(18, 1))}, replays ${formatDuration(END - at(18, 1))} of WAL`,
		);
		expect(
			current(opened)[0].querySelector('[aria-live="polite"]'),
		).not.toBeEmptyDOMElement();
		expect(opened.view.queryByRole("list")?.querySelector("button")).toBeNull();
	});

	it("refuses a moment in a gap and names the closest ones", async () => {
		const opened = await open();
		const { view } = opened;
		await typeMoment(opened, at(14, 15, 30));

		const error = view.getByText(
			`This moment is in a gap. The closest you can restore to is ${formatMoment(at(14, 9, 12))} or ${formatMoment(at(15, 1, 1))}.`,
		);
		expect(view.getByLabelText("Time")).toHaveAttribute("aria-invalid", "true");
		for (const label of ["Date", "Time"]) {
			expect(view.getByLabelText(label)).toHaveAttribute(
				"aria-describedby",
				error.id,
			);
		}
		expect(text(current(opened)[0])).toContain(
			`Segment ${MISSING_SEGMENT} is missing`,
		);
		expect(button(opened, "Next")).toBeDisabled();
	});

	it("refuses a moment outside the window", async () => {
		const opened = await open();
		await typeMoment(opened, at(10));
		expect(
			opened.view.getByText(
				`This moment is outside the recovery window (${formatMoment(at(11, 1))} → ${formatMoment(PG_NOW - 40_000)}).`,
			),
		).toBeVisible();
		expect(current(opened)).toEqual([]);
		expect(button(opened, "Next")).toBeDisabled();
	});

	it("has one closest moment in a gap nothing closes", async () => {
		const opened = await open({
			window: recoveryWindow({
				intervals: recoveryWindow().intervals.slice(0, 1),
				gaps: [
					gap({
						from: at(14, 9, 12),
						to: at(15, 1),
						reason: "timeline_mismatch",
					}),
				],
			}),
		});
		await typeMoment(opened, at(17));
		expect(
			opened.view.getByText(
				`This moment is in a gap. The closest you can restore to is ${formatMoment(at(14, 9, 12))}.`,
			),
		).toBeVisible();
		expect(text(current(opened)[0])).toContain(
			`Segment ${MISSING_SEGMENT} holds WAL of another timeline`,
		);
	});

	it("restores to the latest position without an action", async () => {
		const opened = await open();
		const { view, user, posts } = opened;
		await user.click(view.getByRole("radio", { name: "Latest" }));

		expect(view.queryByLabelText("Date")).toBeNull();
		expect(view.queryByRole("radio", { name: /Pause/ })).toBeNull();
		expect(view.queryByRole("checkbox")).toBeNull();
		expect(dialogText(opened)).toContain("Jobs of pg_cron");
		expect(current(opened)).toEqual([rows(opened)[0]]);

		await toConfirm(opened);
		expect(dialogText(opened)).toContain(
			`Ends at ${formatMoment(PG_NOW - 40_000)}, LSN 6/30000000.`,
		);
		expect(dialogText(opened)).toContain("then opens it for writes.");
		await user.click(button(opened, "Restore"));
		await waitFor(() => expect(posts).toHaveLength(1));
		expect(posts[0]).toEqual({
			host_id: ID,
			sysid: PG_SYSID,
			target: { kind: "latest" },
			target_host_id: ID,
		});
	});

	it("asks for consent to stop before a gap and sends the file's name", async () => {
		const opened = await open({ window: cutShort() });
		const { view, user, posts } = opened;
		await user.click(view.getByRole("radio", { name: "Latest" }));

		const end = formatMoment(PG_NOW - 40_000);
		expect(
			view.getByText(
				`The archive has a gap after ${end}. Newer WAL can't be reached.`,
			),
		).toBeVisible();
		expect(button(opened, "Next")).toBeDisabled();
		// What the highlighted range replays is shown before the consent.
		expect(text(current(opened)[0])).toContain("From the base backup of");
		await user.click(
			view.getByRole("checkbox", { name: `Restore to ${end}, before the gap` }),
		);
		await toConfirm(opened);
		await user.click(button(opened, "Restore"));
		await waitFor(() => expect(posts).toHaveLength(1));
		expect(posts[0].target).toEqual({
			kind: "latest",
			accept_gap: "000000020000000600000030",
		});
	});

	it("drops the consent when the gap is another one", async () => {
		const opened = await open({ window: cutShort() });
		const { view, user } = opened;
		await user.click(view.getByRole("radio", { name: "Latest" }));
		await user.click(view.getByRole("checkbox"));

		await reread(opened, cutShort());
		expect(view.getByRole("checkbox")).toBeChecked();
		await user.click(button(opened, "Next"));

		const earlier = at(18, 8);
		await reread(opened, cutShort("000000020000000600000020", earlier));
		// Back where the new gap is shown, with nothing ticked.
		await waitFor(() =>
			expect(view.getByText("Step 1 of 3 · Target")).toBeVisible(),
		);
		expect(
			view.getByRole("checkbox", {
				name: `Restore to ${formatMoment(earlier)}, before the gap`,
			}),
		).not.toBeChecked();
		expect(button(opened, "Next")).toBeDisabled();
	});

	it("shows a skeleton, a failed load with Retry and an empty window", async () => {
		const opened = await open();
		const { view, user, app } = opened;
		let release: () => void = () => {};
		const gate = new Promise<void>((resolve) => {
			release = resolve;
		});
		server.use(
			http.get(
				`/api/v1/hosts/${ID}/postgres/:sysid/recovery-window`,
				async () => {
					await gate;
					return apiError(500, "internal", "boom");
				},
			),
		);
		void app.queryClient.resetQueries();
		await waitFor(() => expect(view.queryByRole("list")).toBeNull());
		expect(
			opened.dialog.querySelector('[data-slot="skeleton"]'),
		).not.toBeNull();
		expect(button(opened, "Next")).toBeDisabled();

		release();
		await view.findByText("Couldn't load the recovery window");
		expect(button(opened, "Next")).toBeDisabled();

		mockRecoveryWindow(
			ID,
			recoveryWindow({ intervals: [], gaps: [], bases: [] }),
		);
		await user.click(button(opened, "Retry"));
		await view.findByText("Nothing to restore yet");
		expect(button(opened, "Next")).toBeDisabled();
	});

	it.each([
		[["db-02"], "db-02 also has WAL of this cluster."],
		[["db-02", "db-03"], "db-02, db-03 also have WAL of this cluster."],
		[[], undefined],
	])("names other hosts with WAL of the cluster: %j", async (names, said) => {
		const opened = await open({
			window: recoveryWindow({
				other_hosts: names.map((name) => ({ id: name, name })),
			}),
		});
		await toConfirm(opened);
		if (said) {
			expect(dialogText(opened)).toContain(
				`${said} This restore uses only the WAL of db-01.`,
			);
		} else {
			expect(dialogText(opened)).not.toContain("WAL of this cluster");
		}
		expect(button(opened, "Restore")).toBeEnabled();
	});
});

const HINT = "Two timelines continue after a fork. Choose the one to restore.";

const timeline = ({ view }: Opened) =>
	view.queryByRole("combobox", { name: "Timeline" });

async function choose(opened: Opened, tli: number) {
	await opened.user.click(
		opened.view.getByRole("combobox", { name: "Timeline" }),
	);
	await opened.user.click(
		await screen.findByRole("option", { name: String(tli) }),
	);
}

describe("a forked window", { timeout: 30_000 }, () => {
	it("takes no target until a timeline is chosen", async () => {
		const opened = await open({ window: recoveryWindowForked() });
		const { view, user } = opened;

		const select = await view.findByRole("combobox", { name: "Timeline" });
		expect(select).toHaveTextContent(/^$/);
		expect(select).toHaveAccessibleDescription(HINT);
		expect(view.getByText(HINT)).toBeVisible();
		expect(select.compareDocumentPosition(view.getByText("Restore to"))).toBe(
			Node.DOCUMENT_POSITION_FOLLOWING,
		);
		expect(view.queryByRole("list")).toBeNull();
		expect(button(opened, "Next")).toBeDisabled();

		await user.click(view.getByRole("radio", { name: "Latest" }));
		expect(button(opened, "Next")).toBeDisabled();
	});

	it("reads the chosen timeline from the window it has and sends it", async () => {
		let reads = 0;
		server.events.on("request:start", ({ request }) => {
			if (request.url.endsWith("/recovery-window")) reads += 1;
		});
		const opened = await open({ window: recoveryWindowForked() });
		const { view, posts, user } = opened;
		await view.findByRole("combobox", { name: "Timeline" });
		const before = reads;

		await choose(opened, 3);
		expect(rows(opened)).toHaveLength(5);
		expect(view.getByLabelText("Date")).toHaveValue(fields(at(17, 8)).date);
		expect(view.getByLabelText("Time")).toHaveValue(fields(at(17, 8)).time);
		await choose(opened, 2);
		expect(view.getByLabelText("Time")).toHaveValue(fields(END).time);
		await choose(opened, 3);
		expect(reads).toBe(before);

		await toConfirm(opened);
		await user.click(button(opened, "Restore"));
		await waitFor(() => expect(posts).toHaveLength(1));
		expect(posts[0].target).toEqual({
			kind: "time",
			time: fields(at(17, 8)).rfc,
			timeline: 3,
		});
		server.events.removeAllListeners();
	});

	it("keeps a typed moment when the timeline changes", async () => {
		const opened = await open({ window: recoveryWindowForked() });
		await opened.view.findByRole("combobox", { name: "Timeline" });
		await choose(opened, 2);
		await typeMoment(opened, at(16, 12));
		await choose(opened, 3);
		expect(opened.view.getByLabelText("Time")).toHaveValue(
			fields(at(16, 12)).time,
		);
		// Timeline 3 still has this moment, timeline 2 is not asked.
		expect(text(current(opened)[0])).toContain(`${formatMoment(at(15, 1))} →`);
	});

	it("forgets the choice once the window has no fork", async () => {
		const opened = await open({ window: recoveryWindowForked() });
		const { view, user, posts } = opened;
		await view.findByRole("combobox", { name: "Timeline" });
		await choose(opened, 3);

		await reread(opened, recoveryWindow());
		await waitFor(() => expect(timeline(opened)).toBeNull());
		await reread(opened, recoveryWindowForked());
		await waitFor(() => expect(timeline(opened)).toHaveTextContent(/^$/));
		await reread(opened, recoveryWindow());
		await waitFor(() => expect(timeline(opened)).toBeNull());

		await user.click(view.getByRole("radio", { name: "Latest" }));
		await toConfirm(opened);
		await user.click(button(opened, "Restore"));
		await waitFor(() => expect(posts).toHaveLength(1));
		expect(posts[0].target).toEqual({ kind: "latest" });
	});

	it("has no Timeline select without a fork", async () => {
		const opened = await open();
		await waitFor(() => expect(button(opened, "Next")).toBeEnabled());
		expect(timeline(opened)).toBeNull();
		expect(opened.view.queryByText(HINT)).toBeNull();
	});
});

async function toDestination(opened: Opened) {
	await waitFor(() => expect(button(opened, "Next")).toBeEnabled());
	await opened.user.click(button(opened, "Next"));
	await waitFor(() =>
		expect(opened.view.getByRole("combobox")).toHaveTextContent("db-0"),
	);
}

async function pickHost(opened: Opened, name: string) {
	await opened.user.click(opened.view.getByRole("combobox"));
	await opened.user.click(
		await screen.findByRole("option", { name: new RegExp(name) }),
	);
}

const folder = ({ view }: Opened) => view.getByLabelText("Data folder");
const port = ({ view }: Opened) => view.getByLabelText("Port");
const fill = (field: HTMLElement, value: string) =>
	fireEvent.change(field, { target: { value } });

/** db-01, the source, with these folders; db-02 keeps the default one. */
const hostsWith = (
	roots: string[] | null,
	other: Partial<RestoreHost> = {},
): RestoreHost[] => [
	{ ...restoreTarget(ID, "db-01"), pitr_roots: roots },
	{ ...restoreTarget("host-db-02", "db-02"), ...other },
];

const ONLY_SRV =
	"This host allows restores only inside /srv. Enter a folder there.";

describe("the destination on step 2", { timeout: 30_000 }, () => {
	it("sends the folder, the port and the host and names them", async () => {
		const opened = await open();
		const { view, user, posts } = opened;
		await toDestination(opened);
		expect(folder(opened)).toHaveAccessibleDescription(
			`Leave empty for a new folder under ${PITR_ROOT}. Another folder must be empty and inside ${PITR_ROOT}.`,
		);
		expect(port(opened)).toHaveAccessibleDescription(
			"Leave empty to use the first free port from 15432.",
		);
		expect(port(opened)).toHaveAttribute("inputmode", "numeric");

		await pickHost(opened, "db-02");
		fill(folder(opened), `${PITR_ROOT}/copy`);
		fill(port(opened), "15500");
		await user.click(button(opened, "Next"));
		const steps = within(view.getByRole("list")).getAllByRole("listitem");
		expect(steps[0]).toHaveTextContent(`into ${PITR_ROOT}/copy on db-02.`);
		expect(steps[2]).toHaveTextContent(
			"Starts PostgreSQL on port 15500 with archive_mode = off",
		);
		await user.click(button(opened, "Restore"));
		await waitFor(() => expect(posts).toHaveLength(1));
		expect(posts[0]).toMatchObject({
			target_host_id: "host-db-02",
			directory: `${PITR_ROOT}/copy`,
			port: 15500,
		});
	});

	it.each([
		["srv/pitr", "Enter an absolute path, like /srv/pitr."],
		["/srv/my pitr", "spelled"],
		["/srv/../etc", "spelled"],
		["/srv/pitr/", "spelled"],
		[`/srv/${"a".repeat(84)}`, "spelled"],
		["/etc/pitr", "Enter a new folder inside /srv."],
		["/srv", "Enter a new folder inside /srv."],
		["/srvx/a", "Enter a new folder inside /srv."],
	])("refuses the folder %s", async (value, said) => {
		const opened = await open({ hosts: hostsWith(["/srv"]) });
		await toDestination(opened);
		fill(folder(opened), value);
		expect(folder(opened)).toHaveAttribute("aria-invalid", "true");
		expect(folder(opened)).toHaveAccessibleDescription(
			said === "spelled"
				? 'Use letters, digits, ".", "_", "-" and "/" without "..", at most 88 characters.'
				: said,
		);
		expect(button(opened, "Next")).toBeDisabled();
		fill(folder(opened), `/srv/${"a".repeat(83)}`);
		expect(button(opened, "Next")).toBeEnabled();
	});

	it.each(["80", "abc", "65536", "15432.5"])(
		"refuses the port %s",
		async (value) => {
			const opened = await open();
			await toDestination(opened);
			fill(port(opened), value);
			expect(port(opened)).toHaveAccessibleDescription(
				"Enter a port from 1024 to 65535.",
			);
			expect(button(opened, "Next")).toBeDisabled();
		},
	);

	it("needs a folder where the host does not allow the default one", async () => {
		const opened = await open({ hosts: hostsWith(["/srv"]) });
		const { user } = opened;
		await toDestination(opened);
		expect(folder(opened)).toHaveAccessibleDescription(ONLY_SRV);
		expect(button(opened, "Next")).toBeDisabled();

		// Another host says its own, and what was typed stays.
		fill(folder(opened), "/srv/pitr");
		expect(button(opened, "Next")).toBeEnabled();
		await pickHost(opened, "db-02");
		expect(folder(opened)).toHaveValue("/srv/pitr");
		expect(folder(opened)).toHaveAccessibleDescription(
			`Enter a new folder inside ${PITR_ROOT}.`,
		);
		fill(folder(opened), "");
		expect(button(opened, "Next")).toBeEnabled();
		await user.click(button(opened, "Next"));
		expect(dialogText(opened)).toContain(`a new folder under ${PITR_ROOT}`);
	});

	it.each([
		[[], "Restores are turned off on db-01 by allowed_restore_roots."],
		[null, "Update the agent on db-01 to restore a PostgreSQL cluster to it."],
	])("says why nothing restores onto a host: %j", async (roots, said) => {
		const opened = await open({ hosts: hostsWith(roots) });
		await toDestination(opened);
		expect(opened.view.getByRole("combobox")).toHaveAccessibleDescription(said);
		expect(button(opened, "Next")).toBeDisabled();
		await pickHost(opened, "db-02");
		expect(dialogText(opened)).not.toContain(said);
		expect(button(opened, "Next")).toBeEnabled();
	});

	it("refuses a host of another repository", async () => {
		const opened = await open({
			hosts: hostsWith([PITR_ROOT], { repository_id: "repo-2" }),
		});
		await toDestination(opened);
		await pickHost(opened, "db-02");
		expect(opened.view.getByRole("combobox")).toHaveAccessibleDescription(
			"db-02 writes to another repository. Pick a host of the same repository.",
		);
		expect(button(opened, "Next")).toBeDisabled();
	});
});

async function advanced(opened: Opened, variant?: RegExp) {
	await opened.view.findByRole("list");
	await opened.user.click(opened.view.getByRole("radio", { name: "Advanced" }));
	if (variant) {
		await opened.user.click(opened.view.getByRole("radio", { name: variant }));
	}
}

const lsnField = ({ view }: Opened) =>
	view.getByRole("textbox", { name: "WAL position (LSN)" });
const nameField = ({ view }: Opened) =>
	view.getByRole("textbox", { name: "Restore point" });

async function send(opened: Opened) {
	await toConfirm(opened);
	await opened.user.click(button(opened, "Restore"));
	await waitFor(() => expect(opened.posts).toHaveLength(1));
	return opened.posts[0];
}

const step = ({ view }: Opened, n: number) =>
	within(view.getByRole("list")).getAllByRole("listitem")[n];

const NAME_HINT =
	"PostgreSQL looks for this name while it restores and stops at the first match after the base backup. If the WAL doesn't have it, the job fails.";
const SERVER_LINE = "Chosen by the server";

async function chooseLine(opened: Opened, name: string) {
	await opened.user.click(
		opened.view.getByRole("combobox", { name: "Timeline" }),
	);
	await opened.user.click(await screen.findByRole("option", { name }));
}

describe("the advanced targets", { timeout: 30_000 }, () => {
	it.each([
		[
			"a WAL position",
			/WAL position/,
			(opened: Opened) => fill(lsnField(opened), "3/A0000028"),
			{ kind: "lsn", lsn: "3/A0000028" },
			"Replays WAL up to WAL position 3/A0000028.",
		],
		[
			"a restore point",
			/Restore point/,
			(opened: Opened) => fill(nameField(opened), "before_migration"),
			{ kind: "name", name: "before_migration" },
			"Replays WAL up to restore point before_migration.",
		],
		[
			"the end of the base backup",
			/End of the base backup/,
			() => {},
			{ kind: "immediate" },
			"Replays WAL up to the end of the base backup.",
		],
	])("sends %s", async (_, variant, enter, target, said) => {
		const opened = await open();
		await advanced(opened, variant);
		enter(opened);
		await toConfirm(opened);
		expect(step(opened, 0)).toHaveTextContent(
			"Restores the base backup the server picks",
		);
		expect(step(opened, 1)).toHaveTextContent(said);
		await opened.user.click(button(opened, "Restore"));
		await waitFor(() => expect(opened.posts).toHaveLength(1));
		expect(opened.posts[0]).toEqual({
			host_id: ID,
			sysid: PG_SYSID,
			target,
			action: "pause",
			target_host_id: ID,
		});
	});

	it("shows no position outside Advanced", async () => {
		const opened = await open();
		await advanced(opened);
		expect(lsnField(opened)).toHaveValue("");
		expect(button(opened, "Next")).toBeDisabled();
		await opened.user.click(
			opened.view.getByRole("radio", { name: "A moment in time" }),
		);
		expect(opened.view.queryByRole("textbox")).toBeNull();
		expect(dialogText(opened)).not.toMatch(/LSN|[0-9A-F]\/[0-9A-F]{6}/);
	});

	it.each([
		["3/A6FFFFA8", undefined],
		["zz", "Enter a WAL position like 3/A7000028."],
		["3/A6FFFFA9", "This WAL position is outside the recovery window."],
		["4/0", "This WAL position is outside the recovery window."],
		["3/A8000000", "This target is in a gap of the recovery window."],
	])("checks the position %s", async (lsn, said) => {
		const opened = await open();
		await advanced(opened);
		fill(lsnField(opened), lsn);
		if (said) {
			expect(lsnField(opened)).toHaveAccessibleDescription(said);
			expect(lsnField(opened)).toHaveAttribute("aria-invalid", "true");
			expect(button(opened, "Next")).toBeDisabled();
		} else {
			expect(lsnField(opened)).not.toHaveAttribute("aria-invalid", "true");
			expect(button(opened, "Next")).toBeEnabled();
		}
	});

	it("takes a name of 1 to 63 bytes", async () => {
		const opened = await open();
		await advanced(opened, /Restore point/);
		expect(nameField(opened)).toHaveAccessibleDescription(NAME_HINT);
		expect(button(opened, "Next")).toBeDisabled();
		const invalid = "Enter a name of up to 63 bytes.";
		for (const value of ["a".repeat(64), "é".repeat(32)]) {
			fill(nameField(opened), value);
			expect(nameField(opened)).toHaveAccessibleDescription(invalid);
			expect(button(opened, "Next")).toBeDisabled();
		}
		fill(nameField(opened), `${"é".repeat(31)}a`);
		expect(nameField(opened)).toHaveAccessibleDescription(NAME_HINT);
		expect(button(opened, "Next")).toBeEnabled();
		fill(nameField(opened), "");
		expect(nameField(opened)).toHaveAccessibleDescription(invalid);
		expect(button(opened, "Next")).toBeDisabled();
	});

	it("sends a timeline only while one is chosen", async () => {
		const opened = await open();
		await advanced(opened, /End of the base backup/);
		expect(timeline(opened)).toHaveTextContent(SERVER_LINE);
		await chooseLine(opened, "1");
		await toConfirm(opened);
		expect(step(opened, 1)).toHaveTextContent("Follows timeline 1.");
		await opened.user.click(button(opened, "Back"));
		await opened.user.click(button(opened, "Back"));
		await chooseLine(opened, SERVER_LINE);
		await toConfirm(opened);
		expect(step(opened, 1)).not.toHaveTextContent("timeline");
		await opened.user.click(button(opened, "Restore"));
		await waitFor(() => expect(opened.posts).toHaveLength(1));
		expect(opened.posts[0].target).toEqual({ kind: "immediate" });
	});

	it("sends the chosen timeline", async () => {
		const opened = await open();
		await advanced(opened, /End of the base backup/);
		await chooseLine(opened, "1");
		expect((await send(opened)).target).toEqual({
			kind: "immediate",
			timeline: 1,
		});
	});

	it("drops the advanced timeline on Latest", async () => {
		const opened = await open();
		await advanced(opened);
		await chooseLine(opened, "1");
		await opened.user.click(opened.view.getByRole("radio", { name: "Latest" }));
		expect(timeline(opened)).toBeNull();
		expect((await send(opened)).target).toEqual({ kind: "latest" });
	});

	it("leaves a timeline the window does not describe to the server", async () => {
		const opened = await open();
		await advanced(opened);
		fill(lsnField(opened), "3/A8000000");
		expect(button(opened, "Next")).toBeDisabled();
		await chooseLine(opened, "1");
		expect(lsnField(opened)).not.toHaveAttribute("aria-invalid", "true");
		expect(opened.view.queryByRole("list")).toBeNull();
		expect(button(opened, "Next")).toBeEnabled();
		fill(lsnField(opened), "zz");
		expect(button(opened, "Next")).toBeDisabled();
		// The window's own timeline is checked as before.
		await chooseLine(opened, "2");
		fill(lsnField(opened), "3/A8000000");
		expect(opened.view.getByRole("list")).toBeVisible();
		expect(button(opened, "Next")).toBeDisabled();
	});

	it("does not offer a timeline without a usable history", async () => {
		const opened = await open({
			window: recoveryWindow({
				timelines: [
					...recoveryWindow().timelines,
					{ tli: 3, parent: 1, switch_lsn: SWITCH_LSN, usable: false },
				],
			}),
		});
		await advanced(opened);
		await opened.user.click(
			opened.view.getByRole("combobox", { name: "Timeline" }),
		);
		const options = await screen.findAllByRole("option");
		expect(options.map((option) => option.textContent)).toEqual([
			SERVER_LINE,
			"1",
			"2",
		]);
	});

	it("has one Timeline select with a fork", async () => {
		const opened = await open({ window: recoveryWindowForked() });
		await opened.view.findByRole("combobox", { name: "Timeline" });
		await choose(opened, 2);
		await opened.user.click(
			opened.view.getByRole("radio", { name: "Advanced" }),
		);
		expect(
			opened.view.getAllByRole("combobox", { name: "Timeline" }),
		).toHaveLength(1);
		expect(opened.view.queryByText(SERVER_LINE)).toBeNull();
	});
});

const refuse = (
	code: string,
	message = `The server says ${code}.`,
	extra: object = {},
	status = 422,
) => HttpResponse.json({ code, message, ...extra }, { status });

/** Refuses the requests in turn, then accepts. */
const inTurn =
	(...answers: Response[]) =>
	() =>
		answers.shift() ?? HttpResponse.json({ job_id: "job-1" }, { status: 201 });

async function refusedRestore(opened: Opened) {
	await toConfirm(opened);
	await opened.user.click(button(opened, "Restore"));
	return opened.view.findByRole("alert");
}

const AMBIGUOUS =
	"The archive holds more than one line of WAL. Choose the timeline to restore.";
const ambiguousRefusal = (timelines: number[], message = AMBIGUOUS) =>
	refuse("pitr_timeline_ambiguous", message, { timelines });

const SERVER_GAP = {
	name: "000000020000000600000030",
	after_lsn: "6/30000000",
	from_time: new Date(at(18, 7)).toISOString(),
};
const gapRefusal = () =>
	refuse("pitr_latest_before_gap", "Confirm this gap.", { gap: SERVER_GAP });

const consent = ({ view }: Opened) =>
	view.getByRole("checkbox", {
		name: `Restore to ${formatMoment(at(18, 7))}, before the gap`,
	});

describe("a restore the server refuses", { timeout: 30_000 }, () => {
	const own = (code: string): [string, string] => [
		code,
		`Couldn't start the restore. The server says ${code}.`,
	];

	it.each<[string, string]>([
		["pitr_target_invalid", "This target isn't valid."],
		["pitr_time_without_offset", "The time has no zone offset."],
		[
			"pitr_action_not_applicable",
			"Latest always opens the restored cluster for writes, so it can't pause.",
		],
		[
			"pitr_target_outside_window",
			"This target is outside the recovery window.",
		],
		["pitr_target_in_gap", "This target is in a gap of the recovery window."],
		[
			"pitr_base_not_restorable",
			"No base backup before this target can be restored yet.",
		],
		[
			"pitr_plan_too_large",
			"This restore needs more WAL files than one job can take. Pick a base backup closer to the target.",
		],
		["pitr_unknown_timeline", "This timeline isn't in the recovery window."],
		["pitr_timeline_ambiguous", "The server says pitr_timeline_ambiguous."],
		["pitr_latest_before_gap", "The server says pitr_latest_before_gap."],
		own("pitr_archive_not_read"),
		own("pitr_other_repository"),
		own("pitr_arch_mismatch"),
		own("restore_agent_outdated"),
		own("pitr_directory_not_allowed"),
		own("pitr_directory_required"),
		own("pitr_something_new"),
	])("says why: %s", async (code, said) => {
		const opened = await open({ post: () => refuse(code) });
		expect(await refusedRestore(opened)).toHaveTextContent(said);
		expect((await opened.view.findByRole("alert")).textContent).toBe(said);
	});

	it.each([
		[403, "forbidden", "Couldn't start the restore. No such scope."],
		[500, "internal", "Couldn't start the restore. No such scope. Try again."],
	])("says a plain failure: %i", async (status, code, said) => {
		const opened = await open({
			post: () => refuse(code, "No such scope.", {}, status),
		});
		expect((await refusedRestore(opened)).textContent).toBe(said);
	});

	it("drops the message on Back", async () => {
		const opened = await open({
			post: () => refuse("pitr_base_not_restorable"),
		});
		await refusedRestore(opened);
		await opened.user.click(button(opened, "Back"));
		expect(opened.view.queryByRole("alert")).toBeNull();
		await opened.user.click(button(opened, "Next"));
		expect(opened.view.queryByRole("alert")).toBeNull();
	});

	it("says of the moment what the field says once the window agrees", async () => {
		const opened = await open({ post: () => refuse("pitr_target_in_gap") });
		await refusedRestore(opened);
		await reread(opened, cutShort(undefined, at(18, 8)));
		const said = `This moment is in a gap. The closest you can restore to is ${formatMoment(at(18, 8))}.`;
		await waitFor(() =>
			expect(opened.view.getByRole("alert").textContent).toBe(said),
		);
		expect(opened.view.getByLabelText("Time")).toHaveAccessibleDescription(
			said,
		);
		await typeMoment(opened, at(18, 7));
		expect(opened.view.queryByRole("alert")).toBeNull();
	});

	it("asks for a timeline the window did not ask for", async () => {
		let reads = 0;
		server.events.on("request:start", ({ request }) => {
			if (request.url.endsWith("/recovery-window")) reads += 1;
		});
		const opened = await open({ post: inTurn(ambiguousRefusal([1, 2])) });
		const { view, user, posts } = opened;
		await typeMoment(opened, at(18, 9, 30));
		await user.click(view.getByRole("radio", { name: /Promote/ }));
		const before = reads;
		await refusedRestore(opened);

		expect(view.getByText("Step 1 of 3 · Target")).toBeVisible();
		expect(view.getByLabelText("Time")).toHaveValue(fields(at(18, 9, 30)).time);
		expect(view.getByRole("radio", { name: /Promote/ })).toBeChecked();
		expect(timeline(opened)).toHaveTextContent(/^$/);
		expect(timeline(opened)).toHaveAccessibleDescription(AMBIGUOUS);
		expect(view.getAllByText(AMBIGUOUS)).toHaveLength(1);
		expect(view.queryByText(HINT)).toBeNull();
		expect(view.queryByRole("list")).toBeNull();
		await waitFor(() => expect(reads).toBeGreaterThan(before));
		for (const target of ["Latest", "Advanced", "A moment in time"]) {
			await user.click(view.getByRole("radio", { name: target }));
			expect(button(opened, "Next")).toBeDisabled();
		}

		await user.click(timeline(opened) as HTMLElement);
		const options = await screen.findAllByRole("option");
		expect(options.map((option) => option.textContent)).toEqual(["1", "2"]);
		await user.keyboard("{Escape}");
		// The window's own timeline is listed and checked as before.
		await choose(opened, 2);
		expect(rows(opened)).toHaveLength(3);
		await typeMoment(opened, at(10));
		expect(button(opened, "Next")).toBeDisabled();
		// Another one is for the server to check.
		await choose(opened, 1);
		expect(view.queryByRole("list")).toBeNull();
		expect(view.getByLabelText("Time")).not.toHaveAttribute(
			"aria-invalid",
			"true",
		);
		await toConfirm(opened);
		expect(step(opened, 1)).toHaveTextContent("Follows timeline 1.");
		await user.click(button(opened, "Restore"));
		await waitFor(() => expect(posts).toHaveLength(2));
		expect(posts[1].target).toEqual({
			kind: "time",
			time: fields(at(10)).rfc,
			timeline: 1,
		});
		server.events.removeAllListeners();
	});

	it("keeps the timeline asked for through later refusals", async () => {
		const opened = await open({
			post: inTurn(
				ambiguousRefusal([1, 2]),
				gapRefusal(),
				refuse("pitr_base_not_restorable"),
			),
		});
		const { view, user, posts } = opened;
		await user.click(view.getByRole("radio", { name: "Latest" }));
		await refusedRestore(opened);
		await choose(opened, 1);
		await toConfirm(opened);
		expect(step(opened, 1)).toHaveTextContent(
			"Replays WAL up to the latest archived WAL. Follows timeline 1.",
		);
		await user.click(button(opened, "Restore"));

		await view.findByText("Step 1 of 3 · Target");
		expect(timeline(opened)).toHaveTextContent("1");
		expect(consent(opened)).not.toBeChecked();
		await user.click(consent(opened));
		await toConfirm(opened);
		expect(step(opened, 1)).toHaveTextContent(
			`Ends at ${formatMoment(at(18, 7))}, LSN 6/30000000. Follows timeline 1.`,
		);
		await user.click(button(opened, "Restore"));
		await view.findByText(
			"No base backup before this target can be restored yet.",
		);
		await user.click(button(opened, "Back"));
		await user.click(button(opened, "Back"));
		expect(timeline(opened)).toHaveTextContent("1");
		await toConfirm(opened);
		await user.click(button(opened, "Restore"));
		await waitFor(() => expect(posts).toHaveLength(4));
		for (const sent of posts.slice(2)) {
			expect(sent.target).toEqual({
				kind: "latest",
				accept_gap: SERVER_GAP.name,
				timeline: 1,
			});
		}
	});

	it("says only which file to put back when no timeline can be chosen", async () => {
		const said =
			"The file 00000002.history is missing. Put the missing .history file back into the archive.";
		const opened = await open({ post: inTurn(ambiguousRefusal([], said)) });
		const alert = await refusedRestore(opened);
		expect(alert.textContent).toBe(said);
		expect(opened.view.getByText("Step 1 of 3 · Target")).toBeVisible();
		expect(timeline(opened)).toBeNull();
		await typeMoment(opened, at(18, 9));
		expect(opened.view.queryByRole("alert")).toBeNull();
	});

	it("takes a fresh consent for the gap the server names", async () => {
		const opened = await open({
			window: cutShort(),
			post: inTurn(gapRefusal()),
		});
		const { view, user, posts } = opened;
		await user.click(view.getByRole("radio", { name: "Latest" }));
		await user.click(view.getByRole("checkbox"));
		expect((await refusedRestore(opened)).textContent).toBe(
			"Confirm this gap.",
		);

		expect(view.getByText("Step 1 of 3 · Target")).toBeVisible();
		expect(view.getByRole("radio", { name: "Latest" })).toBeChecked();
		// The same file, another time: the response says what the window does not.
		expect(consent(opened)).not.toBeChecked();
		expect(button(opened, "Next")).toBeDisabled();
		expect(posts).toHaveLength(1);
		await user.click(consent(opened));
		expect(view.queryByRole("alert")).toBeNull();
		await toConfirm(opened);
		await user.click(button(opened, "Restore"));
		await waitFor(() => expect(posts).toHaveLength(2));
		expect(posts[1].target).toEqual({
			kind: "latest",
			accept_gap: SERVER_GAP.name,
		});
	});
});

function dialogText({ dialog }: Opened) {
	return dialog.textContent ?? "";
}

describe("a restore the audit log stops", { timeout: 30_000 }, () => {
	it("says so instead of the usual failure", async () => {
		const opened = await open();
		server.use(
			http.post("/api/v1/restores/postgres-pitr", () =>
				auditRefusal("restore.start"),
			),
		);
		expect((await refusedRestore(opened)).textContent).toBe(
			`Restore not started${NOT_RECORDED}`,
		);
	});
});
