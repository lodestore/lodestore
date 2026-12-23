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
import { apiError, renderApp, useSignedIn } from "@/test/app";
import {
	at,
	mockRecoveryWindow,
	PG_NOW,
	PG_SYSID,
	pgGroup,
	recoveryWindow,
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
});

async function open(
	options: {
		window?: RecoveryWindowDto | number;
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
			HttpResponse.json([
				restoreTarget("host-db-02", "db-02"),
				restoreTarget(ID, "db-01"),
			]),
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

function dialogText({ dialog }: Opened) {
	return dialog.textContent ?? "";
}
