import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { HttpResponse, http } from "msw";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { AuditIntegrity, AuditItem } from "@/api/gen/model";
import { apiError, auditRefusal, renderApp, useSignedIn } from "@/test/app";
import {
	at,
	auditStore,
	download,
	f1,
	host,
	integrity,
	mockAudit,
	mockIntegrity,
	policyChange,
	problem,
	record,
	refusedDelete,
	restore,
	roleChange,
	signIns,
} from "@/test/audit";
import { server } from "@/test/server";

// The day boundary is the browser's, so the zone of the test is not UTC.
vi.hoisted(() => {
	process.env.TZ = "Europe/Kyiv";
});

const DAY = 86_400_000;
const NOW = at(28, "15:20:00");

beforeEach(() => {
	vi.setSystemTime(NOW);
	useSignedIn();
});
afterEach(() => {
	vi.useRealTimers();
});

async function open(search = "") {
	const app = renderApp(`/settings/audit${search}`);
	await screen.findByRole("heading", { level: 1, name: "Audit log" });
	return app;
}

/** The text of each record of the feed, in order. */
async function rows() {
	await waitFor(() =>
		expect(document.querySelectorAll("[data-record]").length).toBeGreaterThan(
			0,
		),
	);
	return [...document.querySelectorAll<HTMLElement>("[data-record]")];
}
const sentence = (row: HTMLElement) =>
	row.querySelector("[data-sentence]")?.textContent;
const days = () =>
	screen.queryAllByRole("heading", { level: 2 }).map((h) => h.textContent);

async function show(items: AuditItem[]) {
	mockAudit(items);
	await open();
	return rows();
}

describe("audit feed", () => {
	it("words the records of the approved frame", async () => {
		const [policy, restore, refused, pass, signIn, role, download] =
			await show(f1);

		expect(sentence(policy)).toBe("marta changed policy db-nightly");
		expect(policy).toHaveTextContent("Keep daily: 90 days → 1 day");
		expect(policy).toHaveTextContent("Keep monthly: 12 months → none");
		expect(policy).toHaveTextContent("From 10.0.4.17");
		expect(
			within(policy).getByRole("link", { name: "db-nightly" }),
		).toHaveAttribute("href", "/policies/db-nightly");

		expect(sentence(restore)).toBe(
			"oncall-night started a restore from web-01 to web-02",
		);
		expect(restore).toHaveTextContent(
			"/etc/nginx, /var/www/shop, /var/lib/shop and 2 more paths",
		);
		expect(restore).toHaveTextContent("Snapshot Dec 28, 02:00. From 10.0.4.31");
		expect(
			within(restore).getByRole("link", { name: "web-02" }),
		).toHaveAttribute("href", "/hosts/h-web-02");

		expect(sentence(refused)).toBe(
			"ci-deploy tried to delete a snapshot of web-01",
		);
		expect(refused).toHaveTextContent(
			"The token has no permission to delete snapshots",
		);
		expect(refused).toHaveTextContent("Token of dmytro. From 10.0.7.2");

		expect(sentence(pass)).toBe(
			"Lodestore deleted 42 snapshots in s3-main by retention",
		);
		expect(pass).toHaveTextContent("By the server, web-01");

		expect(sentence(signIn)).toBe("Someone tried to sign in as admin 14 times");
		expect(signIn).toHaveTextContent("08:51 to 08:57. From 203.0.113.50");
		expect(within(signIn).getByText("08:57")).toBeInTheDocument();
		expect(within(signIn).queryByRole("link")).toBeNull();

		expect(sentence(role)).toBe("olena.k changed the role of iryna.audit");
		expect(role).toHaveTextContent("Viewer → Operator");

		expect(sentence(download)).toBe(
			"petro downloaded an archive from files-02",
		);
		expect(download).toHaveTextContent("/srv/share/contracts");
		expect(download).toHaveTextContent(
			"petro was deleted later. From 10.0.4.40",
		);

		expect(days()).toEqual(["Today, December 28", "Yesterday, December 27"]);
		expect(screen.queryByText("Done", { selector: "li *" })).toBeNull();
		expect(screen.queryByText(/export/i)).toBeNull();
	});

	it("shows an outcome only when it is not Done, and a refusal is not red", async () => {
		const [running, refused, failed, unknown, done] = await show([
			record(5, { outcome: "running" }),
			record(4, { outcome: "refused" }),
			record(3, { outcome: "failed" }),
			record(2, { outcome: "unknown" }),
			record(1),
		]);
		const status = (row: HTMLElement) =>
			row.querySelector("[data-outcome]") as HTMLElement | null;

		expect(status(running)).toHaveTextContent("Running");
		expect(status(refused)).toHaveTextContent("Refused");
		expect(status(failed)).toHaveTextContent("Failed");
		expect(status(unknown)).toHaveTextContent("Outcome unknown");
		expect(status(done)).toBeNull();
		for (const row of [running, refused, failed, unknown]) {
			expect(status(row)?.querySelector("svg")).not.toBeNull();
		}
		expect(status(refused)?.className).not.toMatch(/destructive/);
		expect(refused.innerHTML).not.toMatch(/text-destructive/);
		expect(status(failed)?.className).toMatch(/text-destructive/);
		expect(sentence(unknown)).toBe("marta changed policy db-nightly");
	});

	it("says what a code means, or shows the code", async () => {
		const [unknownCode, unwritten, warned, stopped, cleanup, odd, password] =
			await show([
				record(7, { action: "quota.raise", outcome: "failed" }),
				record(6, {
					action: "policy.delete",
					outcome: "failed",
					code: "audit_unavailable",
				}),
				record(5, { action: "job.rerun", code: "warnings" }),
				record(4, { outcome: "unknown", code: "interrupted" }),
				record(3, {
					action: "gc.deleted",
					outcome: "unknown",
					code: "gc_incomplete",
				}),
				record(2, { outcome: "failed", code: "last_admin" }),
				record(1, {
					action: "account.change_password",
					object: null,
				}),
			]);

		expect(sentence(unknownCode)).toBe("marta did quota.raise");
		expect(sentence(unwritten)).toBe("marta tried to delete policy db-nightly");
		expect(unwritten).toHaveTextContent(
			"Not started: the audit log could not be written.",
		);
		expect(warned).toHaveTextContent("Finished with warnings.");
		expect(warned.querySelector("[data-outcome]")).toBeNull();
		expect(stopped).toHaveTextContent(
			"The server restarted before the result was recorded.",
		);
		expect(cleanup).toHaveTextContent("The cleanup did not finish.");
		expect(odd).toHaveTextContent("last_admin");
		expect(sentence(password)).toBe("marta changed their password");
		expect(password.querySelector("[data-outcome]")).toBeNull();
	});

	it("words folded refusals without another one's reason", async () => {
		const fold = {
			outcome: "refused",
			code: "forbidden",
			needs: ["snapshots:delete"],
			count: 6,
			first_at: at(28, "09:00"),
			details: { last_at: at(28, "09:30"), others: true },
			object: null,
		};
		const [others, addresses, one] = await show([
			record(3, fold),
			record(2, {
				...fold,
				actor: { kind: "unknown", exists: false },
				address: null,
				count: 1,
				first_at: null,
				details: { other_addresses: true },
			}),
			signIns,
		]);

		expect(sentence(others)).toBe("marta had 6 more refused requests");
		expect(others).toHaveTextContent("09:00 to 09:30");
		expect(others).not.toHaveTextContent("permission");
		expect(sentence(addresses)).toBe(
			"1 more refused request from other addresses",
		);
		expect(addresses).not.toHaveTextContent("permission");
		expect(sentence(one)).toBe("Someone tried to sign in as admin 14 times");
	});

	it("words what the server and an administrator do to the log", async () => {
		const about = { actor: { kind: "system", exists: false }, object: null };
		const store = {
			action: "audit.change_store",
			object: { kind: "repository", id: "r-1", name: "s3-main", exists: false },
		};
		const [expired, older, gap, check, moved, stopped, again] = await show([
			record(7, {
				...about,
				action: "audit.expired",
				address: null,
				details: {
					count: 1204,
					cutoff: new Date("2026-09-29T00:00").getTime(),
				},
			}),
			record(6, {
				...about,
				action: "audit.expired",
				details: { count: 1, cutoff: new Date("2026-09-28T00:00").getTime() },
			}),
			record(5, {
				action: "audit.acknowledge_gap",
				object: null,
				details: {
					kind: "missing",
					reason: "Restored the database after a disk failure",
					from: 17951,
					to: 18204,
				},
			}),
			record(4, { action: "audit.check", object: null }),
			record(3, {
				...store,
				details: {
					use: true,
					reason: "Moved the bucket",
					old_address: "s3://old/audit",
					address: "s3://new/audit",
				},
			}),
			record(2, { ...store, details: { use: false, reason: "Retired" } }),
			record(1, {
				...store,
				details: {
					use: true,
					reason: "Back",
					old_address: "s3://old/audit",
					address: "s3://old/audit",
				},
			}),
		]);

		expect(sentence(expired)).toBe(
			"Lodestore removed 1,204 records older than Sep 29",
		);
		expect(sentence(older)).toBe(
			"Lodestore removed 1 record older than Sep 28",
		);
		expect(sentence(gap)).toBe("marta acknowledged a gap in the audit log");
		expect(gap).toHaveTextContent("Restored the database after a disk failure");
		expect(sentence(check)).toBe("marta started a check of the audit log");
		expect(sentence(moved)).toBe(
			"marta accepted the new address of s3-main for the audit log",
		);
		expect(moved).toHaveTextContent("Address: s3://old/audit → s3://new/audit");
		expect(moved).toHaveTextContent("Moved the bucket");
		expect(sentence(stopped)).toBe(
			"marta stopped using s3-main for the audit log",
		);
		expect(sentence(again)).toBe(
			"marta started using s3-main for the audit log again",
		);
		expect(within(moved).queryByRole("link")).toBeNull();
	});

	it("cuts a long list of changes and keeps names as text", async () => {
		const [row] = await show([
			record(1, {
				object: host("<img src=x>", false),
				action: "host.set_labels",
				changes: [
					{ field: "paths", added: ["/a"], removed: ["/b"] },
					{ field: "webhook", secret: true },
					{ field: "settings.url", secret: true },
					{ field: "limits.nice", was: 1, now: 2 },
					{ field: "limits.uploadRate", was: "1M", now: "2M" },
				],
			}),
		]);

		expect(sentence(row)).toBe("marta changed the labels of <img src=x>");
		expect(row.querySelector("img")).toBeNull();
		expect(within(row).queryByRole("link")).toBeNull();
		expect(row).not.toHaveTextContent("deleted later");
		expect(row).toHaveTextContent("Paths: added /a; removed /b");
		expect(row).toHaveTextContent("webhook: Changed");
		expect(row).toHaveTextContent("Webhook URL: Changed");
		expect(row).toHaveTextContent("and 2 more");
		expect(row).not.toHaveTextContent("Upload rate");
	});

	it("says who was deleted later only of a user, a token or a host", async () => {
		const gone = (kind: string, seq: number) =>
			record(seq, { actor: { kind, id: "x", name: "gone", exists: false } });
		const [user, token, box, system, unknown] = await show([
			gone("user", 5),
			gone("token", 4),
			gone("host", 3),
			gone("system", 2),
			gone("unknown", 1),
		]);

		for (const row of [user, token, box]) {
			expect(row).toHaveTextContent("gone was deleted later.");
		}
		for (const row of [system, unknown]) {
			expect(row).not.toHaveTextContent("deleted later");
		}
		expect(sentence(system)).toMatch(/^Lodestore /);
		expect(sentence(unknown)).toMatch(/^Someone /);
	});

	it.each([
		[0, 1, null],
		[1, 1, { count: "1–1 of 1 record", newer: null, older: null }],
		[50, 1, { count: "1–50 of 50 records", newer: null, older: null }],
		[51, 1, { count: "1–50 of 51 records", newer: false, older: true }],
		[51, 2, { count: "51–51 of 51 records", newer: true, older: false }],
		[100, 2, { count: "51–100 of 100 records", newer: true, older: false }],
	] as const)(
		"keeps the page boundary of %i records, page %i",
		async (total, page, expected) => {
			const items = Array.from(
				{ length: Math.min(50, total - (page - 1) * 50) },
				(_, i) => record(total - (page - 1) * 50 - i),
			);
			mockAudit(items, { total });
			await open(page > 1 ? `?page=${page}` : "");

			if (!expected) {
				await screen.findByText("Nothing recorded yet");
				expect(screen.queryByText(/ of \d+ record/)).toBeNull();
				return;
			}
			expect(await screen.findByText(expected.count)).toBeInTheDocument();
			for (const [name, enabled] of [
				["Newer", expected.newer],
				["Older", expected.older],
			] as const) {
				const button = screen.queryByRole("button", { name });
				if (enabled === null) expect(button).toBeNull();
				else expect((button as HTMLButtonElement).disabled).toBe(!enabled);
			}
		},
	);

	it("keeps records of one instant in the server's order and splits days by the browser's zone", async () => {
		const instant = at(28, "10:00:00");
		const records = await show([
			record(9, { at: instant }),
			record(7, { at: instant }),
			record(6, { at: instant }),
			record(2, { at: instant }),
			record(1, { at: at(28, "00:00:01") }),
			record(0, { at: at(27, "23:59:59") }),
		]);

		expect(records.map((row) => row.dataset.record)).toEqual([
			"9",
			"7",
			"6",
			"2",
			"1",
			"0",
		]);
		expect(new Date(instant).getTimezoneOffset()).toBe(-120);
		expect(days()).toEqual(["Today, December 28", "Yesterday, December 27"]);
		expect(records[4].closest("section")).toBe(records[0].closest("section"));
		expect(records[5].closest("section")).not.toBe(
			records[0].closest("section"),
		);
	});
});

describe("audit filters", () => {
	const last = (asked: URLSearchParams[]) =>
		asked.filter((p) => !p.has("actors")).at(-1) as URLSearchParams;

	it("asks for the last 30 days by default", async () => {
		const asked = mockAudit(f1);
		await open();
		await rows();

		expect(Number(last(asked).get("from"))).toBe(NOW - 30 * DAY);
		expect(last(asked).has("to")).toBe(false);
		expect(screen.getByRole("combobox", { name: "Period" })).toHaveTextContent(
			"Last 30 days",
		);
	});

	it("restores the filters of a link and sends them as the server names them", async () => {
		const asked = mockAudit(f1);
		await open(
			"?q=web&actor=u-marta&action=deletions&outcome=refused&period=all&page=1&object=policy%3Ap-1",
		);
		await rows();

		expect(Object.fromEntries(last(asked))).toEqual({
			q: "web",
			actor: "u-marta",
			group: "deletions",
			outcome: "refused",
			object_kind: "policy",
			object_id: "p-1",
		});
		expect(
			screen.getByRole("searchbox", { name: "Search the log" }),
		).toHaveValue("web");
		for (const [name, value] of [
			["Who", "marta"],
			["Action", "Deletions"],
			["Result", "Refused"],
			["Period", "All time"],
		]) {
			await waitFor(() =>
				expect(screen.getByRole("combobox", { name })).toHaveTextContent(value),
			);
		}
		expect(
			screen.getByRole("button", { name: "About db-nightly" }),
		).toBeInTheDocument();
	});

	it("puts each change into the URL, starts at page 1 and comes back with Back", async () => {
		const user = userEvent.setup();
		const asked = mockAudit(f1, { total: 120 });
		const { router } = await open("?page=2");
		await rows();

		const pick = async (name: string, option: string) => {
			await user.click(screen.getByRole("combobox", { name }));
			await user.click(await screen.findByRole("option", { name: option }));
		};
		await pick("Action", "Sign-ins");
		expect(router.state.location.search).toEqual({ action: "sign_ins" });
		await pick("Result", "Failed");
		await pick("Who", "marta");
		await pick("Period", "Last 7 days");
		await waitFor(() =>
			expect(Object.fromEntries(last(asked))).toEqual({
				group: "sign_ins",
				outcome: "failed",
				actor: "u-marta",
				from: String(NOW - 7 * DAY),
			}),
		);
		await user.type(screen.getByRole("searchbox"), "nginx");
		await waitFor(() => expect(last(asked).get("q")).toBe("nginx"));

		await user.click(screen.getByRole("button", { name: "Older" }));
		expect(router.state.location.search).toMatchObject({ page: 2 });
		router.history.back();
		await waitFor(() =>
			expect(router.state.location.search).not.toHaveProperty("page"),
		);
		await waitFor(() => expect(last(asked).get("q")).toBe("nginx"));
		expect(screen.getByRole("searchbox")).toHaveValue("nginx");
	});

	it("says from when the log is kept when nothing is recorded", async () => {
		const asked = mockAudit([], { started_at: at(28, "00:00") });
		await open();

		expect(await screen.findByText("Nothing recorded yet")).toBeInTheDocument();
		expect(
			screen.getByText(
				"Recording started with this version, on Dec 28, 2026. Earlier actions are not here.",
			),
		).toBeInTheDocument();
		expect(asked.filter((p) => !p.has("actors"))).toHaveLength(1);
		expect(screen.queryByRole("searchbox")).toBeNull();
	});

	it("leaves the date out when the answer has none", async () => {
		mockAudit([], { started_at: null });
		await open();
		expect(
			await screen.findByText(
				"Recording started with this version. Earlier actions are not here.",
			),
		).toBeInTheDocument();
	});

	it("offers to clear filters that match nothing", async () => {
		const user = userEvent.setup();
		mockAudit([]);
		const { router } = await open("?q=zzz&outcome=done");

		expect(await screen.findByText("No records match")).toBeInTheDocument();
		await user.click(screen.getByRole("button", { name: "Clear filters" }));
		await waitFor(() => expect(router.state.location.search).toEqual({}));
		expect(await screen.findByText("Nothing recorded yet")).toBeInTheDocument();
	});

	it("widens the period when only the period hides an older log", async () => {
		const user = userEvent.setup();
		mockAudit([], { started_at: NOW - 90 * DAY });
		const { router } = await open();

		await user.click(
			await screen.findByRole("button", { name: "Clear filters" }),
		);
		await waitFor(() =>
			expect(router.state.location.search).toEqual({ period: "all" }),
		);
	});

	it("shows five skeletons while loading, then the failure with Retry", async () => {
		let fail: (() => void) | undefined;
		mockIntegrity(integrity());
		server.use(
			http.get("/api/v1/audit/actors", () => HttpResponse.json({ items: [] })),
			http.get("/api/v1/audit/records", async () => {
				await new Promise<void>((resolve) => {
					fail = resolve;
				});
				return apiError(500, "internal", "boom");
			}),
		);
		const user = userEvent.setup();
		await open();

		await waitFor(() =>
			expect(screen.getAllByTestId("skeleton-row")).toHaveLength(5),
		);
		await waitFor(() => expect(fail).toBeDefined());
		fail?.();
		expect(await screen.findByRole("alert")).toHaveTextContent(
			"Could not load the audit log.",
		);

		mockAudit([policyChange]);
		await user.click(screen.getByRole("button", { name: "Retry loading" }));
		await rows();
	});
});

/** Opens the record and returns it with its values by label. */
async function expand(item: AuditItem) {
	const user = userEvent.setup();
	mockAudit([item]);
	const app = await open("?period=all");
	const [row] = await rows();
	await user.click(
		within(row).getByRole("button", { name: /^Show details, / }),
	);
	return { ...app, user, row, fields: () => valuesOf(row) };
}

const valuesOf = (row: HTMLElement) =>
	Object.fromEntries(
		[...row.querySelectorAll("dt")].map((dt) => [
			dt.textContent,
			dt.nextElementSibling?.textContent,
		]),
	);

const buttons = (row: HTMLElement) =>
	within(row)
		.queryAllByRole("button", { name: /^All records/ })
		.map((b) => b.textContent);

describe("expanded record", () => {
	const job = (found: boolean) =>
		server.use(
			http.get("/api/v1/jobs/job-1", () =>
				found
					? HttpResponse.json({ id: "job-1" })
					: apiError(404, "not_found", "job not found"),
			),
		);

	it("opens in place from the keyboard and each record on its own", async () => {
		const user = userEvent.setup();
		mockAudit([policyChange, roleChange]);
		await open();
		const [policy, role] = await rows();
		const button = within(policy).getByRole("button", {
			name: "Show details, 14:32",
		});

		expect(button).toHaveAttribute("aria-expanded", "false");
		button.focus();
		await user.keyboard("{Enter}");
		expect(button).toHaveAttribute("aria-expanded", "true");
		expect(button).toHaveFocus();
		expect(valuesOf(policy)).toEqual({
			"Exact time": "Dec 28, 2026, 14:32:08",
			Record: "18,203",
		});
		expect(within(policy).queryByRole("table")).toBeNull();

		await user.click(
			within(role).getByRole("button", { name: "Show details, 22:40" }),
		);
		expect(button).toHaveAttribute("aria-expanded", "true");

		button.focus();
		await user.keyboard(" ");
		expect(button).toHaveAttribute("aria-expanded", "false");
		expect(button).toHaveFocus();
		expect(valuesOf(policy)).toEqual({});
		expect(valuesOf(role)).not.toEqual({});
	});

	it("S9a: says what a restore took and where to", async () => {
		job(true);
		const { row, fields } = await expand(restore);

		expect(fields()).toEqual({
			"Exact time": "Dec 28, 2026, 14:05:00",
			Record: "18,202",
			From: "web-01, snapshot Dec 28, 02:00",
			To: "web-02, /restore/web-01",
			Paths: "/etc/nginx/var/www/shop/var/lib/shop/etc/cron.d/root",
			Address: "10.0.4.31",
		});
		expect(
			await within(row).findByRole("link", { name: "Open job" }),
		).toHaveAttribute("href", "/jobs/job-1");
	});

	it("names ten paths and counts the rest, and drops the button of a deleted job", async () => {
		job(false);
		const paths = Array.from({ length: 10 }, (_, i) => `/srv/${i}`);
		const { row, fields } = await expand({
			...restore,
			details: { ...restore.details, paths: { items: paths, total: 12 } },
		});

		expect(fields().Paths).toBe(`${paths.join("")}and 2 more`);
		await new Promise((resolve) => setTimeout(resolve, 100));
		expect(within(row).queryByRole("link", { name: "Open job" })).toBeNull();
	});

	it("says so when the paths of a restore were not read", async () => {
		job(true);
		const { fields } = await expand({
			...restore,
			details: { ...restore.details, paths: "unreadable" },
		});
		expect(fields().Paths).toBe("Not recorded");
	});

	it("S9b: says which right a refused token lacks", async () => {
		const { row, fields } = await expand(refusedDelete);

		expect(fields()).toEqual({
			"Exact time": "Dec 28, 2026, 13:48:00",
			Record: "18,201",
			Snapshot: "web-01, Dec 27, 02:00",
			Why: "Needs snapshots:delete. The token doesn't have it.",
			Token: "ci-deploy, owned by dmytro",
			Address: "10.0.7.2",
		});
		expect(within(row).queryByRole("link", { name: /^Open/ })).toBeNull();
	});

	it("S9c: shows a secret change without either value", async () => {
		const { row, fields } = await expand(
			record(1, {
				action: "channel.update",
				object: { kind: "channel", id: "c-1", name: "ops-slack", exists: true },
				address: "10.0.4.12",
				changes: [
					{ field: "name", was: "ops", now: "ops-slack" },
					{ field: "settings.url", secret: true },
					{ field: "future", was: 1, now: 2, unit: "new" },
				],
			}),
		);

		const cells = within(row)
			.getAllByRole("row")
			.map((tr) =>
				[...tr.children].map((td) =>
					td.textContent?.replace(/^(Was|Now): /, ""),
				),
			);
		expect(cells).toEqual([
			["What changed", "Was", "Now"],
			["Name", "ops", "ops-slack"],
			["Webhook URL", "Not recorded", "Changed"],
			["future", "", "Changed"],
		]);
		expect(fields().Address).toBe("10.0.4.12");
	});

	it("S9d: says what to check when the outcome is unknown", async () => {
		const { row, fields } = await expand(
			record(1, {
				action: "snapshot.delete",
				object: host("db-01"),
				outcome: "unknown",
				code: "interrupted",
				details: { snapshot: "s", snapshot_at: at(20, "02:00") },
			}),
		);

		expect(fields().Snapshot).toBe("db-01, Dec 20, 02:00");
		expect(fields().Why).toBe(
			"The server restarted before the result was recorded. Check whether the snapshot is still there.",
		);
		expect(
			within(row).getByRole("link", { name: "Open snapshots of db-01" }),
		).toHaveAttribute("href", "/hosts/h-db-01?tab=snapshots");
	});

	it("S10: shows an acknowledged gap without its digests", async () => {
		const ids = { items: ["ab".repeat(32)], total: 1, codes: true };
		const { row, fields } = await expand(
			record(18210, {
				at: at(28, "15:18:00"),
				action: "audit.acknowledge_gap",
				actor: { kind: "user", id: "u-o", name: "olena.k", exists: true },
				address: null,
				object: null,
				details: {
					kind: "missing",
					problem: "cd".repeat(32),
					reason: "Restored the database after a disk failure.",
					from: 17951,
					to: 18204,
					count: 254,
					points: ids,
					breaks: ids,
					unsealed: ids,
					logs: ids,
				},
			}),
		);

		expect(row).toHaveTextContent("254 records are missing");
		expect(row).toHaveTextContent(
			"Acknowledged by olena.k today at 15:18. Restored the database after a disk failure.",
		);
		expect(fields()).toEqual({
			"Exact time": "Dec 28, 2026, 15:18:00",
			Record: "18,210",
			Records: "254",
			"From record": "17,951",
			"To record": "18,204",
		});
		expect(row.textContent).not.toMatch(/abab|cdcd/);
	});

	it("shows what a fold and a later version recorded", async () => {
		const addresses = Array.from({ length: 10 }, (_, i) => `10.0.0.${i}`);
		const { row, fields } = await expand(
			record(1, {
				action: "auth.step_up",
				object: null,
				outcome: "failed",
				details: {
					addresses: { items: addresses, total: 12 },
					session_ended: true,
					hidden_only: true,
					new_fact: "kept",
					in_place: false,
					expires_at: at(28, "21:10"),
				},
				changes: [{ field: "expires_at", now: at(29, "09:00") }],
			}),
		);

		expect(fields().Addresses).toBe(`${addresses.join("")}and 2 more`);
		expect(fields()["Session ended"]).toBe("yes");
		expect(fields()["Only hidden versions"]).toBe("yes");
		expect(fields().new_fact).toBe("kept");
		expect(fields()).not.toHaveProperty("In place");
		expect(fields().Expires).toBe("Dec 28, 2026, 21:10:00");
		expect(row).toHaveTextContent("Dec 29, 2026, 09:00:00");
	});

	it("narrows to the actor or the object from the first page", async () => {
		const items = [policyChange];
		const asked = mockAudit(items, { total: 120 });
		const user = userEvent.setup();
		const { router } = await open("?page=2&period=all");
		const press = async (name: string) => {
			const [row] = await rows();
			const show = within(row).getByRole("button", { name: /details/ });
			if (show.getAttribute("aria-expanded") === "false")
				await user.click(show);
			await user.click(within(row).getByRole("button", { name }));
		};

		await press("All records by marta");
		await waitFor(() =>
			expect(router.state.location.search).toEqual({
				actor: "u-marta",
				period: "all",
			}),
		);
		expect(screen.getByRole("heading", { level: 1 })).toHaveFocus();

		await press("All records about db-nightly");
		await waitFor(() => expect(asked.at(-1)?.get("object_id")).toBe("p-1"));
		expect(router.state.location.search).toMatchObject({
			object: "policy:p-1",
		});
		expect(screen.getByRole("heading", { level: 1 })).toHaveFocus();

		await user.click(screen.getByRole("button", { name: "About db-nightly" }));
		await waitFor(() =>
			expect(router.state.location.search).not.toHaveProperty("object"),
		);
	});

	it("offers no filter the record can't answer", async () => {
		const { row } = await expand(
			record(1, { actor: { kind: "system", exists: false }, object: null }),
		);
		expect(buttons(row)).toEqual([]);
	});

	it("still filters by somebody who was deleted later", async () => {
		const { row } = await expand(download);
		expect(buttons(row)).toEqual([
			"All records by petro",
			"All records about files-02",
		]);
	});
});

describe("an opened acknowledgement", () => {
	it("says its reason once", async () => {
		const reason = "Restored the database after a disk failure";
		const { row } = await expand(
			record(5, {
				action: "audit.acknowledge_gap",
				object: null,
				details: { kind: "missing", reason, from: 17951, to: 18204 },
			}),
		);
		expect(row.textContent?.split(reason)).toHaveLength(2);
	});
});

describe("audit access", () => {
	it.each(["operator", "demo", "viewer"] as const)(
		"gives %s no tab and asks for no record",
		async (role) => {
			useSignedIn({ role });
			const asked = mockAudit([refusedDelete]);
			await open();

			expect(
				await screen.findByText(
					"Your role does not include the audit:read scope.",
				),
			).toBeInTheDocument();
			expect(screen.queryByRole("tab", { name: "Audit log" })).toBeNull();
			expect(asked).toEqual([]);
		},
	);

	it("gives an administrator the tab", async () => {
		mockAudit([]);
		await open();
		expect(
			await screen.findByRole("tab", { name: "Audit log" }),
		).toHaveAttribute("aria-selected", "true");
	});
});

const line = () => document.querySelector("[data-integrity]") as HTMLElement;
const LINE_ICONS = ".lucide-shield-check";

/** The page with this result of the check; the records are beside the point. */
async function checked(
	over: Partial<AuditIntegrity>,
	items: AuditItem[] = [policyChange],
) {
	mockAudit(items);
	const answer = mockIntegrity(integrity(over));
	const app = await open();
	await waitFor(() => expect(line()?.textContent).toBeTruthy());
	return { ...app, answer };
}

const stores = (...over: Parameters<typeof auditStore>[1][]) =>
	over.map((o, i) => auditStore(i === 0 ? "s3-main" : "nas-folder", o));

describe("integrity line", () => {
	const unconfirmed = (
		reason: string,
		store: Parameters<typeof auditStore>[1] = {},
		over: Partial<AuditIntegrity> = {},
	): Partial<AuditIntegrity> => ({
		outcome: "unconfirmed",
		reasons: [reason],
		stores: stores({ state: reason, ...store }, {}),
		...over,
	});
	const changed = (change: string, more = {}) =>
		unconfirmed("store_changed", { change, ...more });
	const since = at(26, "09:00");

	it.each<[string, Partial<AuditIntegrity>, string]>([
		[
			"ok",
			{},
			"Records match the anchors in 2 repositories. Checked today, 03:00.",
		],
		[
			"ok in part",
			{ stores: stores({}, { state: "unreachable" }) },
			"Records match the anchors in 1 of 2 repositories. Checked today, 03:00.",
		],
		[
			"ok with a repository no longer used",
			{ stores: stores({}, { state: "not_used" }) },
			"Records match the anchors in 1 repository. Checked today, 03:00.",
		],
		[
			"acknowledged",
			{
				outcome: "acknowledged",
				acknowledged: [
					{
						problem: "p-1",
						kind: "missing",
						from: 1,
						to: 2,
						at: since,
						reason: "Restored",
					},
				],
			},
			"Records match the anchors, except 1 acknowledged gap. Checked today, 03:00.",
		],
		[
			"not_checked",
			{ outcome: "not_checked", checked_at: null, next_at: at(29, "03:00") },
			"Not checked yet. The first check runs Dec 29, 03:00.",
		],
		[
			"not_checked without a time",
			{ outcome: "not_checked", checked_at: null, next_at: null },
			"Not checked yet. The first check runs shortly.",
		],
		[
			"no_repository",
			{ outcome: "unconfirmed", reasons: ["no_repository"], stores: [] },
			"Not confirmed: no repository is connected.",
		],
		[
			"no_anchors",
			unconfirmed("no_anchors"),
			"Not confirmed: no anchor has been written yet.",
		],
		[
			"unreachable",
			unconfirmed("unreachable", { since }),
			"Not confirmed: s3-main could not be read since Dec 26, 09:00.",
		],
		[
			"partial",
			unconfirmed("partial"),
			"Not confirmed: s3-main did not return every anchor.",
		],
		[
			"crowded",
			unconfirmed("crowded"),
			"Not confirmed: s3-main holds too many objects under locks/.",
		],
		[
			"behind",
			unconfirmed("behind", { anchor_record: 18190 }),
			"Not confirmed: the last anchor is from today, 14:00, 13 newer records have none.",
		],
		[
			"behind with no write",
			unconfirmed("behind", { since, detail: "access denied" }),
			"Not confirmed: no anchor could be written to s3-main since Dec 26, 09:00.",
		],
		[
			"newer_version",
			unconfirmed("newer_version"),
			"Not confirmed: the anchors were made by a newer Lodestore.",
		],
		[
			"moved",
			changed("moved", { old_address: "s3://a", address: "s3://b" }),
			"Not confirmed: s3-main moved to another address.",
		],
		[
			"moved with the address unchanged",
			changed("moved", { old_address: "s3://a", address: "s3://a" }),
			"Not confirmed: the settings of s3-main changed.",
		],
		[
			"key",
			changed("key"),
			"Not confirmed: s3-main has another key or other contents than before.",
		],
		[
			"contents",
			changed("contents"),
			"Not confirmed: s3-main has another key or other contents than before.",
		],
		[
			"unknown",
			changed("unknown"),
			"Not confirmed: s3-main was added outside Lodestore.",
		],
		[
			"missing",
			changed("missing"),
			"Not confirmed: s3-main is no longer connected.",
		],
		[
			"lost",
			changed("lost"),
			"Not confirmed: the server lost its list of repositories.",
		],
		[
			"a change nobody knows",
			changed("renamed"),
			"Not confirmed: s3-main is not the one the log knows.",
		],
		[
			"check_stalled",
			unconfirmed("check_stalled"),
			"Not confirmed: the last check finished today, 03:00.",
		],
		[
			"check_stalled with no check",
			unconfirmed("check_stalled", {}, { checked_at: null }),
			"Not confirmed: no check has finished since the server started.",
		],
		[
			"check_failed",
			unconfirmed("check_failed"),
			"Not confirmed: the last check could not finish.",
		],
		["a reason nobody knows", unconfirmed("frozen"), "Not confirmed"],
		[
			"an outcome nobody knows",
			{ outcome: "splendid" as AuditIntegrity["outcome"] },
			"Not confirmed",
		],
	])("words %s", async (_, over, words) => {
		// The newest record is where the log ends.
		await checked(over);
		await waitFor(() =>
			expect(within(line()).getByRole("status")).toHaveTextContent(words),
		);
		expect(within(line()).getByRole("status").textContent).toBe(words);
		// Success only for a log that is confirmed.
		const success =
			over.outcome === undefined || over.outcome === "acknowledged";
		expect(line().querySelector(LINE_ICONS) !== null).toBe(success);
		expect(line().querySelector(".text-success") !== null).toBe(success);
	});

	it("says that the result did not load, and asks again", async () => {
		const user = userEvent.setup();
		mockAudit([policyChange]);
		let broken = true;
		server.use(
			http.get("/api/v1/audit/integrity", () =>
				broken
					? apiError(500, "internal", "boom")
					: HttpResponse.json(integrity()),
			),
		);
		await open();

		expect(
			await screen.findByText("Could not load the check result."),
		).toBeInTheDocument();
		expect(line().querySelector(".text-success")).toBeNull();
		// The records have their own request.
		expect((await rows()).length).toBe(1);

		broken = false;
		await user.click(
			within(line()).getByRole("button", { name: "Retry loading" }),
		);
		expect(
			await screen.findByText(/Records match the anchors in 2/),
		).toBeInTheDocument();
	});
});

const gap = (over: Partial<AuditIntegrity> = {}): Partial<AuditIntegrity> => ({
	outcome: "mismatch",
	problems: [problem()],
	...over,
});
const alert = () => within(line()).getByRole("alert");

describe("mismatch", () => {
	const ackButton = () =>
		screen.queryByRole("button", { name: "Acknowledge gap" });

	it("words the approved frame", async () => {
		await checked(gap(), [record(17950)]);

		await waitFor(() =>
			expect(alert()).toHaveTextContent("This log ends at 17,950."),
		);
		expect(alert()).toHaveTextContent("254 records are missing");
		expect(alert()).toHaveTextContent(
			"The anchor written to s3-main today at 14:00 covers 18,204 records.",
		);
		expect(alert()).toHaveTextContent(
			"If you restored the server database from a backup, this is expected. If not, someone with access to the database removed records. New actions are still recorded.",
		);
		expect(ackButton()).toBeInTheDocument();
		expect(line().querySelector(".lucide-shield-alert")).not.toBeNull();
		expect(line().querySelector(".text-success")).toBeNull();
	});

	it("does not say the log ends where it goes on", async () => {
		await checked(gap(), [record(18300)]);
		await rows();
		await waitFor(() => expect(alert()).toHaveTextContent("covers 18,204"));
		expect(alert()).not.toHaveTextContent("This log ends at");
	});

	it.each<[string, Parameters<typeof problem>[0], string, string]>([
		[
			"one changed record",
			{ kind: "changed", from: 17960, to: 17960 },
			"Record 17,960 was changed",
			"The anchor of record 18,204 in s3-main shows it.",
		],
		[
			"a run of changed records",
			{ kind: "changed", from: 17960, to: 17964 },
			"Records 17,960 to 17,964 were changed",
			"The anchor of record 18,204 in s3-main shows it.",
		],
		[
			"another log",
			{ kind: "other_log", from: 1, to: 900 },
			"Another log was here before",
			"s3-main holds anchors of an earlier log, up to record 900. If you installed this server again or two servers share the bucket, this is expected. If not, someone replaced the database.",
		],
		[
			"a missing anchor",
			{ kind: "anchor_gone", from: 512, to: 512 },
			"An anchor is missing",
			"The anchor for record 512 is gone from s3-main.",
		],
		[
			"one edited row",
			{ kind: "columns", records: [7], count: 1 },
			"The list doesn't match the records",
			"Record 7 is shown differently from what was recorded, or lost its seal.",
		],
		[
			"two edited rows",
			{ kind: "columns", records: [7, 9], count: 2 },
			"The list doesn't match the records",
			"Records 7 and 9 are shown differently from what was recorded, or lost their seal.",
		],
		[
			"many edited rows",
			{ kind: "columns", records: [7, 9, 11], count: 40 },
			"The list doesn't match the records",
			"Records 7, 9 and 38 more are shown differently from what was recorded, or lost their seal.",
		],
		[
			"a second server",
			{ kind: "anchor_gone", from: 512, other_server: true },
			"An anchor is missing",
			"Another copy of this server writes to this bucket.",
		],
		[
			"a kind nobody knows",
			{ kind: "swapped" },
			"The log does not match its anchors",
			"",
		],
	])("words %s", async (_, over, title, body) => {
		await checked(gap({ problems: [problem(over)] }));
		expect(alert()).toHaveTextContent(title);
		if (body) expect(alert()).toHaveTextContent(body);
		expect(alert()).not.toHaveTextContent("restored the server database");
		expect(ackButton()).toBeInTheDocument();
	});

	it("lists several problems", async () => {
		await checked(
			gap({
				problems: [
					problem(),
					problem({ id: "p-2", kind: "changed", from: 3, to: 3 }),
				],
			}),
		);
		expect(alert()).toHaveTextContent("2 problems found");
		expect(
			within(alert())
				.getAllByRole("listitem")
				.map((li) => li.querySelector("p")?.textContent),
		).toEqual(["254 records are missing", "Record 3 was changed"]);
	});

	it.each([
		["with problems", [problem()], "254 records are missing"],
		["without any", [], "The log does not match its anchors"],
	])("has no button for too many breaks, %s", async (_, problems, title) => {
		await checked(gap({ problems, overflow: true }));
		expect(alert()).toHaveTextContent(title);
		expect(alert()).toHaveTextContent(
			"More than 100,000 breaks were found. They can't be acknowledged, so nothing is deleted from the audit log.",
		);
		expect(ackButton()).toBeNull();
	});
});

describe("acknowledge a gap", () => {
	const dialog = () =>
		screen.findByRole("dialog", { name: "Acknowledge the gap?" });
	const confirm = (box: HTMLElement) =>
		within(box).getByRole("button", { name: "Acknowledge gap" });
	const done = integrity({
		outcome: "acknowledged",
		acknowledged: [
			{
				problem: "p-1",
				kind: "missing",
				from: 17951,
				to: 18204,
				at: at(28, "15:18"),
				reason: "Restored",
			},
		],
	});

	async function start(
		reply: (body: unknown, sent: unknown[]) => Response,
		over: Partial<AuditIntegrity> = {},
	) {
		const user = userEvent.setup();
		const sent: unknown[] = [];
		const app = await checked(gap(over), [record(17950)]);
		server.use(
			http.post("/api/v1/audit/integrity/acknowledge", async ({ request }) => {
				sent.push(await request.json());
				return reply(sent.at(-1), sent);
			}),
			http.post(
				"/api/v1/auth/step-up",
				() => new HttpResponse(null, { status: 204 }),
			),
		);
		await user.click(screen.getByRole("button", { name: "Acknowledge gap" }));
		return { user, sent, box: await dialog(), ...app };
	}

	it("needs a reason, asks for an old password and leaves the gap with a name", async () => {
		const { user, sent, box, answer } = await start((_, all) => {
			if (all.length === 1)
				return apiError(403, "step_up_required", "password required");
			answer.now = done;
			return HttpResponse.json(done);
		});
		expect(box).toHaveTextContent(
			"The alert closes. The gap stays visible in the log for good, with your name.",
		);
		expect(box).toHaveTextContent(
			"Records 17,951 to 18,204, Dec 27, 21:10 to Dec 28, 14:00, can't be recovered here",
		);
		expect(box).toHaveTextContent(
			"If you send the log to another system, compare it with that copy first",
		);
		const reason = within(box).getByRole("textbox", { name: "Reason" });
		expect(reason).toHaveAttribute("maxLength", "500");

		await user.click(confirm(box));
		expect(within(box).getByText("Enter a reason.")).toBeInTheDocument();
		expect(sent).toEqual([]);

		await user.type(reason, "Restored");
		await user.click(confirm(box));
		const password = await screen.findByRole("dialog", {
			name: "Confirm your password",
		});
		await user.type(within(password).getByLabelText("Password"), "secret");
		await user.click(within(password).getByRole("button", { name: "Confirm" }));

		await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
		expect(sent).toEqual([
			{ problems: ["p-1"], reason: "Restored" },
			{ problems: ["p-1"], reason: "Restored" },
		]);
		expect(line()).toHaveTextContent("except 1 acknowledged gap");
		await waitFor(() => expect(line()).toHaveFocus());
	});

	it("gives the focus back to the button on Cancel", async () => {
		const { user, box } = await start(() => HttpResponse.json(done));
		await user.click(within(box).getByRole("button", { name: "Cancel" }));
		await waitFor(() =>
			expect(
				screen.getByRole("button", { name: "Acknowledge gap" }),
			).toHaveFocus(),
		);
	});

	it("shows the new gap after a 409 and keeps the reason", async () => {
		const later = gap({
			problems: [problem({ id: "p-2", to: 18300, count: 350 })],
		});
		const { user, box, sent, answer } = await start(() => {
			answer.now = integrity(later);
			return apiError(409, "integrity_changed", "the log changed");
		});
		await user.type(within(box).getByRole("textbox"), "Restored");
		await user.click(confirm(box));

		await within(box).findByText(
			"The log changed since the last check. Look at the gap again.",
		);
		await waitFor(() =>
			expect(box).toHaveTextContent("Records 17,951 to 18,300"),
		);
		expect(within(box).getByRole("textbox")).toHaveValue("Restored");
		// Nothing is acknowledged without another press.
		expect(sent).toHaveLength(1);
		await user.click(confirm(box));
		await waitFor(() => expect(sent).toHaveLength(2));
		expect(sent[1]).toEqual({ problems: ["p-2"], reason: "Restored" });
	});

	it("closes when the check finds nothing wrong anymore", async () => {
		const { user, box, answer } = await start(() => {
			answer.now = integrity();
			return apiError(409, "integrity_changed", "the log changed");
		});
		await user.type(within(box).getByRole("textbox"), "Restored");
		await user.click(confirm(box));
		await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
		await waitFor(() => expect(line()).toHaveFocus());
	});

	it("names every gap, sends what is shown, and does not reopen for the rest", async () => {
		const rest = integrity(
			gap({
				problems: [problem({ id: "p-3", kind: "changed", from: 5, to: 5 })],
			}),
		);
		const { user, box, sent, answer } = await start(
			() => {
				answer.now = rest;
				return HttpResponse.json(rest);
			},
			{
				more: true,
				problems: [
					problem(),
					problem({ id: "p-2", kind: "anchor_gone", from: 512, to: 512 }),
				],
			},
		);
		expect(box).toHaveTextContent("Records 17,951 to 18,204");
		expect(box).toHaveTextContent("The anchor for record 512 is gone");
		await user.type(within(box).getByRole("textbox"), "Both");
		await user.click(confirm(box));

		await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
		expect(sent).toEqual([{ problems: ["p-1", "p-2"], reason: "Both" }]);
		await waitFor(() =>
			expect(alert()).toHaveTextContent("Record 5 was changed"),
		);
		expect(screen.queryByRole("dialog")).toBeNull();
	});

	it.each([
		[
			"a server with no key",
			() =>
				apiError(
					409,
					"repository_required",
					"Connect a repository first: the period is sealed with its key.",
				),
			"Connect a repository first",
		],
		[
			"a refusal of the log",
			() => auditRefusal("audit.acknowledge_gap"),
			"Gap not acknowledged",
		],
		[
			"a server error",
			() => apiError(500, "internal", "Boom."),
			"Couldn't acknowledge the gap. Boom. Try again.",
		],
	])("shows %s with the reason in place", async (_, reply, words) => {
		const { user, box } = await start(reply);
		await user.type(within(box).getByRole("textbox"), "Restored");
		await user.click(confirm(box));
		await within(box).findByText(words, { exact: false });
		expect(within(box).getByRole("textbox")).toHaveValue("Restored");
	});
});
