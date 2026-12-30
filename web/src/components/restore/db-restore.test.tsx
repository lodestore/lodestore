import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { HttpResponse, http } from "msw";
import { describe, expect, it } from "vitest";
import type {
	DbRestoreBody,
	DbRestoreTargets,
	DbSnapshotFacts,
	DbTargetServer,
} from "@/api/gen/model";
import {
	apiError,
	auditRefusal,
	NOT_RECORDED,
	renderApp,
	useSignedIn,
} from "@/test/app";
import {
	DB_HOST,
	DB_SNAP,
	dbSnapshot,
	dbTarget,
	dbTargets,
	mariadbFacts,
	mockDb,
	mysqlFacts,
	pgFacts,
} from "@/test/db";
import { server } from "@/test/server";

Element.prototype.hasPointerCapture ??= () => false;
Element.prototype.setPointerCapture ??= () => {};
Element.prototype.releasePointerCapture ??= () => {};

const PAGE = `/restore?host=${DB_HOST}&snapshot=${DB_SNAP}`;

const mysqlTarget = (over: Partial<DbTargetServer> = {}) =>
	dbTarget({
		engine: "mysql",
		hostname: "shop-db",
		port: 3306,
		version: "8.4.3",
		databases: ["shop"],
		replace_database: { name: "shop" },
		...over,
	});

const mysqlTargets = (targets: DbTargetServer[] = [mysqlTarget()]) =>
	dbTargets(targets, {
		engine: "mysql",
		source: {
			database: "shop",
			host_id: DB_HOST,
			hostname: "shop-db",
			server_id: "srv-1",
		},
	});

async function open(
	options: {
		type?: "postgres" | "mysql";
		facts?: DbSnapshotFacts;
		targets?: DbRestoreTargets | number;
		verified?: boolean;
		post?: (body: DbRestoreBody) => Response | undefined;
		stepUp?: boolean;
		role?: "admin" | "operator";
	} = {},
) {
	const type = options.type ?? "postgres";
	mockDb(
		dbSnapshot(DB_SNAP, {
			source_type: type,
			verified_by: options.verified === false ? null : "server",
		}),
		options.facts ?? (type === "postgres" ? pgFacts() : mysqlFacts()),
	);
	const posts: DbRestoreBody[] = [];
	let steppedUp = false;
	const targets = options.targets ?? dbTargets();
	server.use(
		http.post("/api/v1/auth/step-up", () => {
			steppedUp = true;
			return new HttpResponse(null, { status: 204 });
		}),
		http.get("/api/v1/restore/snapshots/:id/database/targets", () =>
			typeof targets === "number"
				? apiError(targets, "unavailable", "down")
				: HttpResponse.json(targets),
		),
		http.post("/api/v1/restores/database", async ({ request }) => {
			const body = (await request.json()) as DbRestoreBody;
			if (options.stepUp && !steppedUp) {
				return apiError(403, "step_up_required", "password required");
			}
			posts.push(body);
			return (
				options.post?.(body) ??
				HttpResponse.json({ job_id: "job-1" }, { status: 201 })
			);
		}),
		http.get("/api/v1/jobs/:id", () =>
			apiError(404, "not_found", "no such job"),
		),
	);
	useSignedIn({ role: options.role });
	const app = renderApp(PAGE);
	const user = userEvent.setup();
	await user.click(
		await screen.findByRole("button", { name: "Restore database" }),
	);
	const dialog = await screen.findByRole("dialog");
	return { posts, app, user, dialog };
}

const radio = (dialog: HTMLElement, name: RegExp | string) =>
	within(dialog).getByRole("radio", { name });

const steps = (dialog: HTMLElement) =>
	within(within(dialog).getByRole("list")).getAllByRole("listitem");

describe("Database restore dialog", { timeout: 30_000 }, () => {
	it("restores a PostgreSQL snapshot into a new database", async () => {
		const { posts, app, user, dialog } = await open({
			targets: dbTargets([
				dbTarget(),
				dbTarget({
					compatible: false,
					reason: "older_than_dump",
					is_source: false,
					hostname: "db-legacy",
					version: "15.2",
					server_id: "srv-2",
					host_id: "host-legacy",
				}),
				dbTarget({
					is_source: false,
					hostname: "db-02",
					version: "17.2",
					server_id: "srv-3",
					host_id: "host-db-02",
					databases: [],
				}),
			]),
		});
		const view = within(dialog);

		expect(
			await view.findByRole("heading", { name: "Restore database orders" }),
		).toBeVisible();
		expect(view.getByText(/db-01 · snapshot dddddddd/)).toBeVisible();
		expect(radio(dialog, /db-01 · port 5432/)).toBeChecked();
		expect(
			view.getByText("PostgreSQL 16.4 · where the snapshot is from"),
		).toBeVisible();
		const legacy = radio(dialog, /db-legacy/);
		expect(legacy).toBeDisabled();
		expect(
			view.getByText("PostgreSQL 15.2 — older than the dump's server"),
		).toBeVisible();
		expect(view.getByLabelText("Name")).toHaveValue(
			"orders_restored_2026_12_01",
		);
		expect(steps(dialog)).toHaveLength(3);
		expect(view.queryByText(/Runs SQL from a dump made on/)).toBeNull();

		await user.click(radio(dialog, /db-02/));
		expect(
			view.getByText(
				"Runs SQL from a dump made on db-01 as a database superuser on db-02",
			),
		).toBeVisible();
		expect(steps(dialog)).toHaveLength(4);

		await user.click(view.getByRole("button", { name: "Restore" }));
		await waitFor(() =>
			expect(posts).toEqual([
				{
					snapshot_id: DB_SNAP,
					target_host_id: "host-db-02",
					server_id: "srv-3",
					mode: "new",
					name: "orders_restored_2026_12_01",
				},
			]),
		);
		await waitFor(() =>
			expect(app.router.state.location.pathname).toBe("/jobs/job-1"),
		);
	});

	it("validates the name: empty, too long, taken", async () => {
		const { user, dialog } = await open();
		const view = within(dialog);
		const name = await view.findByLabelText("Name");
		const restore = view.getByRole("button", { name: "Restore" });

		await user.clear(name);
		expect(view.getByText("Enter a name for the new database.")).toBeVisible();
		expect(restore).toBeDisabled();

		await user.type(name, "x".repeat(64));
		expect(view.getByText("Use at most 63 bytes.")).toBeVisible();
		expect(restore).toBeDisabled();

		await user.clear(name);
		await user.type(name, "billing");
		expect(view.getByText("billing already exists on db-01")).toBeVisible();
		expect(restore).toBeDisabled();

		await user.clear(name);
		await user.type(name, "orders_copy");
		expect(restore).toBeEnabled();
	});

	it("remembers a name the server found taken", async () => {
		const { user, dialog, posts } = await open({
			post: () => apiError(409, "db_exists", "exists"),
		});
		const view = within(dialog);
		await view.findByLabelText("Name");
		await user.click(view.getByRole("button", { name: "Restore" }));
		expect(
			await view.findByText(
				"orders_restored_2026_12_01 already exists on db-01",
			),
		).toBeVisible();
		expect(posts).toHaveLength(1);
		expect(view.getByRole("button", { name: "Restore" })).toBeDisabled();
	});

	it("uses a Select when there are many servers", async () => {
		const many = Array.from({ length: 7 }, (_, i) =>
			dbTarget({
				is_source: i === 0,
				hostname: `db-${i}`,
				host_id: `h-${i}`,
				server_id: `s-${i}`,
			}),
		);
		const { dialog } = await open({ targets: dbTargets(many) });
		const view = within(dialog);
		expect(
			await view.findByRole("combobox", { name: "Server" }),
		).toHaveTextContent("db-0 · port 5432");
		expect(view.queryByRole("radio", { name: /db-1/ })).toBeNull();
	});

	it("says no server can take the dump and disables Restore", async () => {
		const { dialog } = await open({
			targets: dbTargets([
				dbTarget({
					compatible: false,
					reason: "unreachable",
					version: null,
					server_id: "",
				}),
			]),
		});
		const view = within(dialog);
		expect(
			await view.findAllByText("The agent can't sign in to this server"),
		).not.toHaveLength(0);
		expect(radio(dialog, /db-01/)).toBeDisabled();
		expect(view.getByText(/No server can take this dump\./)).toBeVisible();
		expect(view.getByRole("link", { name: "Restore by hand" })).toHaveAttribute(
			"href",
			"https://lodestore.dev/docs/guides/postgresql/#recovery-by-hand",
		);
		expect(view.getByRole("button", { name: "Restore" })).toBeDisabled();
	});

	it("offers Retry when the servers cannot be loaded", async () => {
		const { user, dialog } = await open({ targets: 500 });
		const view = within(dialog);
		expect(await view.findByRole("alert")).toHaveTextContent(
			"Couldn't load servers",
		);
		server.use(
			http.get("/api/v1/restore/snapshots/:id/database/targets", () =>
				HttpResponse.json(dbTargets()),
			),
		);
		await user.click(view.getByRole("button", { name: "Retry" }));
		expect(await view.findByLabelText("Name")).toBeVisible();
	});

	it("requires the unsigned confirmation for a new database", async () => {
		const { user, dialog, posts } = await open({ verified: false });
		const view = within(dialog);
		await view.findByLabelText("Name");
		const restore = view.getByRole("button", { name: "Restore" });
		expect(restore).toBeDisabled();
		expect(
			view.getByText("An unsigned snapshot cannot replace a database."),
		).toBeVisible();
		await user.click(
			view.getByRole("checkbox", {
				name: "Restore this unsigned snapshot as a new database",
			}),
		);
		await user.click(restore);
		await waitFor(() => expect(posts[0].accept_unverified).toBe(true));
	});

	describe("replace", () => {
		it("replaces a PostgreSQL database: steps, confirmation, step-up", async () => {
			const { posts, app, user, dialog } = await open({
				stepUp: true,
				targets: dbTargets([
					dbTarget(),
					dbTarget({
						is_source: false,
						hostname: "db-02",
						host_id: "host-db-02",
						server_id: "srv-3",
					}),
				]),
			});
			const view = within(dialog);
			await view.findByLabelText("Name");
			await user.click(radio(dialog, "Replace orders"));

			expect(view.queryByLabelText("Name")).toBeNull();
			expect(view.queryByRole("radio", { name: /db-02/ })).toBeNull();
			expect(radio(dialog, /db-01 · port 5432/)).toBeChecked();
			const list = steps(dialog);
			expect(list).toHaveLength(4);
			expect(list[2]).toHaveTextContent(
				/Closes sessions to orders and renames it to orders_before_restore_\d{4}_\d{2}_\d{2}\. It stays closed to connections/,
			);
			expect(
				within(list[2]).getByText("Closes sessions to orders"),
			).toHaveClass("font-semibold");
			expect(list[3]).toHaveTextContent(
				"Renames the temporary database to orders. Nothing is deleted",
			);
			expect(view.queryByText("The move is not one transaction")).toBeNull();

			const replace = view.getByRole("button", { name: "Replace orders" });
			expect(replace).toBeDisabled();
			await user.click(
				view.getByRole("checkbox", { name: "Replace orders on db-01" }),
			);
			expect(replace).toBeEnabled();
			await user.click(replace);

			const stepUp = await screen.findByLabelText("Password");
			await user.type(stepUp, "secret");
			await user.click(screen.getByRole("button", { name: "Confirm" }));
			await waitFor(() =>
				expect(posts).toEqual([
					{
						snapshot_id: DB_SNAP,
						target_host_id: DB_HOST,
						server_id: "srv-1",
						mode: "replace",
						expected_oid: 16384,
					},
				]),
			);
			await waitFor(() =>
				expect(app.router.state.location.pathname).toBe("/jobs/job-1"),
			);
		});

		it("replaces a MySQL schema and says the move is not one transaction", async () => {
			const { user, dialog } = await open({
				type: "mysql",
				targets: mysqlTargets(),
			});
			const view = within(dialog);
			await view.findByLabelText("Name");
			await user.click(radio(dialog, "Replace shop"));

			const list = steps(dialog);
			expect(list[0]).toHaveTextContent(/temporary schema/);
			expect(list[2]).toHaveTextContent(
				/Moves the tables of shop to shop_before_restore_\d{4}_\d{2}_\d{2} and the restored tables into shop/,
			);
			expect(list[3]).toHaveTextContent("Nothing is deleted");
			expect(view.getByText("The move is not one transaction")).toBeVisible();
			expect(view.getByText(/Stop writers first\./)).toBeVisible();
			expect(
				view.getByText(
					/Views, triggers, routines and events move one by one after the tables\. Events in shop_before_restore_\d{4}_\d{2}_\d{2} are turned off\./,
				),
			).toBeVisible();
		});

		it("tells that the database was replaced after the snapshot", async () => {
			const { dialog } = await open({
				targets: dbTargets([dbTarget({ replaced_since: true })]),
			});
			const view = within(dialog);
			expect(
				await view.findByText(
					"orders was replaced after this snapshot. Replace changes the current orders.",
				),
			).toBeVisible();
			expect(radio(dialog, /Replace orders/)).toBeEnabled();
		});

		it("sends no oid when it replaces a MySQL schema", async () => {
			const { posts, user, dialog } = await open({
				type: "mysql",
				stepUp: false,
				targets: mysqlTargets(),
			});
			const view = within(dialog);
			await view.findByLabelText("Name");
			await user.click(radio(dialog, "Replace shop"));
			await user.click(
				view.getByRole("checkbox", { name: "Replace shop on shop-db" }),
			);
			await user.click(view.getByRole("button", { name: "Replace shop" }));
			await waitFor(() =>
				expect(posts).toEqual([
					{
						snapshot_id: DB_SNAP,
						target_host_id: DB_HOST,
						server_id: "srv-1",
						mode: "replace",
					},
				]),
			);
		});

		it("asks to look at the targets again when the database changed", async () => {
			let loads = 0;
			const { user, dialog } = await open({
				post: () =>
					apiError(
						409,
						"db_target_changed",
						"The database orders on db-01 is not the database that was confirmed; look at the targets again.",
					),
			});
			server.use(
				http.get("/api/v1/restore/snapshots/:id/database/targets", () => {
					loads += 1;
					return HttpResponse.json(dbTargets());
				}),
			);
			const view = within(dialog);
			await view.findByLabelText("Name");
			await user.click(radio(dialog, "Replace orders"));
			await user.click(
				view.getByRole("checkbox", { name: "Replace orders on db-01" }),
			);
			await user.click(view.getByRole("button", { name: "Replace orders" }));
			const alert = await view.findByRole("alert");
			expect(alert).toHaveTextContent("The database orders on db-01 is not");
			expect(
				view.getByRole("button", { name: "Replace orders" }),
			).toBeDisabled();
			const before = loads;
			await user.click(within(alert).getByRole("button", { name: "Retry" }));
			await waitFor(() => expect(loads).toBeGreaterThan(before));
			await waitFor(() =>
				expect(
					view.getByRole("checkbox", { name: "Replace orders on db-01" }),
				).not.toBeChecked(),
			);
		});

		it("explains a host that does not allow replacing", async () => {
			const { dialog } = await open({
				targets: dbTargets([
					dbTarget({ replace_allowed: false, replace_reason: "disabled" }),
				]),
			});
			const view = within(dialog);
			const replace = await view.findByRole("radio", {
				name: /Replace orders/,
			});
			expect(replace).toBeDisabled();
			expect(
				view.getByText(/The agent on db-01 doesn't allow it\. Set/),
			).toBeVisible();
			expect(
				view.getByText("restore.allow_db_in_place: true", { selector: "code" }),
			).toBeVisible();
			expect(view.getByText("/etc/lodestore/agent.yaml.")).toBeVisible();
			expect(view.getByRole("link", { name: "How" })).toHaveAttribute(
				"href",
				"https://lodestore.dev/docs/guides/postgresql/#replace-a-live-database",
			);
			expect(view.getByRole("button", { name: "Restore" })).toBeEnabled();
		});

		it("links the MySQL guide from a host that does not allow replacing", async () => {
			const { dialog } = await open({
				type: "mysql",
				targets: mysqlTargets([
					mysqlTarget({ replace_allowed: false, replace_reason: "disabled" }),
				]),
			});
			expect(
				await within(dialog).findByRole("link", { name: "How" }),
			).toHaveAttribute(
				"href",
				"https://lodestore.dev/docs/guides/mysql/#replace-a-live-schema",
			);
		});

		it("explains a dropped database", async () => {
			const { dialog } = await open({
				targets: dbTargets([
					dbTarget({ replace_allowed: false, replace_reason: "missing" }),
				]),
			});
			expect(
				await within(dialog).findByText(
					"orders no longer exists on this server. Restore into a new database.",
				),
			).toBeVisible();
		});
	});

	describe("refusals", () => {
		it.each([
			["db_in_place_disabled", /Server says db_in_place_disabled/],
			["db_target_incompatible", /Server says db_target_incompatible/],
		])("shows the message of %s", async (code, message) => {
			const { user, dialog } = await open({
				post: () => apiError(400, code, `server says ${code}`),
			});
			const view = within(dialog);
			await view.findByLabelText("Name");
			await user.click(view.getByRole("button", { name: "Restore" }));
			expect(await view.findByRole("alert")).toHaveTextContent(message);
			expect(view.getByRole("alert")).not.toHaveTextContent("Try again");
		});

		it("offers Retry when the facts of the server are stale", async () => {
			const { user, dialog } = await open({
				post: () => apiError(409, "db_facts_stale", "facts are old"),
			});
			const view = within(dialog);
			await view.findByLabelText("Name");
			await user.click(view.getByRole("button", { name: "Restore" }));
			const alert = await view.findByRole("alert");
			expect(alert).toHaveTextContent("Facts are old");
			expect(
				within(alert).getByRole("button", { name: "Retry" }),
			).toBeVisible();
		});
	});

	it("shows a MariaDB snapshot with its own server line", async () => {
		const { dialog } = await open({
			type: "mysql",
			facts: mariadbFacts(),
			targets: mysqlTargets([
				mysqlTarget({ engine: "mariadb", version: "11.4.4" }),
			]),
		});
		expect(
			await within(dialog).findByText(
				"MariaDB 11.4.4 · where the snapshot is from",
			),
		).toBeVisible();
	});
});

describe("Database restore dialog for an operator", { timeout: 30_000 }, () => {
	it.each([true, false])(
		"restores into a new database and never replaces (signed: %s)",
		async (verified) => {
			const { posts, user, dialog } = await open({
				role: "operator",
				verified,
			});
			const view = within(dialog);
			const replace = await view.findByRole("radio", {
				name: "Replace orders",
			});
			expect(replace).toBeDisabled();
			expect(replace).toHaveAccessibleDescription(
				"Your role can't overwrite live data.",
			);
			expect(radio(dialog, "New database")).toBeChecked();

			if (!verified) {
				await user.click(view.getByRole("checkbox"));
			}
			await user.click(view.getByRole("button", { name: "Restore" }));
			await waitFor(() =>
				expect(posts).toStrictEqual([
					{
						snapshot_id: DB_SNAP,
						target_host_id: dbTarget().host_id,
						server_id: dbTarget().server_id,
						mode: "new",
						name: "orders_restored_2026_12_01",
						...(!verified && { accept_unverified: true }),
					},
				]),
			);
		},
	);
});

describe("Database restore: an audit refusal", { timeout: 30_000 }, () => {
	it("is shown once and keeps the typed name", async () => {
		const { user, dialog } = await open({
			post: () => auditRefusal("restore.start"),
		});
		const view = within(dialog);
		const name = await view.findByLabelText("Name");
		await user.clear(name);
		await user.type(name, "orders_copy");
		await user.click(view.getByRole("button", { name: "Restore" }));

		expect((await view.findByRole("alert")).textContent).toBe(
			`Restore not started${NOT_RECORDED}`,
		);
		expect(name).toHaveValue("orders_copy");
	});
});
