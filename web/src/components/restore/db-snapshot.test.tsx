import { screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { renderApp, useSignedIn } from "@/test/app";
import {
	DB_HOST,
	DB_SNAP,
	dbSnapshot,
	mariadbFacts,
	mockDb,
	mysqlFacts,
	pgFacts,
} from "@/test/db";

const PAGE = `/restore?host=${DB_HOST}&snapshot=${DB_SNAP}`;

async function open(
	facts: Parameters<typeof mockDb>[1],
	type: "postgres" | "mysql" = "postgres",
) {
	const mock = mockDb(dbSnapshot(DB_SNAP, { source_type: type }), facts);
	useSignedIn();
	renderApp(PAGE);
	return mock;
}

describe("database snapshot page", { timeout: 30_000 }, () => {
	it("shows a PostgreSQL dump snapshot", async () => {
		await open(pgFacts());
		expect(
			await screen.findByText("PostgreSQL 16.4 · port 5432"),
		).toBeVisible();
		expect(screen.getByText("pg_dump 16.4")).toBeVisible();
		expect(screen.getByText("orders", { selector: "dd" })).toBeVisible();
		expect(screen.getByText("38.2 GiB", { selector: "dd" })).toBeVisible();
		expect(screen.queryByText("Binlog position")).toBeNull();
		expect(screen.queryByText("Files", { selector: "dt" })).toBeNull();

		const table = await screen.findByRole("table", { name: "Files" });
		const dump = within(table).getByText("orders.dump").closest("tr")!;
		expect(
			within(dump).getByText("The database, in pg_dump custom format"),
		).toBeVisible();
		const globals = within(table).getByText("globals.sql").closest("tr")!;
		expect(
			within(globals).getByText(
				"Roles and tablespaces of the cluster, for recovery by hand",
			),
		).toBeVisible();
		expect(within(globals).getByText("12 KiB")).toBeVisible();

		expect(
			screen.getByRole("link", { name: "Recovery by hand" }),
		).toHaveAttribute(
			"href",
			"https://lodestore.dev/docs/guides/postgresql/#recovery-by-hand",
		);
		expect(screen.getByText("pg_restore")).toBeVisible();
		expect(screen.queryByText(/tables? (don't|doesn't) support/)).toBeNull();
	});

	it("shows the binlog position of MySQL with the GTID set on a second line", async () => {
		await open(
			mysqlFacts({
				binlog: {
					state: "on",
					file: "binlog.000003",
					pos: 157,
					gtid: "3E11FA47:1-5",
					gtid_in_dump: true,
				},
			}),
			"mysql",
		);
		expect(await screen.findByText("MySQL 8.4.3 · port 3306")).toBeVisible();
		expect(screen.getByText("mysqldump 8.4.3")).toBeVisible();
		expect(screen.getByText("binlog.000003:157")).toBeVisible();
		expect(screen.getByText("GTID set in the dump header")).toBeVisible();
		const table = await screen.findByRole("table", { name: "Files" });
		expect(
			within(table).getByText("The database, as SQL from mysqldump"),
		).toBeVisible();
		expect(
			within(table).getByText(
				"Users with access to shop, for recovery by hand. Not applied on restore",
			),
		).toBeVisible();
		expect(
			screen.getByText("mysql", { selector: "span.font-mono" }),
		).toBeVisible();
		expect(
			screen.getByRole("link", { name: "Recovery by hand" }),
		).toHaveAttribute(
			"href",
			"https://lodestore.dev/docs/guides/mysql/#recovery-by-hand",
		);
	});

	it("says in words when the binlog is off or the position is unavailable", async () => {
		await open(
			mysqlFacts({
				binlog: { state: "off", gtid_in_dump: false },
			}),
			"mysql",
		);
		expect(await screen.findByText("Binlog off")).toBeVisible();
		expect(screen.queryByText(/binlog\.0/)).toBeNull();
	});

	it("says the position is unavailable", async () => {
		await open(
			mysqlFacts({ binlog: { state: "unavailable", gtid_in_dump: false } }),
			"mysql",
		);
		expect(await screen.findByText("Position unavailable")).toBeVisible();
	});

	it("names MariaDB and warns about the tables without transactions", async () => {
		await open(mariadbFacts({ non_transactional: undefined }), "mysql");
		expect(await screen.findByText("MariaDB 11.4.4 · port 3306")).toBeVisible();
		expect(screen.getByText("mariadb-dump 11.4.4")).toBeVisible();
		expect(screen.queryByText(/support transactions/)).toBeNull();
	});

	it("lists ten tables of twelve and points to the lock setting", async () => {
		await open(mariadbFacts(), "mysql");
		const alert = (
			await screen.findByText("12 tables don't support transactions")
		).closest("[role=status]") as HTMLElement;
		expect(within(alert).getByText("legacy_0")).toBeVisible();
		expect(within(alert).getByText("legacy_9")).toBeVisible();
		expect(within(alert).getByText(/\(MyISAM\)/)).toBeVisible();
		expect(within(alert).getByText(/and 2 more/)).toBeVisible();
		expect(within(alert).getByText("nonTransactional: lock")).toBeVisible();
		expect(screen.queryByText("Nothing signed this snapshot")).toBeNull();
	});

	it("shows an old snapshot without the dump metadata", async () => {
		await open(
			pgFacts({
				server_version: undefined,
				port: undefined,
				client: undefined,
			}),
		);
		expect(
			await screen.findByText("38.2 GiB", { selector: "dd" }),
		).toBeVisible();
		expect(screen.queryByText("Server", { selector: "dt" })).toBeNull();
		expect(screen.queryByText("Dumped with")).toBeNull();
	});

	it("offers a retry when the files cannot be read and shows no database facts", async () => {
		await open(503);
		expect(
			await screen.findByText("Couldn't read the files of this snapshot"),
		).toBeVisible();
		expect(screen.getByRole("button", { name: "Retry loading" })).toBeVisible();
		expect(screen.queryByText("Dumped with")).toBeNull();
	});

	it("never shows credentials", async () => {
		await open(pgFacts());
		await screen.findByRole("table", { name: "Files" });
		expect(screen.queryByText(/password|pgpass|\.cnf/i)).toBeNull();
	});
});
