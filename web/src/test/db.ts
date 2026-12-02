import { HttpResponse, http } from "msw";
import type {
	DbRestoreTargets,
	DbSnapshotFacts,
	DbTargetServer,
	RestoreSnapshot,
} from "@/api/gen/model";
import { apiError } from "@/test/app";
import { CT_HOST, restoreHost } from "@/test/container";
import { server } from "@/test/server";

export const DB_HOST = CT_HOST;
export const DB_SNAP = "d".repeat(64);

const GIB = 1024 ** 3;
const KIB = 1024;

export const dbSnapshot = (
	id: string,
	over: Partial<RestoreSnapshot> = {},
): RestoreSnapshot => ({
	id,
	hostname: "db-01",
	host_key: DB_HOST,
	repository_id: "repo-1",
	time: Date.UTC(2026, 11, 1, 1, 0),
	incomplete: false,
	paths: [],
	policy_name: "postgres-nightly",
	policy_deleted: false,
	unreliable: false,
	received_at: Date.UTC(2026, 11, 1, 1, 1),
	verified_by: "server",
	source_type: "postgres",
	source_label: "orders · PostgreSQL 16",
	tags: [],
	warnings_total: 0,
	errors_total: 0,
	stats: {
		bytes_total: 38 * GIB,
		bytes_added: 1024,
		bytes_read: 38 * GIB,
		dirs: 0,
		files_new: 2,
		files_changed: 0,
		files_unchanged: 0,
	},
	...over,
});

export const pgFacts = (
	over: Partial<DbSnapshotFacts> = {},
): DbSnapshotFacts => ({
	engine: "postgres",
	database: "orders",
	server_version: "16.4",
	port: 5432,
	client: { tool: "pg_dump", version: "16.4" },
	dump_size: Math.round(38.2 * GIB),
	layout: 1,
	files: [
		{ name: "orders.dump", role: "dump", size: Math.round(38.2 * GIB) },
		{ name: "globals.sql", role: "globals", size: 12 * KIB },
	],
	...over,
});

export const mysqlFacts = (
	over: Partial<DbSnapshotFacts> = {},
): DbSnapshotFacts => ({
	engine: "mysql",
	database: "shop",
	server_version: "8.4.3",
	port: 3306,
	client: { tool: "mysqldump", version: "8.4.3" },
	dump_size: Math.round(6.1 * GIB),
	layout: 1,
	files: [
		{ name: "shop.sql", role: "dump", size: Math.round(6.1 * GIB) },
		{ name: "grants.sql", role: "grants", size: 4 * KIB },
	],
	binlog: {
		state: "on",
		file: "binlog.000003",
		pos: 157,
		gtid: null,
		gtid_in_dump: false,
	},
	...over,
});

export const mariadbFacts = (
	over: Partial<DbSnapshotFacts> = {},
): DbSnapshotFacts =>
	mysqlFacts({
		engine: "mariadb",
		server_version: "11.4.4",
		client: { tool: "mariadb-dump", version: "11.4.4" },
		non_transactional: {
			mode: "warn",
			total: 12,
			tables: Array.from({ length: 10 }, (_, i) => ({
				name: `legacy_${i}`,
				engine: "MyISAM",
			})),
		},
		...over,
	});

export const dbTarget = (
	over: Partial<DbTargetServer> = {},
): DbTargetServer => ({
	compatible: true,
	databases: ["orders", "billing"],
	engine: "postgres",
	host_id: DB_HOST,
	hostname: "db-01",
	is_source: true,
	port: 5432,
	replace_allowed: true,
	replace_database: { name: "orders", oid: 16384 },
	replaced_since: false,
	server_id: "srv-1",
	version: "16.4",
	...over,
});

export const dbTargets = (
	targets: DbTargetServer[] = [dbTarget()],
	over: Partial<DbRestoreTargets> = {},
): DbRestoreTargets => ({
	engine: "postgres",
	source: {
		database: "orders",
		host_id: DB_HOST,
		hostname: "db-01",
		server_id: "srv-1",
	},
	targets,
	...over,
});

export type DbMock = { facts: string[] };

/** What the server answers for one database snapshot; a number is the status of a failed answer. */
export function mockDb(
	snapshot: RestoreSnapshot,
	facts: DbSnapshotFacts | number,
): DbMock {
	const mock: DbMock = { facts: [] };
	server.use(
		http.get("/api/v1/restore/hosts", () => HttpResponse.json([restoreHost])),
		http.get("/api/v1/restore/snapshots", () =>
			HttpResponse.json({
				items: [snapshot],
				total: 1,
				next: null,
				latest_verified_id: snapshot.id,
			}),
		),
		http.get("/api/v1/snapshots/:id", () => HttpResponse.json(snapshot)),
		http.get("/api/v1/restore/snapshots/:id/database", ({ params }) => {
			mock.facts.push(String(params.id));
			return typeof facts === "number"
				? apiError(facts, "unavailable", "down")
				: HttpResponse.json(facts);
		}),
	);
	return mock;
}
