import { HttpResponse, http } from "msw";
import type {
	AuditActorName,
	AuditIntegrity,
	AuditItem,
	AuditRetention,
	IntegrityProblem,
	IntegrityStore,
} from "@/api/gen/model";
import { server } from "./server";

/** The moment of the approved frame, in the zone of the test. */
export const at = (day: number, time: string) =>
	new Date(`2026-12-${day}T${time}`).getTime();

export function record(seq: number, over: Partial<AuditItem> = {}): AuditItem {
	return {
		seq,
		at: at(28, "14:32:08"),
		action: "policy.update",
		actor: { kind: "user", id: "u-marta", name: "marta", exists: true },
		address: "10.0.4.17",
		object: { kind: "policy", id: "p-1", name: "db-nightly", exists: true },
		outcome: "done",
		code: null,
		needs: [],
		changes: [],
		details: {},
		...over,
	};
}

const user = (name: string, exists = true) => ({
	kind: "user",
	id: `u-${name}`,
	name,
	exists,
});

export const host = (name: string, exists = true) => ({
	kind: "host",
	id: `h-${name}`,
	name,
	exists,
});

const list = (items: string[], total = items.length) => ({ items, total });

export const policyChange = record(18203, {
	changes: [
		{ field: "retention.keepDaily", was: 90, now: 1 },
		{ field: "retention.keepMonthly", was: 12 },
	],
});

export const restore = record(18202, {
	at: at(28, "14:05:00"),
	action: "restore.start",
	actor: user("oncall-night"),
	address: "10.0.4.31",
	object: host("web-01"),
	outcome: "running",
	follow: { kind: "job", id: "job-1" },
	details: {
		kind: "files",
		snapshot: "snap-1",
		snapshot_at: at(28, "02:00"),
		target_host_id: "h-web-02",
		target_host: "web-02",
		destination: "/restore/web-01",
		paths: list(
			["/etc/nginx", "/var/www/shop", "/var/lib/shop", "/etc/cron.d", "/root"],
			5,
		),
		in_place: false,
		restore_owners: false,
		conflict: "skip",
		replace: false,
	},
});

export const refusedDelete = record(18201, {
	at: at(28, "13:48:00"),
	action: "snapshot.delete",
	actor: {
		kind: "token",
		id: "t-ci",
		name: "ci-deploy",
		exists: true,
		owner: { id: "u-dmytro", name: "dmytro" },
	},
	address: "10.0.7.2",
	object: host("web-01"),
	outcome: "refused",
	code: "forbidden",
	needs: ["snapshots:delete"],
	details: { snapshot: "snap-2", snapshot_at: at(27, "02:00") },
});

export const retention = record(18200, {
	at: at(28, "12:00:00"),
	action: "retention.deleted",
	actor: { kind: "system", exists: false },
	address: null,
	object: { kind: "repository", id: "r-main", name: "s3-main", exists: true },
	details: { host_id: "h-web-01", host: "web-01", deleted: 42 },
});

export const signIns = record(18199, {
	at: at(28, "08:51:00"),
	action: "auth.sign_in",
	actor: { kind: "unknown", exists: false },
	address: "203.0.113.50",
	object: user("admin"),
	outcome: "failed",
	code: "wrong_password",
	count: 14,
	first_at: at(28, "08:51:00"),
	details: { last_at: at(28, "08:57:00") },
});

export const roleChange = record(18198, {
	at: at(27, "22:40:00"),
	action: "user.change_role",
	actor: user("olena.k"),
	address: "10.0.4.12",
	object: user("iryna.audit"),
	changes: [{ field: "role", was: "viewer", now: "operator" }],
});

export const download = record(18197, {
	at: at(27, "19:20:00"),
	action: "download.archive",
	actor: user("petro", false),
	address: "10.0.4.40",
	object: host("files-02"),
	details: { paths: list(["/srv/share/contracts"]) },
});

/** The feed of frame F1. */
export const f1 = [
	policyChange,
	restore,
	refusedDelete,
	retention,
	signIns,
	roleChange,
	download,
];

export function auditStore(
	name: string,
	over: Partial<IntegrityStore> = {},
): IntegrityStore {
	return {
		id: `r-${name}`,
		name,
		state: "confirmed",
		can_accept: false,
		object_lock: "on",
		versions: "read",
		anchor_at: at(28, "14:00"),
		anchor_record: 18204,
		hidden: 0,
		rejected: 0,
		newer: false,
		strangers: 0,
		...over,
	};
}

export function integrity(over: Partial<AuditIntegrity> = {}): AuditIntegrity {
	return {
		outcome: "ok",
		reasons: [],
		checked_at: at(28, "03:00"),
		next_at: at(29, "03:00"),
		running: false,
		records: 18190,
		confirmed_to: 18190,
		problems: [],
		more: false,
		overflow: false,
		acknowledged: [],
		stores: [auditStore("s3-main"), auditStore("minio-office")],
		...over,
	};
}

export function problem(
	over: Partial<IntegrityProblem> = {},
): IntegrityProblem {
	return {
		id: "p-1",
		kind: "missing",
		from: 17951,
		to: 18204,
		from_at: at(27, "21:10"),
		to_at: at(28, "14:00"),
		count: 254,
		records: [],
		store: "r-s3-main",
		anchor: 18204,
		other_server: false,
		...over,
	};
}

/** The latest result, which a test changes between two answers. */
export function mockIntegrity(first: AuditIntegrity) {
	const answer = { now: first };
	server.use(
		http.get("/api/v1/audit/integrity", () => HttpResponse.json(answer.now)),
	);
	return answer;
}

export function period(over: Partial<AuditRetention> = {}): AuditRetention {
	return {
		days: 365,
		problem: null,
		oldest_at: at(10, "09:00"),
		records: 12704,
		started_at: at(10, "09:00"),
		...over,
	};
}

export function mockRetention(first: AuditRetention) {
	const answer = { now: first };
	server.use(
		http.get("/api/v1/audit/retention", () => HttpResponse.json(answer.now)),
	);
	return answer;
}

export function mockAudit(
	items: AuditItem[],
	options: {
		total?: number;
		started_at?: number | null;
		actors?: AuditActorName[];
		/** The answer to each request; the default is all of `items`. */
		page?: (params: URLSearchParams) => AuditItem[];
	} = {},
) {
	const asked: URLSearchParams[] = [];
	mockIntegrity(integrity());
	mockRetention(period());
	server.use(
		http.get("/api/v1/audit/records", ({ request }) => {
			const params = new URL(request.url).searchParams;
			asked.push(params);
			return HttpResponse.json({
				items: options.page?.(params) ?? items,
				total: options.total ?? items.length,
				period_records: options.total ?? items.length,
				started_at:
					options.started_at === undefined
						? at(28, "00:00")
						: options.started_at,
			});
		}),
		http.get("/api/v1/audit/actors", () => {
			asked.push(new URLSearchParams({ actors: "1" }));
			return HttpResponse.json({
				items: options.actors ?? [
					{ kind: "user", id: "u-marta", name: "marta" },
				],
			});
		}),
	);
	return asked;
}
