import { HttpResponse, http } from "msw";
import type {
	ArchiveDto,
	BaseDto,
	GapDto,
	IntervalDto,
	RecoveryWindowDto,
	SourceGroup,
} from "@/api/gen/model";
import { apiError } from "@/test/app";
import { server } from "@/test/server";

export const PG_SYSID = "7312345678901234567";
export const PG_NOW = Date.UTC(2026, 11, 18, 12, 0, 0);
export const SEG_SIZE = 16 * 1024 * 1024;
export const SWITCH_LSN = "5/20000A58";
export const MISSING_SEGMENT = "0000000100000003000000A7";

export const at = (day: number, hour = 0, minute = 0) =>
	Date.UTC(2026, 11, day, hour, minute);
const iso = (ms: number) => new Date(ms).toISOString();

export const pgGroup = (over: Partial<SourceGroup> = {}): SourceGroup => ({
	id: "postgres:5432",
	source_type: "postgres",
	port: 5432,
	version: "16.4 (Debian 16.4-1.pgdg120+1)",
	unreachable: false,
	shared_with: [],
	server_id: PG_SYSID,
	physical_policies: ["pg-physical"],
	...over,
});

export const interval = (
	over: Partial<IntervalDto> & { from: number; to: number },
): IntervalDto => {
	const { from, to, ...rest } = over;
	return {
		tli: 1,
		start_lsn: "1/10000028",
		end_lsn: "3/A7000000",
		max_target_lsn: "3/A6FFFFA8",
		start_time: iso(from),
		end_time: iso(to),
		base_snapshot_id: null,
		...rest,
	};
};

export const gap = (
	over: Partial<GapDto> & { from: number; to: number },
): GapDto => {
	const { from, to, ...rest } = over;
	return {
		tli: 1,
		name: MISSING_SEGMENT,
		reason: "missing_segment",
		after_lsn: "3/A7000000",
		before_lsn: "3/A8000000",
		from_time: iso(from),
		to_time: iso(to),
		...rest,
	};
};

const bases = (): BaseDto[] => [
	...Array.from({ length: 8 }, (_, i) => ({
		snapshot_id: `${String(i + 1).repeat(64)}`.slice(0, 64),
		start_lsn: `1/${(i + 1).toString(16)}0000028`,
		stop_lsn: `1/${(i + 1).toString(16)}0000100`,
		state: "restorable",
		time: iso(at(11 + i, 1)),
		timeline: i < 5 ? 1 : 2,
	})),
	{
		snapshot_id: "9".repeat(64),
		start_lsn: "6/10000028",
		stop_lsn: "6/10000100",
		state: "waiting_wal",
		time: iso(at(18, 1)),
		timeline: 2,
	},
];

/** The BRIEF window: a gap of one missing segment, then timeline 2. */
export const recoveryWindow = (
	over: Partial<RecoveryWindowDto> = {},
): RecoveryWindowDto => ({
	sysid: PG_SYSID,
	seg_size: SEG_SIZE,
	timeline: 2,
	timelines: [
		{ tli: 1, parent: null, switch_lsn: null, usable: true },
		{ tli: 2, parent: 1, switch_lsn: SWITCH_LSN, usable: true },
	],
	ambiguous_timeline: false,
	leaves: [2],
	intervals: [
		interval({ from: at(11, 1), to: at(14, 9, 12) }),
		interval({
			from: at(15, 1),
			to: at(16, 10, 5),
			start_lsn: "3/B0000028",
			end_lsn: "5/20000000",
		}),
		interval({
			tli: 2,
			from: at(16, 10, 5),
			to: PG_NOW - 40_000,
			start_lsn: "5/20000000",
			end_lsn: "6/30000000",
		}),
	],
	gaps: [gap({ from: at(14, 9, 12), to: at(15, 1) })],
	bases: bases(),
	last_segment: {
		name: "0000000200000006000000F1",
		time: iso(PG_NOW - 40_000),
	},
	pending_verification: 0,
	archive: archiveOk(),
	other_hosts: [],
	...over,
});

/** Timeline 1 stops short of the switch; timeline 2 starts at the switch segment. */
export const recoveryWindowSwitchInGap = () =>
	recoveryWindow({
		intervals: [
			interval({ from: at(11, 1), to: at(14, 9, 12) }),
			interval({
				from: at(15, 1),
				to: at(16, 9, 50),
				start_lsn: "3/B0000028",
				end_lsn: "5/1F000000",
			}),
			interval({
				tli: 2,
				from: at(16, 10, 5),
				to: PG_NOW - 40_000,
				start_lsn: "5/20000000",
				end_lsn: "6/30000000",
			}),
		],
		gaps: [
			gap({ from: at(14, 9, 12), to: at(15, 1) }),
			gap({
				from: at(16, 9, 50),
				to: at(16, 10, 5),
				name: "00000001000000050000001F",
				after_lsn: "5/1F000000",
				before_lsn: "5/20000000",
			}),
		],
	});

/** Timeline 2 only has WAL from a base backup taken after the switch point. */
export const recoveryWindowBaseAfterGap = () =>
	recoveryWindow({
		intervals: [
			interval({ from: at(11, 1), to: at(14, 9, 12) }),
			interval({
				from: at(15, 1),
				to: at(16, 9, 50),
				start_lsn: "3/B0000028",
				end_lsn: "5/1F000000",
			}),
			interval({
				tli: 2,
				from: at(17, 1),
				to: PG_NOW - 40_000,
				start_lsn: "5/30000028",
				end_lsn: "6/30000000",
			}),
		],
		gaps: [gap({ from: at(14, 9, 12), to: at(15, 1) })],
	});

/**
 * Timelines 2 and 3 both continue after a fork of timeline 1. As in the server's
 * answer, each leaf carries its whole path under its own number.
 */
export const recoveryWindowForked = () =>
	recoveryWindow({
		ambiguous_timeline: true,
		leaves: [2, 3],
		timelines: [
			{ tli: 1, parent: null, switch_lsn: null, usable: true },
			{ tli: 2, parent: 1, switch_lsn: SWITCH_LSN, usable: true },
			{ tli: 3, parent: 1, switch_lsn: "5/20000B00", usable: true },
		],
		intervals: [
			interval({ tli: 2, from: at(11, 1), to: at(14, 9, 12) }),
			interval({
				tli: 2,
				from: at(15, 1),
				to: PG_NOW - 40_000,
				start_lsn: "3/B0000028",
				end_lsn: "6/30000000",
			}),
			interval({ tli: 3, from: at(11, 1), to: at(14, 9, 12) }),
			interval({
				tli: 3,
				from: at(15, 1),
				to: at(16, 20),
				start_lsn: "3/B0000028",
				end_lsn: "5/40000000",
			}),
			interval({
				tli: 3,
				from: at(17, 1),
				to: at(17, 8),
				start_lsn: "5/50000028",
				end_lsn: "5/60000000",
			}),
		],
		gaps: [
			gap({ tli: 2, from: at(14, 9, 12), to: at(15, 1) }),
			gap({ tli: 3, from: at(14, 9, 12), to: at(15, 1) }),
			gap({
				tli: 3,
				from: at(16, 20),
				to: at(17, 1),
				name: "000000030000000500000040",
				after_lsn: "5/40000000",
				before_lsn: "5/41000000",
			}),
		],
	});

/** After a restore in place: timeline 1 is abandoned but has WAL past the fork. */
export const recoveryWindowAbandonedParent = () =>
	recoveryWindow({
		ambiguous_timeline: true,
		leaves: [1, 2],
		intervals: [
			interval({ tli: 1, from: at(11, 1), to: at(14, 9, 12) }),
			interval({
				tli: 1,
				from: at(15, 1),
				to: at(16, 12),
				start_lsn: "5/70000028",
				end_lsn: "5/90000000",
			}),
			interval({ tli: 2, from: at(11, 1), to: at(16, 20) }),
			interval({
				tli: 2,
				from: at(17, 1),
				to: PG_NOW - 40_000,
				start_lsn: "5/80000028",
				end_lsn: "6/30000000",
			}),
		],
		gaps: [
			gap({ tli: 1, from: at(14, 9, 12), to: at(14, 10) }),
			gap({
				tli: 2,
				from: at(16, 20),
				to: at(16, 21),
				after_lsn: "5/50000000",
				before_lsn: "5/60000000",
			}),
		],
	});

export function archiveOk(over: Partial<ArchiveDto> = {}): ArchiveDto {
	return {
		mode_ok: true,
		command_ok: true,
		library_ok: true,
		restart_needed: false,
		alter_system_lines: [],
		facts_age_s: 20,
		last_archived: {
			name: "0000000200000006000000F1",
			time: iso(PG_NOW - 40_000),
		},
		ready_count: 0,
		oldest_ready_age_s: null,
		pg_wal_bytes: 2.1 * 1024 ** 3,
		pg_wal_free_pct: 71,
		spool_bytes: 96 * 1024 ** 2,
		spool_limit_bytes: 8 * 1024 ** 3,
		spool_same_fs: false,
		refusals_total: 0,
		...over,
	};
}

export const archiveNotSetUp = (over: Partial<ArchiveDto> = {}): ArchiveDto =>
	archiveOk({
		command_ok: false,
		last_archived: null,
		facts_age_s: 120,
		alter_system_lines: [
			"ALTER SYSTEM SET archive_mode = on;",
			"ALTER SYSTEM SET archive_command = '/usr/local/bin/lodestore-agent wal-archive %p %f';",
			"ALTER SYSTEM SET archive_timeout = '60s';",
		],
		...over,
	});

export const mockRecoveryWindow = (
	hostId: string,
	data: RecoveryWindowDto | number,
) =>
	server.use(
		http.get(`/api/v1/hosts/${hostId}/postgres/:sysid/recovery-window`, () =>
			typeof data === "number"
				? apiError(data, "internal", "boom")
				: HttpResponse.json(data),
		),
	);
