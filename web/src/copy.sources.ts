import type { Seg } from "@/copy.restore";
import { sourceCount } from "@/lib/plural";

export const sources = {
	type: {
		files: "Files",
		proxmoxVm: "Virtual machines",
		proxmoxCt: "Containers",
		postgres: "PostgreSQL",
		postgresWal: "PostgreSQL WAL",
		postgresCluster: "PostgreSQL cluster",
		mysql: "MySQL",
		image: "Disk images",
	},
	noun: {
		proxmoxVm: "virtual machines",
		proxmoxCt: "containers",
		postgres: "PostgreSQL databases",
		mysql: "MySQL schemas",
	},
	host: {
		columns: {
			source: "Source",
			poolTags: "Pool · tags",
			details: "Details",
			protection: "Protection",
			lastSnapshot: "Last snapshot",
		},
		filter: {
			label: "Show",
			all: "All",
			unprotected: "Not protected",
			selectValue: (label: string, n: number) => `Show: ${label} (${n})`,
		},
		found: (when: string) => `Found by the agent ${when}`,
		foundWithScope: (scope: string, when: string) =>
			`${scope} · found by the agent ${when}`,
		scope: {
			cluster: (name: string) => `Proxmox cluster ${name}`,
			node: (name: string) => `Proxmox node ${name}`,
		},
		protection: {
			notProtected: "Not protected",
			alertOpen: "alert open",
			agentTooOld: "Agent too old",
			alsoIn: (policies: string[]) => `also in ${policies.join(", ")}`,
		},
		never: "Never",
		more: (n: number) => `+${n}`,
		showing: (from: number, to: number, total: number) =>
			total === 1
				? `Showing 1 of ${sourceCount(1)}`
				: `Showing ${from}–${to} of ${sourceCount(total)}`,
		agentTooOldNote: (nouns: string) =>
			`Agent too old: this agent version finds ${nouns} but can't back them up yet. Update the agent.`,
		truncated: (n: number) => `The agent reported the first ${n} sources only.`,
		clone: {
			cluster: (label: string, hosts: string) =>
				`${label} is the same cluster as on ${hosts}. Add --host to lode latest@ for this source.`,
			source: (label: string, hosts: string) =>
				`${label} is the same source as on ${hosts}. Add --host to lode latest@ for this source.`,
			more: (n: number) =>
				n === 1
					? "and 1 more source shares its key with other hosts."
					: `and ${n} more sources share their key with other hosts.`,
		},
		unreachable: {
			postgres:
				"The agent can't connect as the postgres user, so the databases are unknown.",
			mysql:
				"The agent can't connect as the root user, so the schemas are unknown.",
		},
		group: (name: string, version: string | undefined, port: number) =>
			[
				version ? `${name} ${version}` : name,
				port > 0 ? `port ${port}` : undefined,
			]
				.filter(Boolean)
				.join(" · "),
		oid: (n: number) => `OID ${n}`,
		filesLabel: "Files",
		empty: {
			heading: "The agent found no sources on this host.",
			body: "It checks again every few minutes.",
		},
		loadFailed:
			"Couldn't load the sources. Check that the server is reachable, then retry.",
		retry: "Retry loading sources",
		pg: {
			section: (port: number, version?: string) =>
				version
					? `postgres:${port} · PostgreSQL ${version}`
					: `postgres:${port}`,
			wholeCluster: (policy: string) =>
				`Whole cluster with WAL · ${policy} policy`,
			restoreToMoment: "Restore to a moment",
			from: "Restorable from",
			to: "Restorable to",
			gaps: "Gaps",
			bases: "Base backups",
			timeline: "Timeline",
			window: "Recovery window",
			scaleLabel: "Scale",
			scale: { day: "24 h", week: "7 days", all: "All" },
			legend: {
				restorable: "Restorable",
				gap: "Gap",
				base: "Base backup",
				timeline: "Timeline switch",
			},
			axisNow: "now",
			bandLabel: (parts: string[]) => `Recovery window: ${parts.join(", ")}`,
			bandRestorable: (from: string, to: string) =>
				`restorable ${from} to ${to}`,
			bandGap: (from: string, to: string) => `gap ${from} to ${to}`,
			bandEmpty: "Recovery window: nothing restorable yet",
			timelineValue: (tli: number, since?: string) =>
				since ? `${tli} · since ${since}` : String(tli),
			gap: {
				title: (from: string, to: string) => `Gap: ${from} → ${to}`,
				missing: (name: string): Seg[] => [
					"WAL segment ",
					{ mono: name },
					" is missing from the bucket. Moments in this range can't be restored; the next base backup closes the gap.",
				],
				conflict: (name: string): Seg[] => [
					"Two different copies of WAL segment ",
					{ mono: name },
					" were archived. Moments in this range can't be restored; the next base backup closes the gap.",
				],
				mismatch: (name: string): Seg[] => [
					"WAL segment ",
					{ mono: name },
					" holds WAL of another timeline. Moments in this range can't be restored; the next base backup closes the gap.",
				],
				more: (n: number) => `${n} more`,
			},
			forked: {
				title: "Two timelines continue after a fork",
				body: (leaves: number[], tli: number | null | undefined) =>
					`Timelines ${leaves.join(" and ")} both have WAL archived after the fork. The window shows timeline ${tli}, the one that reaches furthest. To restore the other one, choose its timeline when you restore.`,
			},
			loadFailed: "Couldn't load the recovery window",
			retry: "Retry loading the recovery window",
			archive: {
				label: "WAL archive",
				ok: (age: string) => `Configured · last segment ${age}`,
				noneYet: "Configured · no segment archived yet",
				nothingWaiting: "nothing waiting",
				waiting: (n: number, age: string) => `${n} waiting, oldest ${age}`,
				pgWalLabel: "pg_wal",
				pgWal: (bytes: string, free?: number | null) =>
					free == null ? bytes : `${bytes} · ${free}% of the disk free`,
				spoolLabel: "Spool",
				spool: (bytes: string, limit: string) => `${bytes} of ${limit}`,
				noReport: "No report from the agent yet",
				stale: (age: string) => `Reported ${age}`,
			},
			spoolSameFs: {
				title: "Spool shares the file system with pg_wal",
				body: [
					"If the spool fills the disk, PostgreSQL stops accepting writes. Move ",
					{ mono: "wal.spool_dir" },
					" in ",
					{ mono: "agent.yaml" },
					" to a separate file system.",
				] as Seg[],
			},
			pending: (n: number, time: string) =>
				n === 1
					? `1 WAL batch since ${time} is still being verified by the server.`
					: `${n} WAL batches since ${time} are still being verified by the server.`,
			timesHint:
				"Times in the window are approximate: when PostgreSQL closed each WAL segment.",
			notSetUp: {
				title: "WAL archiving isn't set up, so base backups are refused",
				body: (restart: boolean): Seg[] =>
					restart
						? [
								"A base backup without archived WAL can't be restored. Run these as a superuser, then restart PostgreSQL: ",
								{ mono: "archive_mode" },
								" only takes effect after a restart.",
							]
						: [
								"A base backup without archived WAL can't be restored. Run these as a superuser.",
							],
				reported: (age: string) => `Reported by the agent ${age}.`,
				neverChanges:
					"Lodestore never changes the PostgreSQL configuration itself.",
				codeObject: "ALTER SYSTEM lines",
			},
			noBase: "No base backup yet. The first one runs on the policy schedule.",
		},
	},
};
