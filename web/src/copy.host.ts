import { longDuration } from "@/copy.overview";

export const hostBackup = {
	runBackup: "Run backup",
	startFailed: "start the backup",
	allPolicies: (n: number) => `All policies (${n})`,
	policiesCard: "Policies",
	noPolicy:
		"No policy applies to this host. Add a label that a policy selects, or create a policy.",
	createPolicy: "Create policy",
	noPolicyReason: "No policy applies to this host.",
	jobsEmptyHeading: "No jobs on this host yet",
	jobsEmptyBody: "Run a policy on this host and its jobs appear here.",
	openInJobs: "Open in Jobs",
	alertsTitle: "Alerts for this host",
	runs: {
		label: "Recent runs",
		outcomes: {
			succeeded: "Succeeded",
			failed: "Failed",
			skipped: "Skipped",
		},
		tick: (outcome: string, at: string, policy?: string | null) =>
			policy ? `${outcome} · ${at} · ${policy}` : `${outcome} · ${at}`,
		newestRight: "Newest on the right.",
	},
	health: {
		title: "Backup health",
		loadFailed:
			"Couldn't load backup health. Check that the server is reachable, then retry.",
		lastSuccess: "Last successful backup",
		never: "Never",
		overdueAfter: "Overdue after",
		notSet: "Not set",
		overdueAfterValue: (seconds: number) => longDuration(seconds),
		alerts: "Alerts",
		active: "Active",
		silencedUntil: (when: string) => `Silenced until ${when}`,
		silencedForever: "Silenced until removed",
	},
} as const;

const walBatches = (n: number) =>
	`${new Intl.NumberFormat("en").format(n)} ${n === 1 ? "batch" : "batches"}`;

const unverifiedTip =
	"Not linked to a server job. Nothing signed this snapshot, so it may not come from the host it names: it is never the latest, retention ignores it and it cannot be restored in place.";

const verifyingTip =
	"The server is still checking this backup. Until it finishes the snapshot is never the latest and cannot be restored in place.";

export const snapshots = {
	title: "Snapshots",
	emptyHeading: "No snapshots yet",
	emptyBody: "Once a job finishes, its snapshot is listed here.",
	footnote: "Open a snapshot in Restore to browse its files.",
	loadFailed:
		"Couldn't load snapshots. Check that the server is reachable, then retry.",
	columns: {
		created: "Created",
		snapshot: "Snapshot",
		source: "Source",
		contents: "Contents",
		size: "Size",
		files: "Files",
		status: "Status",
		actions: "Actions",
	},
	filter: {
		all: "All",
		label: "Source type",
		selectValue: (label: string, n: number) => `Source type: ${label} (${n})`,
	},
	wal: {
		row: (port?: number) =>
			port != null ? `WAL · postgres:${port}` : "WAL · PostgreSQL cluster",
		batches: walBatches,
		batchesOf: (n: number, policy?: string | null) =>
			policy ? `${walBatches(n)} · ${policy}` : walBatches(n),
		today: (from: string) => `${from} → now`,
		base: (port?: number, label?: string | null) =>
			port != null
				? `postgres:${port} · base backup`
				: `${label ?? "PostgreSQL cluster"} · base backup`,
		expand: (day: string) => `Show the WAL batches of ${day}`,
		collapse: (day: string) => `Hide the WAL batches of ${day}`,
		showing: (from: number, to: number, total: number) =>
			`Showing ${from}–${to} of ${total}`,
	},
	browseFiles: "Browse files",
	browseFilesFor: (id: string) => `Browse files in snapshot ${id}`,
	cliSource: (name: string) => `CLI · ${name}`,
	incomplete: "Incomplete",
	complete: "Complete",
	copyId: "Copy snapshot ID",
	syncCatalog: "Check storage for new snapshots",
	syncing: "Checking storage…",
	catalogUpdated: (n: number) =>
		`Catalog updated. ${n} new ${n === 1 ? "snapshot" : "snapshots"}.`,
	syncFailed: "update the catalog",
	suspicious: "Suspicious",
	policyDeleted: "Policy deleted",
	policyDeletedInline: "policy deleted",
	policyDeletedTip:
		"The policy was deleted. Retention no longer applies to this snapshot. Delete it by hand when you no longer need it.",
	suspiciousLabel: (reasons: string) => `Suspicious. ${reasons}`,
	unreliable: "Unreliable",
	unverified: "Unverified",
	unverifiedTip,
	verifying: "Verifying",
	verifyingTip,
	verifyingLabel: `Verifying. ${verifyingTip}`,
	unverifiedLabel: (count?: number) =>
		count === undefined
			? `Unverified. ${unverifiedTip}`
			: `${count} unverified. ${unverifiedTip}`,
	ownerSigned: "Signed with password",
	ownerSignedTip:
		"Signed by `lode backup` with the repository password, not by a server job.",
	markedBy: (user: string, reason: string) => `Marked by ${user}: ${reason}`,
	reasons: {
		files_drop: (pct: string, from: string, to: string) =>
			`${pct}% fewer files than before (${from} to ${to}).`,
		bytes_drop: (pct: string, from: string, to: string) =>
			`${pct}% less data than before (${from} to ${to}).`,
		changed_spike: (pct: string, factor: string) =>
			`${pct}% of files changed, about ${factor} times the usual.`,
		added_spike: (size: string, factor: string) =>
			`${size} of new data, about ${factor} times the usual.`,
		unknown: "Unusual change compared with earlier snapshots.",
	},
	menu: {
		actionsFor: (id: string) => `Actions for snapshot ${id}`,
		mark: "Mark as suspicious",
		clear: "Clear suspicious mark",
		delete: "Delete snapshot",
	},
	reason: {
		label: "Reason",
		required: "Enter a reason.",
	},
	markDialog: {
		title: (id: string) => `Mark snapshot ${id} as suspicious`,
		body: "A suspicious snapshot is not counted by retention and is never forgotten automatically. You can clear the mark later.",
		placeholder: "Why do you think it is suspicious?",
		confirm: "Mark as suspicious",
		cancel: "Don't mark",
		action: "mark the snapshot as suspicious",
	},
	clearDialog: {
		title: (id: string) => `Clear the suspicious mark on ${id}?`,
		body: "The snapshot returns to normal retention. If your rules no longer keep it, the next backup of this host can forget it.",
		placeholder: "Why is this snapshot fine?",
		confirm: "Clear mark",
		cancel: "Keep mark",
		action: "clear the mark",
	},
	deleteDialog: {
		title: (id: string) => `Delete snapshot ${id}?`,
		body: "It is removed from the repository, from Restore and from lode. This cannot be undone. Storage space is freed later by garbage collection.",
		confirm: "Delete snapshot",
		cancel: "Keep snapshot",
		action: "delete the snapshot",
	},
	toast: {
		marked: (id: string) => `Snapshot ${id} marked as suspicious.`,
		cleared: (id: string) => `Suspicious mark cleared on snapshot ${id}.`,
		deleted: (id: string) => `Snapshot ${id} deleted.`,
		kept: (id: string) =>
			`Snapshot ${id} was removed from the catalog, but storage kept the file because of Object Lock. It stays out of Restore.`,
	},
} as const;
