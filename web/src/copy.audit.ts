import type { AuditAction } from "@/api/gen/model";

/** `{}` in `of` is where the name of the object goes. */
export type Phrase = {
	did: string;
	tried: string;
	of: string;
	/** When the record names no object. */
	none?: string;
};

const p = (did: string, tried: string, of: string, none?: string): Phrase => ({
	did,
	tried,
	of,
	none,
});

const count = (n: number) => new Intl.NumberFormat("en").format(n);
const plural = (n: number, one: string, many = `${one}s`) =>
	`${count(n)} ${n === 1 ? one : many}`;

// The API sends these as strings, so a code the server adds shows the general
// text until it is listed here.
export type IntegrityReason =
	| "no_repository"
	| "no_anchors"
	| "unreachable"
	| "partial"
	| "crowded"
	| "behind"
	| "newer_version"
	| "store_changed"
	| "check_stalled"
	| "check_failed";

export type StoreChange =
	| "moved"
	| "key"
	| "contents"
	| "missing"
	| "unknown"
	| "lost";

/** What the line says of the reason it shows; `repo` is the repository behind it. */
export type ReasonFacts = {
	repo: string;
	/** When the repository last answered. */
	since?: string;
	/** Set when the server could not put an anchor there. */
	blocked: boolean;
	anchorAt?: string;
	/** Records written after the last anchor. */
	newer?: number;
	checkedAt?: string;
	change?: string | null;
	/** The shown address is the same as before: something else about it changed. */
	sameAddress: boolean;
};

const notConfirmed = (why: string) => `Not confirmed: ${why}`;

const storeChanges = {
	moved: (repo: string) => `${repo} moved to another address.`,
	key: (repo: string) =>
		`${repo} has another key or other contents than before.`,
	contents: (repo: string) =>
		`${repo} has another key or other contents than before.`,
	missing: (repo: string) => `${repo} is no longer connected.`,
	unknown: (repo: string) => `${repo} was added outside Lodestore.`,
	lost: () => "the server lost its list of repositories.",
} satisfies Record<StoreChange, (repo: string) => string>;

const lineReasons = {
	no_repository: () => notConfirmed("no repository is connected."),
	no_anchors: () => notConfirmed("no anchor has been written yet."),
	unreachable: ({ repo, since }) =>
		notConfirmed(`${repo} could not be read${since ? ` since ${since}` : ""}.`),
	partial: ({ repo }) => notConfirmed(`${repo} did not return every anchor.`),
	crowded: ({ repo }) =>
		notConfirmed(`${repo} holds too many objects under locks/.`),
	behind: ({ repo, since, blocked, anchorAt, newer }) => {
		if (blocked && since)
			return notConfirmed(
				`no anchor could be written to ${repo} since ${since}.`,
			);
		const rest =
			newer === undefined
				? ""
				: `, ${plural(newer, "newer record has", "newer records have")} none`;
		return notConfirmed(
			anchorAt
				? `the last anchor is from ${anchorAt}${rest}.`
				: `no recent anchor of ${repo} was read.`,
		);
	},
	newer_version: () =>
		notConfirmed("the anchors were made by a newer Lodestore."),
	store_changed: ({ repo, change, sameAddress }) => {
		if (change === "moved" && sameAddress)
			return notConfirmed(`the settings of ${repo} changed.`);
		const known = (storeChanges as Record<string, (repo: string) => string>)[
			change ?? ""
		];
		return notConfirmed(
			known ? known(repo) : `${repo} is not the one the log knows.`,
		);
	},
	check_stalled: ({ checkedAt }) =>
		notConfirmed(
			checkedAt
				? `the last check finished ${checkedAt}.`
				: "no check has finished since the server started.",
		),
	check_failed: () => notConfirmed("the last check could not finish."),
} satisfies Record<IntegrityReason, (facts: ReasonFacts) => string>;

export type StoreState =
	| "confirmed"
	| "not_used"
	| "store_changed"
	| "unreachable"
	| "partial"
	| "crowded"
	| "behind"
	| "newer_version"
	| "no_anchors";

export type Versions = "read" | "unsupported" | "refused";

/** What a row of the details says of a repository that does not confirm. */
const storeWarnings = {
	unreachable: ({ since }) => `Not read${since ? ` since ${since}` : ""}.`,
	partial: () => "Some anchors could not be read.",
	crowded: () => "Too many objects under locks/.",
	behind: ({ anchorAt }) =>
		anchorAt
			? `Last anchor ${anchorAt}, newer records have none.`
			: "Newer records have no anchor.",
	newer_version: () => "The anchors were made by a newer Lodestore.",
	no_anchors: () => "No anchor has been written yet.",
} satisfies Record<
	Exclude<StoreState, "confirmed" | "not_used" | "store_changed">,
	(facts: { since?: string; anchorAt?: string }) => string
>;

const versionWarnings = {
	read: undefined,
	unsupported:
		"This storage can't list earlier versions: a deleted anchor may leave no trace.",
	refused: "Versions could not be listed.",
} satisfies Record<Versions, string | undefined>;

const actions = {
	"account.change_password": p("changed", "change", "their password"),
	"account.update": p("changed", "change", "their account"),
	"agent_update.cancel": p(
		"cancelled",
		"cancel",
		"the agent update to {}",
		"an agent update",
	),
	"agent_update.dismiss": p(
		"dismissed",
		"dismiss",
		"the agent update to {}",
		"an agent update",
	),
	"agent_update.pause": p(
		"paused",
		"pause",
		"the agent update to {}",
		"an agent update",
	),
	"agent_update.resume": p(
		"resumed",
		"resume",
		"the agent update to {}",
		"an agent update",
	),
	"agent_update.start": p(
		"started",
		"start",
		"an agent update to {}",
		"an agent update",
	),
	"alert.change_thresholds": p("changed", "change", "the alert thresholds"),
	"alert.resume": p("resumed", "resume", "alerts of {}", "alerts"),
	"alert.silence": p("silenced", "silence", "alerts of {}", "alerts"),
	"audit.acknowledge_gap": p(
		"acknowledged",
		"acknowledge",
		"a gap in the audit log",
	),
	"audit.change_retention": p(
		"changed",
		"change",
		"how long the audit log is kept",
	),
	"audit.change_store": p(
		"changed",
		"change",
		"{} for the audit log",
		"a repository for the audit log",
	),
	"audit.check": p("started", "start", "a check of the audit log"),
	"audit.expired": p("removed", "remove", "old records"),
	"audit.export": p("exported", "export", "the audit log"),
	"auth.accept_link": p("accepted", "accept", "an invite"),
	"auth.setup": p("set up", "set up", "the server"),
	"auth.sign_in": p("signed in", "sign in", "as {}", ""),
	"auth.sign_out": p("signed out", "sign out", ""),
	"auth.step_up": p("confirmed", "confirm", "their password"),
	"catalog.rebuild": p("rebuilt", "rebuild", "the catalog of {}", "a catalog"),
	"catalog.sync": p(
		"checked",
		"check",
		"{} for new snapshots",
		"storage for new snapshots",
	),
	"channel.create": p("created", "create", "channel {}", "a channel"),
	"channel.delete": p("deleted", "delete", "channel {}", "a channel"),
	"channel.test": p("sent", "send", "a test message to {}", "a test message"),
	"channel.update": p("changed", "change", "channel {}", "a channel"),
	"check.cancel": p("cancelled", "cancel", "a check of {}", "a check"),
	"check.change_settings": p(
		"changed",
		"change",
		"the check settings of {}",
		"check settings",
	),
	"check.start": p("started", "start", "a check of {}", "a check"),
	"download.archive": p(
		"downloaded",
		"download",
		"an archive from {}",
		"an archive",
	),
	"download.vm_config": p(
		"downloaded",
		"download",
		"a VM configuration from {}",
		"a VM configuration",
	),
	"gc.abort": p("stopped", "stop", "a cleanup of {}", "a cleanup"),
	"gc.change_settings": p(
		"changed",
		"change",
		"the cleanup settings of {}",
		"cleanup settings",
	),
	"gc.deleted": p("erased", "erase", "unused data in {}", "unused data"),
	"gc.dry_run": p("previewed", "preview", "a cleanup of {}", "a cleanup"),
	"gc.exclude_snapshot": p(
		"excluded",
		"exclude",
		"a snapshot from the cleanup of {}",
		"a snapshot from a cleanup",
	),
	"gc.start": p("started", "start", "a cleanup of {}", "a cleanup"),
	"gc.unlock": p("unlocked", "unlock", "the cleanup of {}", "a cleanup"),
	"host.enroll": p("added", "add", "host {}", "a host"),
	"host.revoke": p("revoked", "revoke", "host {}", "a host"),
	"host.run": p("started", "start", "backups of {}", "backups"),
	"host.set_labels": p("changed", "change", "the labels of {}", "host labels"),
	"job.cancel": p("cancelled", "cancel", "a job of {}", "a job"),
	"job.rerun": p("reran", "rerun", "a job of {}", "a job"),
	"join_token.create": p("created", "create", "a join token for a new host"),
	"policy.apply": p("applied", "apply", "policy files"),
	"policy.create": p("created", "create", "policy {}", "a policy"),
	"policy.delete": p("deleted", "delete", "policy {}", "a policy"),
	"policy.run": p("ran", "run", "policy {}", "a policy"),
	"policy.update": p("changed", "change", "policy {}", "a policy"),
	"repository.accept_guarantee": p(
		"accepted",
		"accept",
		"the storage guarantee of {}",
		"a storage guarantee",
	),
	"repository.connect": p(
		"connected",
		"connect",
		"repository {}",
		"a repository",
	),
	"repository.create": p("created", "create", "repository {}", "a repository"),
	"repository.recheck": p(
		"checked",
		"check",
		"the storage of {}",
		"repository storage",
	),
	"repository.replace_agent_key": p(
		"replaced",
		"replace",
		"the agent key of {}",
		"an agent key",
	),
	"repository.replace_agent_options": p(
		"changed",
		"change",
		"the agent options of {}",
		"agent options",
	),
	"repository.replace_host_key": p(
		"replaced",
		"replace",
		"the host key of {}",
		"a host key",
	),
	"repository.start_wizard": p(
		"started",
		"start",
		"setting up repository {}",
		"setting up a repository",
	),
	"request.read": p("opened", "open", "a page"),
	"request.unknown": p("sent", "send", "an unknown request"),
	"restore.start": p("started", "start", "a restore from {}", "a restore"),
	"retention.deleted": p(
		"deleted",
		"delete",
		"snapshots in {} by retention",
		"snapshots by retention",
	),
	"snapshot.delete": p("deleted", "delete", "a snapshot of {}", "a snapshot"),
	"snapshot.set_suspicious": p(
		"changed",
		"change",
		"the suspicious mark of a snapshot of {}",
		"the suspicious mark of a snapshot",
	),
	"token.create": p("created", "create", "token {}", "a token"),
	"token.revoke": p("revoked", "revoke", "token {}", "a token"),
	"user.change_role": p("changed", "change", "the role of {}", "a role"),
	"user.create": p("invited", "invite", "{}", "a user"),
	"user.delete": p("deleted", "delete", "user {}", "a user"),
	"user.disable": p("disabled", "disable", "{}", "a user"),
	"user.enable": p("enabled", "enable", "{}", "a user"),
	"user.renew_invite": p("renewed", "renew", "the invite of {}", "an invite"),
	"user.reset_password": p(
		"reset",
		"reset",
		"the password of {}",
		"a password",
	),
} satisfies Record<AuditAction, Phrase>;

/** What a right lets one do, for a refusal in the feed. */
const rights: Record<string, string> = {
	"agents:update": "update agents",
	"alerts:write": "change alerts",
	"audit:read": "read the audit log",
	"catalog:write": "change the catalog",
	"hooks:write": "change hooks",
	"hosts:enroll": "add hosts",
	"hosts:write": "change hosts",
	"jobs:run": "run jobs",
	"policies:write": "change policies",
	"repos:write": "change repositories",
	"restore:db": "restore databases",
	"restore:db-in-place": "restore over a live database",
	"restore:download": "download files",
	"restore:guest": "restore guests",
	"restore:guest-in-place": "restore over a live guest",
	"restore:host": "restore to a host",
	"restore:in-place": "restore over live data",
	"settings:write": "change settings",
	"snapshots:delete": "delete snapshots",
	"tokens:write": "manage tokens",
	"users:write": "manage users",
};

const reasons: Record<string, string> = {
	audit_unavailable: "Not started: the audit log could not be written.",
	delete_uncertain: "Some deletions could not be confirmed.",
	gc_aborted: "The cleanup was stopped.",
	gc_failed: "The cleanup failed.",
	gc_incomplete: "The cleanup did not finish.",
	interrupted: "The server restarted before the result was recorded.",
	pass_failed: "Retention did not finish.",
	step_up_required: "The password had to be confirmed first.",
	storage_kept: "The storage kept some snapshots.",
	unreadable: "This record cannot be read.",
	warnings: "Finished with warnings.",
};

/** A period of retention, in years where it is a whole number of them. */
const span = (days: number) =>
	days % 365 === 0 ? plural(days / 365, "year") : plural(days, "day");

const fields: Record<string, string> = {
	account_name: "Account name",
	"alerts.maxAge": "Alert after",
	alert_types: "Alert types",
	agentCredentials: "Agent credentials",
	backend: "Storage type",
	bucket: "Bucket",
	cert_days: "Certificate warning",
	container: "Container",
	cron: "Schedule",
	days: "Keep records for",
	disabled: "Disabled",
	email: "Email",
	enabled: "Enabled",
	endpoint: "Endpoint",
	exclude: "Exclude",
	excludeCaches: "Skip caches",
	expires_at: "Expires",
	"hooks.after": "Hooks after backup",
	"hooks.before": "Hooks before backup",
	labels: "Labels",
	"limits.ioniceClass": "I/O class",
	"limits.ioniceLevel": "I/O level",
	"limits.maxRuntime": "Maximum runtime",
	"limits.nice": "Nice",
	"limits.uploadRate": "Upload rate",
	link: "Link",
	max_repack_bytes: "Repack limit",
	name: "Name",
	offline_after: "Offline after",
	oneFileSystem: "One file system",
	password: "Password",
	path: "Path",
	paths: "Paths",
	pause: "Pause",
	prefix: "Prefix",
	region: "Region",
	repack_below_pct: "Repack below",
	repository: "Repository",
	"retention.includeStdin": "Apply to stdin backups",
	"retention.keepDaily": "Keep daily",
	"retention.keepLast": "Keep last",
	"retention.keepMonthly": "Keep monthly",
	"retention.keepWeekly": "Keep weekly",
	"retention.keepWithin": "Keep within",
	role: "Role",
	root: "Root",
	"schedule.catchUpWindow": "Catch-up window",
	"schedule.cron": "Schedule",
	"schedule.jitter": "Jitter",
	"schedule.timezone": "Time zone",
	scopes: "Scopes",
	secret: "Secret",
	"selector.hosts": "Hosts",
	"selector.matchLabels": "Host labels",
	serverCredentials: "Server credentials",
	"settings.chat_id": "Chat ID",
	"settings.from": "From",
	"settings.port": "Port",
	"settings.security": "Security",
	"settings.smtp_host": "SMTP host",
	"settings.to": "To",
	"settings.url": "Webhook URL",
	"settings.username": "Username",
	"silence.until": "Silenced until",
	"source.databases": "Databases",
	"source.excludeDatabases": "Excluded databases",
	"source.mode": "Mode",
	"source.nonTransactional": "Non-transactional tables",
	"source.pool": "Pool",
	"source.tags": "Tags",
	"source.type": "Source",
	"source.verify_every": "Verify every",
	"source.vmids": "VM IDs",
	status: "Status",
	suspicious: "Suspicious",
	timezone: "Time zone",
	type: "Type",
};

/** Labels of the facts of a record. One that is not here keeps its own name. */
const details: Record<string, string> = {
	address: "Now",
	addresses: "Addresses",
	after: "After record",
	breaks: "Breaks",
	bytes_freed: "Freed",
	caused_by: "Caused by record",
	caused_by_name: "Caused by",
	conflict: "If a file already exists",
	count: "Records",
	cutoff: "Older than",
	cycle: "Cleanup ID",
	database: "Database",
	days: "Kept for",
	days_set_by: "Period set by",
	deleted: "Deleted",
	destination: "Destination",
	directory: "Directory",
	dry_run: "Dry run",
	engine: "Engine",
	expires_at: "Expires",
	finished_at: "Finished",
	format: "Format",
	from: "From",
	from_at: "From time",
	guarantee_level: "Storage guarantee",
	hidden_only: "Only hidden versions",
	host: "Host",
	hosts: "Hosts",
	image: "Image",
	in_place: "In place",
	job: "Job",
	jobs: "Jobs",
	join_token_id: "Join token ID",
	kept_by_storage: "Kept by storage",
	kind: "Type",
	labels: "Labels",
	level: "Check level",
	link: "Link",
	locked_bytes: "Locked",
	locked_versions: "Locked versions",
	manager: "Manager",
	markers: "Writer markers",
	method: "Method",
	node: "Node",
	old_address: "Was",
	origin: "Origin",
	packs_deleted: "Packs deleted",
	policies: "Policies",
	policy: "Policy",
	port: "Port",
	reason: "Reason",
	records: "Records",
	reenrolled: "Enrolled again",
	replace: "Replaces existing data",
	repository: "Repository",
	repository_id: "Repository ID",
	restore_owners: "Restores owners",
	retried: "Retried",
	revoke_tokens: "Tokens revoked",
	route: "Route",
	run: "Run",
	scope: "Scope",
	session_ended: "Session ended",
	snapshot: "Snapshot",
	snapshots: "Snapshots",
	source_database: "Source database",
	started_by: "Started by",
	state: "State",
	storage: "Storage",
	storage_kept: "Storage kept the data",
	sysid: "Cluster ID",
	target_kind: "Recover to",
	target_value: "Target",
	target_version: "Version",
	then: "Afterwards",
	through_seq: "Through record",
	timeline: "Timeline",
	to: "To",
	to_at: "To time",
	type: "Type",
	token_created_by: "Token created by",
	uncertain: "Not confirmed",
	until: "Silenced until",
	vmid: "VM ID",
	wal_may_follow: "WAL may follow",
};

export const audit = {
	title: "Audit log",
	lead: "Who changed, restored, downloaded or was refused what. Only admins see this page.",
	loadFailed: "Could not load the audit log.",
	loading: "Loading",
	searchLabel: "Search the log",
	actorFilter: "Who",
	anyone: "Anyone",
	actionFilter: "Action",
	allActions: "All actions",
	groups: {
		deletions: "Deletions",
		downloads: "Downloads",
		hosts: "Hosts",
		jobs: "Jobs",
		policies: "Policies",
		repositories: "Repositories",
		restores: "Restores",
		settings: "Settings",
		sign_ins: "Sign-ins",
		users: "Users",
	},
	outcomeFilter: "Result",
	anyResult: "Any result",
	outcomes: {
		done: "Done",
		running: "Running",
		refused: "Refused",
		failed: "Failed",
		unknown: "Outcome unknown",
	},
	periodFilter: "Period",
	periods: {
		"1d": "Last 24 hours",
		"7d": "Last 7 days",
		"30d": "Last 30 days",
		"90d": "Last 90 days",
		all: "All time",
	},
	about: (name: string) => `About ${name}`,
	clearFilters: "Clear filters",
	noMatch: "No records match",
	noMatchBody: (days: number) =>
		`Records older than ${span(days)} are deleted.`,
	nothing: "Nothing recorded yet",
	nothingBody: (since?: string) =>
		`Recording started with this version${since ? `, on ${since}` : ""}. Earlier actions are not here.`,
	showing: (from: number, to: number, total: number) =>
		`${count(from)}–${count(to)} of ${plural(total, "record")}`,
	newer: "Newer",
	older: "Older",

	system: "Lodestore",
	someone: "Someone",
	actions,
	storeChange: {
		accept: p("accepted", "accept", "the new address of {} for the audit log"),
		stop: p("stopped", "stop", "using {} for the audit log"),
		again: p("started", "start", "using {} for the audit log again"),
	},
	passwordReset: p("used", "use", "a password reset link"),
	retained: (n: number) => `${plural(n, "snapshot")} in {} by retention`,
	tried: (verb: string) => `tried to ${verb}`,
	did: (actor: string) => `${actor} did`,
	restoreTo: "to",
	times: (n: number) => `${count(n)} times`,
	others: (n: number) =>
		`had ${plural(n, "more refused request", "more refused requests")}`,
	otherAddresses: (n: number) =>
		`${plural(n, "more refused request", "more refused requests")} from other addresses`,
	expired: (n: number, before: string) =>
		`removed ${plural(n, "record")} older than ${before}`,
	range: (from: string, to: string) => `${from} to ${to}`,
	snapshotTaken: (when: string) => `Snapshot ${when}`,
	tokenOf: (owner: string) => `Token of ${owner}`,
	byServer: (host: string) => `By the server, ${host}`,
	deletedLater: (name: string) => `${name} was deleted later.`,
	from: (address: string) => `From ${address}`,
	allPaths: "All paths",
	morePaths: (n: number) => `and ${plural(n, "more path")}`,
	more: (n: number) => `and ${count(n)} more`,
	noPermission: (role: "token" | "role", needs: string[]) => {
		const what = needs.map((right) => rights[right] ?? `use ${right}`);
		return `The ${role} has no permission to ${what.join(" and ")}`;
	},
	reasons,

	showDetails: (time: string) => `Show details, ${time}`,
	fields,
	none: "none",
	yes: "yes",
	noValue: "None",
	changed: "Changed",
	added: (items: string) => `added ${items}`,
	removed: (items: string) => `removed ${items}`,
	reordered: "Order changed",
	no: "no",
	roles: { admin: "Admin", operator: "Operator", viewer: "Viewer" },
	statuses: { active: "Active", revoked: "Revoked" },
	units: {
		"retention.keepDaily": (n: number) => plural(n, "day"),
		"retention.keepWeekly": (n: number) => plural(n, "week"),
		"retention.keepMonthly": (n: number) => plural(n, "month"),
		cert_days: (n: number) => plural(n, "day"),
		days: (n: number) => plural(n, "day"),
	},

	details,
	exactTime: "Exact time",
	record: "Record",
	restoreFrom: "From",
	restoredTo: "To",
	snapshot: "Snapshot",
	paths: "Paths",
	why: "Why",
	token: "Token",
	address: "Address",
	whyRefused: {
		needs: "Needs",
		lacks: (role: "token" | "role") => `The ${role} doesn't have it.`,
	},
	checkSnapshot: "Check whether the snapshot is still there.",
	interruptedJob: "It was interrupted before it finished.",
	snapshotOf: (host: string, when: string) => `${host}, snapshot ${when}`,
	at: (host: string, when: string) => `${host}, ${when}`,
	ownedBy: (name: string, owner: string) => `${name}, owned by ${owner}`,
	diff: { what: "What changed", was: "Was", now: "Now" },
	notRecorded: "Not recorded",
	forever: "Until turned on again",
	recordsBy: (name: string) => `All records by ${name}`,
	recordsAbout: (name: string) => `All records about ${name}`,
	openJob: "Open job",
	openSnapshots: (host: string) => `Open snapshots of ${host}`,
	integrity: {
		ok: (confirmed: number, used: number, when: string) =>
			`Records match the anchors in ${confirmed < used ? `${count(confirmed)} of ` : ""}${plural(used, "repository", "repositories")}. Checked ${when}.`,
		acknowledged: (n: number, when: string) =>
			`Records match the anchors, except ${plural(n, "acknowledged gap")}. Checked ${when}.`,
		notChecked: (when?: string) =>
			`Not checked yet. The first check runs ${when ?? "shortly"}.`,
		notConfirmed: "Not confirmed",
		reasons: lineReasons,
		loadFailed: "Could not load the check result.",
		aRepository: "a repository",
		someRepository: "A repository",
		today: (time: string) => `today, ${time}`,
		onAt: (date: string, time: string) => `on ${date} at ${time}`,
		mismatch: "The log does not match its anchors",
		problems: (n: number, more: boolean) =>
			`${more ? "More than " : ""}${count(n)} problems found`,
		overflow:
			"More than 100,000 breaks were found. They can't be acknowledged, so nothing is deleted from the audit log.",
		covers: (repo: string, when: string, record: number) =>
			`The anchor written to ${repo} ${when} covers ${plural(record, "record")}.`,
		endsAt: (record: number) => `This log ends at ${count(record)}.`,
		restoredOrRemoved:
			"If you restored the server database from a backup, this is expected. If not, someone with access to the database removed records. New actions are still recorded.",
		shownBy: (repo: string, record: number) =>
			`The anchor of record ${count(record)} in ${repo} shows it.`,
		otherLog: (repo: string, record: number) =>
			`${repo} holds anchors of an earlier log, up to record ${count(record)}. If you installed this server again or two servers share the bucket, this is expected. If not, someone replaced the database.`,
		anchorGone: (repo: string, record: number) =>
			`The anchor for record ${count(record)} is gone from ${repo}.`,
		columns: (records: number[], total: number, first: number) => {
			const [n, m] = records;
			const lost =
				"are shown differently from what was recorded, or lost their seal.";
			if (m !== undefined && total > 2)
				return `Records ${count(n)}, ${count(m)} and ${count(total - 2)} more ${lost}`;
			if (m !== undefined) return `Records ${count(n)} and ${count(m)} ${lost}`;
			return `Record ${count(n ?? first)} is shown differently from what was recorded, or lost its seal.`;
		},
		otherServer: "Another copy of this server writes to this bucket.",
		acknowledge: "Acknowledge gap",
	},
	acknowledge: {
		title: "Acknowledge the gap?",
		body: "The alert closes. The gap stays visible in the log for good, with your name.",
		bodyMore:
			"Not every problem is listed: the alert stays until the rest are acknowledged too. The gaps stay visible in the log for good, with your name.",
		lost: (from: number, to: number, when?: string) =>
			`${from === to ? `Record ${count(from)}` : `Records ${count(from)} to ${count(to)}`}${when ? `, ${when},` : ""} can't be recovered here`,
		compare:
			"If you send the log to another system, compare it with that copy first",
		reason: "Reason",
		reasonHelp: "Recorded with the gap.",
		reasonMissing: "Enter a reason.",
		cancel: "Cancel",
		confirm: "Acknowledge gap",
		changed: "The log changed since the last check. Look at the gap again.",
		failed: "acknowledge the gap",
	},
	retention: {
		kept: (days: number) => `Kept for ${span(days)}`,
		loadFailed: "Could not load how long records are kept.",
		unknown: "Kept until the period is set again",
		title: "Keep records for",
		body: "Older records are deleted by the server. A single record can't be deleted.",
		days: "Days",
		daysHelp: "At least 90.",
		daysInvalid: "Enter a number of days from 90 to 3650.",
		deleted: (n: number) => `${plural(n, "record")} will be deleted`,
		older: (n: number, date: string) =>
			`${n === 1 ? "It is" : "They are"} older than ${date}. This can't be undone. Export ${n === 1 ? "it" : "them"} first if you need ${n === 1 ? "it" : "them"}.`,
		countFailed: "Could not count the records that would be deleted.",
		records: (n: number, oldest?: string) =>
			`${plural(n, "record is", "records are")} kept${oldest ? `, the oldest from ${oldest}` : ""}.`,
		keep: (n: number) => `Keep for ${plural(n, "day")}`,
		save: "Save",
		cancel: "Cancel",
		failed: "change how long records are kept",
	},
	export: {
		open: "Export",
		title: "Export audit log",
		body: (from: string, to: string) =>
			`${from} to ${to}. The export is recorded too.`,
		bodyAll: (to: string) =>
			`Every record up to ${to}. The export is recorded too.`,
		choice: "What to export",
		every: "Every record, JSONL",
		everyBody:
			"The lode command can check this file against the anchors without the server.",
		filteredJsonl: "Only what matches the filter, JSONL",
		filteredCsv: "Only what matches the filter, CSV",
		records: (n: number) => `${plural(n, "record")}.`,
		spreadsheet: (n: number) => `${plural(n, "record")}, for a spreadsheet.`,
		gaps: "Can't be checked: records between them are left out.",
		unchecked: "Can't be checked.",
		missing:
			"Records are missing. The export stops at the gap until it is acknowledged.",
		sensitive: "The file contains user names, addresses and file paths.",
		cancel: "Cancel",
		confirm: "Export",
		failed: "export the audit log",
	},
	check: {
		open: "Check details",
		title: "Integrity check",
		checked: (when: string, records: number, verdict: string) =>
			`Checked ${when}. ${plural(records, "record")}, ${verdict}.`,
		match: "no mismatch",
		mismatch: "mismatch found",
		unconfirmed: "not confirmed",
		notChecked: "Not checked yet.",
		lastAnchor: (when: string) => `Last anchor ${when}.`,
		lock: {
			on: "Object Lock on: anchors can't be deleted.",
			off: "Object Lock off: whoever controls the bucket can delete anchors.",
			unknown: "Object Lock state unknown.",
		},
		warnings: storeWarnings,
		versions: versionWarnings,
		unknownState: "Not confirmed.",
		hidden: (n: number) =>
			`${plural(n, "anchor was", "anchors were")} deleted from this storage. Its earlier versions still confirm the log.`,
		strangers: (n: number) =>
			n === 1
				? "1 other file under locks/ slows the check down. Remove it by hand."
				: `${count(n)} other files under locks/ slow the check down. Remove them by hand.`,
		was: "Was:",
		now: "Now:",
		settingsChanged: "The settings of this repository changed.",
		otherKey: "Another key or other contents at the same address",
		otherKeyMoved: "Another key or other contents",
		notKnown:
			"The log does not know the key or the contents this repository has now.",
		outside: "Added outside Lodestore",
		gone: "No longer connected",
		lostList: "No earlier address: the server lost its list of repositories.",
		otherChange: "This repository is not the one the log knows.",
		notUsed: (since?: string, name?: string, reason?: string) =>
			since && name && reason
				? `Not used for the audit log since ${since}, ${name}. Reason: ${reason.replace(/\.$/, "")}.`
				: "Not used for the audit log.",
		accept: "Accept this address",
		stop: "Stop using it",
		again: "Use again",
		acknowledged: "Acknowledged gaps",
		anAdministrator: "an administrator",
		limit: (fresh: boolean) =>
			`Records written after the last anchor${fresh ? ", up to an hour," : ""} could be removed without a trace.`,
		close: "Close",
		checkNow: "Check now",
		checking: "Checking…",
		failed: "check the audit log",
	},
	decision: {
		accept: {
			title: (repo: string) => `Accept the new address of ${repo}?`,
			body: "The audit log will trust anchors from the new address.",
			confirm: "Accept address",
		},
		// The shown address is the same: something else about it changed.
		settings: {
			title: (repo: string) => `Accept the new settings of ${repo}?`,
			body: "The audit log will trust anchors with the new settings.",
		},
		moved:
			"If you did not move this repository, someone changed the server database. Do not accept it.",
		changed:
			"If you did not change this repository yourself, someone changed the server database. Do not accept it.",
		stop: {
			title: (repo: string) => `Stop using ${repo} for the audit log?`,
			body: "No new anchors go there and checks no longer wait for it. Existing anchors stay. Backups are not affected.",
			confirm: "Stop using it",
		},
		again: {
			title: (repo: string) => `Use ${repo} for the audit log again?`,
			body: "The server writes an anchor there and checks it again.",
			confirm: "Use again",
		},
		cancel: "Cancel",
		changedAgain:
			"The repository changed again. Look at the address once more.",
		failed: "save the decision",
	},
	gap: {
		missing: (n: number) =>
			n === 1 ? "1 record is missing" : `${count(n)} records are missing`,
		changed: (from: number, to: number) =>
			from === to
				? `Record ${count(from)} was changed`
				: `Records ${count(from)} to ${count(to)} were changed`,
		other_log: "Another log was here before",
		anchor_gone: "An anchor is missing",
		columns: "The list doesn't match the records",
		acknowledged: (name: string, when: string) =>
			`Acknowledged by ${name} ${when}.`,
		today: (time: string) => `today at ${time}`,
		on: (date: string) => `on ${date}`,
		from: "From record",
		to: "To record",
	},
} as const;
