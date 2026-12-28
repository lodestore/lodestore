import { isolate } from "@/lib/names";
import { fileCount, itemCount } from "@/lib/plural";
import { sentence } from "@/lib/sentence";

/** A line made of plain text with a few words set in mono or bold. */
export type Seg =
	| string
	| { mono: string }
	| { strong: string }
	| { path: string };

const guideUrl = (engine: string, anchor: string) =>
	`https://lodestore.dev/docs/guides/${engine === "postgres" ? "postgresql" : "mysql"}/#${anchor}`;

export const restore = {
	title: "Restore",
	lead: "Find a file across every host, or pick a host and browse its snapshots.",
	tabs: { byHost: "By host", find: "Find file" },
	hostPicker: {
		label: "Host",
		current: (host: string) => `Host: ${host}`,
		choose: "Choose a host",
		search: "Search hosts",
		hosts: "Hosts",
		noAgentGroup: "Hosts without an agent",
		noAgentGroupHint:
			"Snapshots from hosts that have not enrolled on this server.",
		noAgentBadge: "No agent",
		noSigned: "No signed snapshots",
		sourceHost: "Source host",
		noMatch: (query: string) => `No host matches "${query}".`,
		keepTyping: "Keep typing to narrow the list.",
		loadFailed:
			"Couldn't load hosts. Check that the server is reachable, then retry.",
	},
	noAgent: (host: string) =>
		`No agent is connected for ${isolate(host)}. You can browse its snapshots, download files, or restore them to another host.`,
	empty: {
		heading: "Nothing to restore yet",
		body: "Snapshots appear here once a backup finishes. Create a policy and run it on a host.",
		createPolicy: "Create policy",
		addRepository: "Add repository",
	},
	timeline: {
		title: "Snapshots",
		today: "Today",
		yesterday: "Yesterday",
		showOlder: "Show older snapshots",
		showing: (n: number, total: number) => `Showing ${n} of ${total} snapshots`,
		collapsed: (time: string, id: string) => `Snapshot ${time} · ${id}`,
		change: "Change snapshot",
		rebuilding: "More snapshots may still appear.",
		stopLabel: (id: string, when: string) => `Snapshot ${id} from ${when}`,
		selected: "Selected",
		emptyHeading: (host: string) => `No snapshots for ${isolate(host)} yet`,
		emptyBody: "Once a backup finishes, its snapshot is listed here.",
		noSignedBody:
			"Nothing signed any of this host's snapshots. Pick one from the list to restore it into another folder.",
		loadFailed:
			"Couldn't load snapshots. Check that the server is reachable, then retry.",
		changesOnly: "Changes only",
		readInFull: "Read in full",
		readInFullBecause: (reason: string) => `Read in full · ${reason}`,
		verificationRead: "Verification read",
		verificationMatched: (checked: string, total: string) =>
			`Verification read · matched on ${checked} of ${total} chunks`,
		verificationPartial: (checked: string, total: string) =>
			`Verification read · partial, ${checked} of ${total} chunks checked`,
		verificationMismatch: "Verification read · found missed writes",
	},
	header: {
		title: "Snapshot",
		source: "Source",
		size: "Size",
		files: "Files",
		copyId: "Copy snapshot ID",
		incomplete: "Incomplete",
		incompleteBody: "Some files could not be read when this snapshot was made.",
		suspiciousTitle: "This snapshot looks unusual.",
		suspiciousBody:
			"Retention does not count it and does not forget it. Review it, then clear the mark or delete the snapshot.",
		unverifiedTitle: "Nothing signed this snapshot",
		unverifiedBody:
			"It may not come from this host. You can restore it into another folder or download it after confirming.",
		clearMark: "Clear mark…",
		deleteSnapshot: "Delete snapshot…",
		mode: { snapshot: "Snapshot", suspend: "Suspend", stop: "Stopped" },
		modeLabel: "Mode",
		volumes: "Volumes",
		userIds: {
			label: "User IDs",
			unprivileged: (base: number | null | undefined) =>
				base == null ? "Unprivileged" : `Unprivileged, 0 → ${base}`,
			privileged: "Privileged",
		},
		container: (vmid: number | null | undefined, name?: string | null) =>
			vmid == null ? "CT" : name ? `CT ${vmid} · ${name}` : `CT ${vmid}`,
		volume: (key: string, size: string) => `${key} ${size}`,
		vm: (vmid: number | null | undefined, name?: string | null) =>
			vmid == null ? "VM" : name ? `VM ${vmid} · ${name}` : `VM ${vmid}`,
	},
	snapshot: {
		openFailed: (message?: string) =>
			`Couldn't open this snapshot. ${sentence(message)}Try again, or choose another snapshot.`,
		goneHeading: "This snapshot no longer exists.",
		goneBody: "It was removed from the repository. Choose another snapshot.",
		back: "Back to snapshots",
	},
	snapshots: {
		db: {
			source: "Source",
			serverLabel: "Server",
			server: (engine: string, version?: string | null, port?: number | null) =>
				[
					[engine, version].filter(Boolean).join(" "),
					port == null ? null : `port ${port}`,
				]
					.filter(Boolean)
					.join(" \u00b7 "),
			engines: {
				postgres: "PostgreSQL",
				mysql: "MySQL",
				mariadb: "MariaDB",
			} as Record<string, string | undefined>,
			dumpedWithLabel: "Dumped with",
			dumpedWith: (tool: string, version?: string | null) =>
				version ? `${tool} ${version}` : tool,
			binlog: "Binlog position",
			binlogOff: "Binlog off",
			positionUnavailable: "Position unavailable",
			gtid: "GTID set in the dump header",
			dump: "Dump",
			filesTitle: "Files",
			file: "File",
			what: "What it is",
			size: "Size",
			files: {
				dumpPg: "The database, in pg_dump custom format",
				dumpMysql: "The database, as SQL from mysqldump",
				globals: "Roles and tablespaces of the cluster, for recovery by hand",
				grants: (db: string) =>
					`Users with access to ${db}, for recovery by hand. Not applied on restore`,
			},
			loadFailed: "Couldn't read the files of this snapshot",
			manualHint: {
				before: "To restore without the server, download the files with",
				command: "lode restore",
				middle: "and run",
			},
			manualTool: (engine: string) =>
				engine === "postgres" ? "pg_restore" : "mysql",
			manualLink: "Recovery by hand",
			manualUrl: (engine: string) =>
				`https://lodestore.dev/docs/guides/${engine === "postgres" ? "postgresql" : "mysql"}/#recovery-by-hand`,
			nonTx: {
				title: (n: number) =>
					n === 1
						? "1 table doesn't support transactions"
						: `${n} tables don't support transactions`,
				body: "may be from a slightly different moment than the rest of the dump. To lock them during the dump, set",
				field: "nonTransactional: lock",
				bodyEnd: "in the policy.",
				more: (k: number) => `and ${k} more`,
			},
		},
	},
	db: {
		open: "Restore database",
		title: (db?: string) =>
			db ? `Restore database ${db}` : "Restore database",
		asNew: "New database",
		asReplace: (db: string) => `Replace ${db}`,
		server: "Server",
		serverTitle: (host: string, port: number) => `${host} · port ${port}`,
		whereFrom: "where the snapshot is from",
		olderThanDump: "older than the dump's server",
		unreachable: "The agent can't sign in to this server",
		agentTooOld: (host: string) => `The agent on ${host} is too old`,
		manyTargets: "Choose a server",
		unavailableLine: (line: string, reason: string) =>
			line ? `${line} — ${reason}` : reason,
		noTarget: "No server can take this dump.",
		noTargetLink: "Restore by hand",
		noTargetUrl: (engine: string) => guideUrl(engine, "recovery-by-hand"),
		loadFailed: "Couldn't load servers",
		name: "Name",
		nameTaken: (name: string, host: string) =>
			`${name} already exists on ${host}`,
		nameEmpty: "Enter a name for the new database.",
		nameTooLong: (max: number, unit: "bytes" | "characters") =>
			`Use at most ${max} ${unit}.`,
		stepsTitle: "What happens",
		restore: "Restore",
		replaceConfirm: (db: string, host: string) => `Replace ${db} on ${host}`,
		replaceButton: (db: string) => `Replace ${db}`,
		replaceOffHead: (host: string) =>
			`The agent on ${host} doesn't allow it. Set`,
		replaceOffCommand: "restore.allow_db_in_place: true",
		replaceOffIn: "in",
		replaceOffFile: "/etc/lodestore/agent.yaml.",
		replaceOffHow: "How",
		replaceOffUrl: (engine: string) =>
			guideUrl(
				engine,
				engine === "postgres"
					? "replace-a-live-database"
					: "replace-a-live-schema",
			),
		replaceMissing: (db: string) =>
			`${db} no longer exists on this server. Restore into a new database.`,
		replaceUnsigned: "An unsigned snapshot cannot replace a database.",
		replaceNoServer:
			"The server this snapshot is from is not available. Restore into a new database.",
		unverifiedConfirm: "Restore this unsigned snapshot as a new database",
		replacedSince: (db: string) =>
			`${db} was replaced after this snapshot. Replace changes the current ${db}.`,
		steps: {
			create: (name: string, host: string): Seg[] => [
				"Creates ",
				{ mono: name },
				` on ${host}`,
			],
			rolesGeneric:
				"Creates the roles the dump needs that are missing, without login. Existing roles are not changed",
			grantsKept: [
				"Users and grants are not changed. They are in ",
				{ mono: "grants.sql" },
			] as Seg[],
			stream: (size: string, db: string) =>
				`Streams the ${size} dump into it. ${db} and other databases are not touched`,
			foreignSql: (src: string, host: string) =>
				`Runs SQL from a dump made on ${src} as a database superuser on ${host}`,
			tempNoSize: (what: "database" | "schema", host: string) =>
				`Restores the snapshot into a temporary ${what} on ${host}. Needs free space for the whole dump`,
			stopOnFail: (db: string) =>
				`If anything fails, stops here. ${db} is not touched`,
			renameLive: (db: string, name: string): Seg[] => [
				{ strong: `Closes sessions to ${db}` },
				" and renames it to ",
				{ mono: name },
				". It stays closed to connections",
			],
			renameTemp: (db: string) =>
				`Renames the temporary database to ${db}. Nothing is deleted`,
			moveTables: (db: string, name: string): Seg[] => [
				{ strong: `Moves the tables of ${db}` },
				" to ",
				{ mono: name },
				` and the restored tables into ${db}`,
			],
			nothingDeleted: "Nothing is deleted",
		},
		notAtomic: {
			title: "The move is not one transaction",
			body: "For a few seconds clients can see some tables from the snapshot and some from before. Stop writers first.",
			objects: (name: string) =>
				`Views, triggers, routines and events move one by one after the tables. Events in ${name} are turned off.`,
		},
		retry: "Retry",
		failed: "start the restore",
		dismiss: "Cancel",
	},
	pitr: {
		title: (host: string, port: number | null | undefined) =>
			`Restore ${host} · postgres:${port} to a moment`,
		step: (n: number, name: string) => `Step ${n} of 3 · ${name}`,
		stepNames: {
			target: "Target",
			destination: "Destination",
			confirm: "Confirm",
		},
		timeline: "Timeline",
		chooseTimeline:
			"Two timelines continue after a fork. Choose the one to restore.",
		restoreTo: "Restore to",
		target: {
			latest: "Latest",
			time: "A moment in time",
			advanced: "Advanced",
			kindLabel: "Advanced target",
			lsn: "WAL position (LSN)",
			name: "Restore point",
			immediate: "End of the base backup",
		},
		serverLine: "Chosen by the server",
		lsnInvalid: "Enter a WAL position like 3/A7000028.",
		lsnOutside: "This WAL position is outside the recovery window.",
		nameInvalid: "Enter a name of up to 63 bytes.",
		nameHint:
			"PostgreSQL looks for this name while it restores and stops at the first match after the base backup. If the WAL doesn't have it, the job fails.",
		targetText: {
			latest: "the latest archived WAL",
			immediate: "the end of the base backup",
			lsn: (lsn: string) => `WAL position ${lsn}`,
			name: (name: string) => `restore point ${name}`,
		},
		errors: {
			pitr_target_in_gap: "This target is in a gap of the recovery window.",
			pitr_target_outside_window: "This target is outside the recovery window.",
			pitr_base_not_restorable:
				"No base backup before this target can be restored yet.",
			pitr_unknown_timeline: "This timeline isn't in the recovery window.",
			pitr_time_without_offset: "The time has no zone offset.",
			pitr_action_not_applicable:
				"Latest always opens the restored cluster for writes, so it can't pause.",
			pitr_target_invalid: "This target isn't valid.",
			pitr_plan_too_large:
				"This restore needs more WAL files than one job can take. Pick a base backup closer to the target.",
		} as Record<string, string>,
		date: "Date",
		time: "Time",
		zone: "Zone",
		zoneValue: (offset: string) => `UTC${offset}`,
		onReach: "When the target is reached",
		pause: "Pause",
		pauseHint: "Inspect the data, then promote by hand",
		promote: "Promote",
		opensNow:
			"Opens for writes right away. Jobs of pg_cron and foreign servers of this cluster start working too.",
		host: "Restore on",
		directory: "Data folder",
		directoryHint: (root: string, roots: string[]) =>
			`Leave empty for a new folder under ${root}. Another folder must be empty and inside ${roots.join(", ")}.`,
		directoryRequired: (roots: string[]) =>
			`This host allows restores only inside ${roots.join(", ")}. Enter a folder there.`,
		directoryInvalid: "Enter an absolute path, like /srv/pitr.",
		directorySpelling:
			'Use letters, digits, ".", "_", "-" and "/" without "..", at most 88 characters.',
		directoryOutside: (roots: string[]) =>
			`Enter a new folder inside ${roots.join(", ")}.`,
		port: "Port",
		portHint: "Leave empty to use the first free port from 15432.",
		portInvalid: "Enter a port from 1024 to 65535.",
		portValue: (port: string) => `port ${port}`,
		otherRepository: (host: string) =>
			`${host} writes to another repository. Pick a host of the same repository.`,
		noRoots: (host: string) =>
			`Restores are turned off on ${host} by allowed_restore_roots.`,
		agentTooOld: (host: string) =>
			`Update the agent on ${host} to restore a PostgreSQL cluster to it.`,
		defaultDirectory: [
			"a new folder under ",
			{ path: "/var/lib/lodestore-pitr" },
		] as Seg[],
		defaultPort: ["the first free port from 15432"] as Seg[],
		targetTime: (date: string, time: string, offset: string) =>
			`${date} ${time} UTC${offset}`,
		range: {
			now: "now",
			span: (from: string, to: string) => `${from} → ${to}`,
			gap: (from: string, to: string) => `Gap · ${from} → ${to}`,
			replay: (base: string, duration: string) =>
				`From the base backup of ${base}, replays ${duration} of WAL`,
			missing: (name: string): Seg[] => [
				"Segment ",
				{ mono: name },
				" is missing",
			],
			conflict: (name: string): Seg[] => [
				"Two different copies of segment ",
				{ mono: name },
			],
			mismatch: (name: string): Seg[] => [
				"Segment ",
				{ mono: name },
				" holds WAL of another timeline",
			],
		},
		inGap: (before: string, after?: string) =>
			`This moment is in a gap. The closest you can restore to is ${before}${after ? ` or ${after}` : ""}.`,
		outside: (from: string, to: string) =>
			`This moment is outside the recovery window (${from} → ${to}).`,
		gapAfter: (time: string) =>
			`The archive has a gap after ${time}. Newer WAL can't be reached.`,
		acceptGap: (time: string) => `Restore to ${time}, before the gap`,
		nothingYet: "Nothing to restore yet",
		loadFailed: "Couldn't load the recovery window",
		steps: {
			base: (base: string, directory: Seg[], host: string): Seg[] => [
				`Restores the base backup of ${base} into `,
				...directory,
				" on ",
				{ strong: host },
				".",
			],
			baseChosen: (directory: Seg[], host: string): Seg[] => [
				"Restores the base backup the server picks into ",
				...directory,
				" on ",
				{ strong: host },
				".",
			],
			replay: (target: string): Seg[] => [
				"Replays WAL up to ",
				{ strong: target },
				".",
			],
			replayLatest: (time: string, lsn: string): Seg[] => [
				"Replays WAL up to the latest archived WAL. Ends at ",
				{ strong: time },
				", LSN ",
				{ mono: lsn },
				".",
			],
			onTimeline: (tli: number) => ` Follows timeline ${tli}.`,
			start: (port: Seg[], promote: boolean): Seg[] => [
				"Starts PostgreSQL on ",
				...port,
				" with ",
				{ mono: "archive_mode = off" },
				promote
					? ", then opens it for writes."
					: ", then pauses so you can inspect the data.",
			],
		},
		backupsWait: (host: string) =>
			`While this restore runs, scheduled backups of ${host} wait. They start when it finishes.`,
		otherHosts: (others: string[], source: string) =>
			`${others.join(", ")} also ${others.length > 1 ? "have" : "has"} WAL of this cluster. This restore uses only the WAL of ${source}.`,
		cancel: "Cancel",
		next: "Next",
		back: "Back",
		start: "Restore",
		failed: "start the restore",
	},
	browser: {
		pathLabel: "Path in snapshot",
		root: "Snapshot root",
		more: "Show hidden folders in the path",
		contents: (path: string) => `Contents of ${path}`,
		columns: {
			name: "Name",
			modified: "Modified",
			size: "Size",
			permissions: "Permissions",
			owner: "Owner",
		},
		openFolder: (name: string) => `Open folder ${name}`,
		linkTarget: (target: string) => `→ ${target}`,
		empty: "This folder is empty.",
		next: "Show next 200",
		previous: "Show previous 200",
		showing: (shown: string, total: string) =>
			`Showing ${shown} of ${total} items`,
		listFailed: (message?: string) =>
			`Couldn't list this folder. ${sentence(message)}Retry, or open a different folder.`,
		filter: {
			placeholder: "Filter by name",
			label: "Filter files by name",
			help: "Case-insensitive. Searches this folder and everything below it.",
		},
		search: {
			results: (query: string, path: string) =>
				`Results for "${isolate(query)}" in ${isolate(path)}`,
			clear: "Clear filter",
			searching: (n: number) => `Searching… ${n} found`,
			searchingStatus: "Searching…",
			limit:
				"Showing the first 500 matches. Narrow the filter or open a deeper folder.",
			noMatch: (query: string) => `No match for "${isolate(query)}"`,
			noMatchBody: (path: string) =>
				`Nothing in ${isolate(path)} or below has that name. Check the spelling, or filter from a higher folder.`,
			noMatchRoot:
				"Nothing in this snapshot has that name. Check the spelling.",
			failed: (message?: string) =>
				`Couldn't search this snapshot. ${sentence(message)}Try again, or filter from another folder.`,
			openParent: (path: string) => `Open folder ${path}`,
		},
	},
	selection: {
		selectAll: "Select all items in this folder",
		select: (name: string) => `Select ${name}`,
		selected: (n: number) => `${itemCount(n)} selected`,
		folders: "Folders include everything inside.",
		includedWith: (folder: string) => `Included with ${folder}`,
		clear: "Clear selection",
		hint: "Select files or folders to restore them or download an archive.",
		cleared: "Selection cleared",
		clearedSnapshot: "Selection cleared because the snapshot changed.",
	},
	actions: {
		download: "Download…",
		restore: "Restore…",
		noTarget: "Add a host to restore to.",
	},
	viewJob: "View job",
	roleCannotOverwrite: "Your role can't overwrite live data.",
	roleCannotReplaceFiles: "Your role can't overwrite existing files.",
	restoreDialog: {
		title: (n: number) => `Restore ${itemCount(n)}`,
		suspiciousWarning:
			"This snapshot is marked suspicious. Files in it may be encrypted or damaged.",
		unverifiedConfirm: "Restore this unsigned snapshot into another folder",
		unverifiedInPlaceDisabled:
			"An unsigned snapshot cannot be restored over the original files.",
		inPlaceOff:
			"Restoring over the original files is turned off on this host. To allow it, set restore.allow_in_place: true in /etc/lodestore/agent.yaml, or run install.sh with --allow-in-place-restore.",
		outsideRoots: (roots: string) =>
			`This folder is outside the folders this host restores into: ${roots}. Choose a folder under one of them.`,
		newFolderOff:
			"Restoring into a new folder is turned off on this host. To allow it, add a folder to restore.allowed_restore_roots in /etc/lodestore/agent.yaml.",
		from: "From",
		fromValue: (host: string, id: string, when: string) =>
			`${isolate(host)} · snapshot ${id} · ${when}`,
		target: "Restore to host",
		destination: "Destination",
		newFolder: "New folder",
		newFolderHelp: "Recommended. Nothing existing is touched.",
		folderOn: (host: string) => `Folder on ${host}`,
		original: "Original location",
		originalWarning: "Files are written to the paths they were backed up from.",
		originalConfirm: (host: string) =>
			`I understand this writes into the original paths on ${isolate(host)}.`,
		otherHost: (target: string, source: string) =>
			`${isolate(target)} will receive files from ${isolate(source)}.`,
		otherRepository: "It uses another repository.",
		offline: (target: string) =>
			`${isolate(target)} is offline. The restore starts when it connects, within 24 hours.`,
		conflict: "If a file already exists",
		conflictOptions: {
			overwrite_changed: "Overwrite changed files",
			skip_existing: "Skip existing files",
			stop_if_not_empty: "Stop if the folder is not empty",
		},
		owners: "Restore original owners",
		ownersShort: { on: "Original owners", off: "Agent user (root)" },
		ownersShifted: (vmid: number | null | undefined, base: number) =>
			`${vmid == null ? "This container" : `CT ${vmid}`} is unprivileged, so owners are shifted on the node: uid 0 becomes ${base}. Copy the files into the container with cp -a and they belong to the right users.`,
		options: "Options",
		optionsValue: (conflict: string, owners: string) =>
			`${conflict} · ${owners}`,
		counted: (files: number, size: string) => `${fileCount(files)} · ${size}`,
		counting: "Counting files…",
		countFailed: "Couldn't count the files. You can still start the restore.",
		pathInvalid: 'Enter an absolute path that starts with "/".',
		pathDotDot: 'Enter the path without "..". Name each folder on the way.',
		pathRoot:
			'Choose a folder other than "/". To write to the original paths, use Original location.',
		hostMissing: "Choose a host to restore to.",
		confirm: "Start restore",
		confirmInPlace: "Restore in place",
		dismiss: "Don't restore",
		failed: "start the restore",
		queued: (host: string) => `Restore queued for ${isolate(host)}.`,
	},
	downloadDialog: {
		title: (n: number) => `Download ${itemCount(n)}`,
		body: "The server decrypts the data as it streams the archive to your browser. Nothing is written to disk on the server.",
		unverifiedConfirm: "Download this unsigned snapshot",
		format: "Format",
		formats: {
			tar_gz: {
				ext: "tar.gz",
				help: "Compressed tar archive. Keeps permissions, owners, links and extended attributes.",
			},
			tar_zst: {
				ext: "tar.zst",
				help: "Zstandard-compressed tar. Smaller and faster than gzip, same metadata. Needs zstd to extract.",
			},
			zip: {
				ext: "zip",
				help: "Opens anywhere. Keeps files and modification times only.",
			},
		},
		fileName: "File name:",
		limits:
			"There is no size limit and no resume. If the download stops, start it again.",
		confirm: "Download",
		dismiss: "Don't download",
		failed: "start the download",
		started: "Download started. The archive streams to your browser.",
	},
	container: {
		open: "Restore container",
		title: (vmid: number | null | undefined, name?: string | null) =>
			vmid == null
				? "Restore container"
				: `Restore CT ${vmid}${name ? ` · ${name}` : ""}`,
		from: "From",
		fromValue: (node: string, id: string, when: string, size: string) =>
			`${node} · snapshot ${id} · ${when} · ${size}`,
		restoreAs: "Restore as",
		asNew: "New container",
		asReplace: "Replace an existing container",
		node: "Node",
		storage: "Storage",
		vmid: "VMID",
		replaceTarget: "Container",
		choose: "Choose",
		nextFree: (n: number, cluster: string, name?: string | null) =>
			`${n} is the next free ID in ${cluster}.${name ? ` Name: ${name}.` : ""}`,
		vmidTaken: (n: number) =>
			`VMID ${n} is taken. Pick another or leave the suggested one.`,
		vmidInvalid: "Enter a VMID from 100 to 999999999.",
		pluginMissing: "Plugin not installed",
		offline: "Offline",
		noStorage: "No storage for containers",
		effectsTitle: "The new container",
		effects: {
			stopped: "Stays stopped and won't start on boot",
			newMacs: "Gets new MAC addresses",
			unprivileged: "Runs unprivileged",
		},
		dropped: (n: number) =>
			`${n} config ${n === 1 ? "key" : "keys"} won't be restored`,
		droppedNone: "All config keys are restored.",
		droppedMore: (n: number) => `Show ${n} more`,
		droppedHide: "Show fewer",
		droppedShow: "Show",
		agentFilters: (node: string) =>
			`The agent on ${node} applies the same filter and lists what it dropped in the job.`,
		previewFailed:
			"Couldn't preview the config. The agent still filters it and lists what it dropped in the job.",
		reasons: {
			hookscript: "Runs a script as root on the node",
			lxc: "Raw LXC settings can give root on the node",
			bind_mount: "Bind mount of a node folder",
			device: "Passes a node device into the container",
			privileged: "Would change the container's privileges",
			features: "Container features that reach the node",
			args: "Extra arguments for the container runtime",
			network:
				"The interface uses a bridge that this node doesn't have, or a setting Lodestore doesn't restore",
			firewall: "Firewall rules aren't restored. Add them in Proxmox",
			unknown: "Lodestore doesn't know this setting",
			section: "Snapshot sections and pending changes aren't restored",
		},
		network: "Network interfaces kept",
		networkNotChecked: "Bridges are checked on the node when the restore runs",
		replaceOffHead: (node: string) =>
			`Replacing is turned off on ${node}. To allow it, run`,
		replaceOffCommand: "lodestore-agent pve install --allow-guest-in-place",
		replaceOffTail: "on the node.",
		replaceUnsigned:
			"An unsigned snapshot cannot replace an existing container.",
		unverifiedConfirm: "Restore this unsigned snapshot as a new container",
		replaceNone: "No container on this cluster can be replaced.",
		replaceWarningTitle: (vmid: number, name?: string | null) =>
			`All volumes of CT ${vmid}${name ? ` · ${name}` : ""} are replaced with the snapshot`,
		replaceWarningBody: (vmid: number, n: number) =>
			`VMID ${vmid} and the MAC addresses of its interfaces stay; an interface it lacks gets a new one. Config comes from the snapshot${n > 0 ? ` without the ${n} ${n === 1 ? "key" : "keys"} listed below` : ""}.`,
		replaceDestroyed: "Deleted with no copy in this snapshot:",
		replaceDestroyedRow: (
			key: string,
			mp: string | undefined,
			size: string | undefined,
		) =>
			`${key}${mp ? ` ${mp}` : ""}${size ? ` · ${size}` : ""} — excluded from backups, not in this snapshot`,
		replaceConfirm: (
			vmid: number,
			name: string | null | undefined,
			node: string,
		) => `Replace CT ${vmid}${name ? ` · ${name}` : ""} on ${node}`,
		replaceButton: (vmid: number) => `Replace CT ${vmid}`,
		targetLabel: (
			vmid: number,
			name: string | null | undefined,
			node: string,
			state: string,
		) => `CT ${vmid}${name ? ` · ${name}` : ""} on ${node} · ${state}`,
		stopped: "stopped",
		running: "running",
		haManaged: "managed by HA",
		otherGuest: (vmid: number) =>
			`This snapshot is of another container than CT ${vmid}. Replacing it puts that container's data into CT ${vmid}.`,
		otherGuestUnknown:
			"This snapshot doesn't say which container it came from. Check that it is the right one before you replace.",
		factsStale:
			"The node hasn't reported its containers recently. Retry in a minute.",
		targetUnverifiable: (vmid: number) =>
			`CT ${vmid} has too many volumes to check. Replace it in Proxmox instead.`,
		retry: "Retry",
		confirmNew: (vmid: number | string) => `Restore as CT ${vmid}`,
		nodesFailed: "Couldn't load the nodes of this cluster.",
		failed: "start the restore",
		queued: (node: string) => `Restore queued for ${node}.`,
		dismiss: "Cancel",
	},
	vm: {
		source: "Source",
		title: (vmid: number | null | undefined, name?: string | null) =>
			vmid == null ? "VM" : name ? `VM ${vmid} · ${name}` : `VM ${vmid}`,
		mode: { snapshot: "Snapshot", stop: "Stop" } as Record<
			string,
			string | undefined
		>,
		modeLabel: "Mode",
		facts: {
			fileSystems: "File systems",
			frozen: "Frozen by guest agent",
			notFrozen: "Not frozen",
			freezeDisabled: "Freeze off in VM options",
			noAgent: "No guest agent",
			read: (read: string, total: string) => `${read} of ${total}`,
			readLabel: "Read",
			verification: "Verification",
			matched: (checked: string, total: string) =>
				`Matched on ${checked} of ${total} chunks`,
			partial: (checked: string, total: string) =>
				`Partial, ${checked} of ${total} chunks checked`,
			mismatch: "Found missed writes",
			inconclusive: "Not compared",
		},
		disks: {
			title: "Disks",
			disk: "Disk",
			how: "How it was read",
			read: "Read",
			sizeStorage: (size: string, storage: string | null | undefined) =>
				storage ? `${size} · ${storage}` : size,
			changesOnly: "Changes only",
			fromSnapshot: "From snapshot",
			noChanges: "No changes",
			readInFull: "Read in full",
			readNew: (size: string) => `${size} new`,
			readTotal: (size: string) => `${size} read`,
			notRecorded: "Not recorded",
			fullHint:
				"“Read in full” is normal after a restart, a resize or a verification read. Deduplication stores only what changed.",
			fullHintLink: "How VM backups are read",
			fullHintUrl: "https://lodestore.dev/docs/guides/proxmox-vms/",
			loadFailed: "Couldn't read the disks of this snapshot",
		},
		fullReason: {
			no_bitmap: "The storage gave no change tracking",
			bitmap_missing: "The change tracking of this disk was lost",
			no_state: "No backup state of this disk on the node",
			state_unreadable: "Backup state on the node could not be read",
			no_parent: "First backup of this disk",
			parent_not_newest: "Parent snapshot is not the newest",
			parent_unreadable: "Parent snapshot could not be read",
			name_changed: "The disk was renamed",
			gen_mismatch: "Change tracking did not match the parent snapshot",
			size_changed: "Disk was resized",
			source_changed: "VM was recreated with the same ID",
			bitmap_recreated: "VM was restarted since the last backup",
			bitmap_other_consumer: "Bitmap was used by another policy",
			vm_stopped: "VM is stopped",
			verification: "Verification read",
			tpm_state: "TPM state is always read in full",
			parent_unverified: "Parent snapshot could not be confirmed",
			parent_unreliable:
				"Earlier incremental backups missed writes; a new chain starts",
			unaligned_dirty: "Changed blocks did not line up with chunks",
			vm_state_loaded:
				"VM was started from a saved state (snapshot rollback or resume)",
			record_changed:
				"Another backup of this VM ran while this one was starting",
			disk_shared:
				"Disk is shared or passed through; it is always read in full",
		} as Record<string, string | undefined>,
		open: "Restore VM",
		dialogTitle: (vmid: number | null | undefined, name?: string | null) =>
			vmid == null
				? "Restore VM"
				: `Restore VM ${vmid}${name ? ` · ${name}` : ""}`,
		storageOriginal: "Original",
		storageFallback: (node: string) => `For disks not on ${node}`,
		notOnNode: (node: string) => `Not on ${node}`,
		disksLabel: "Disks",
		diskRow: (name: string, size: string) => `${name} ${size}`,
		noImagesStorage: (node: string) =>
			`No storage on ${node} can hold VM disks`,
		confirmNew: (vmid: number | string) => `Restore as VM ${vmid}`,
		unverifiedConfirm: "Restore this unsigned snapshot as a new VM",
		asNew: "New VM",
		asReplace: "Replace an existing VM",
		replaceTarget: "VM",
		replaceUnsigned: "An unsigned snapshot cannot replace an existing VM.",
		targetLabel: (
			vmid: number,
			name: string | null | undefined,
			node: string,
			state: string,
		) => `VM ${vmid}${name ? ` · ${name}` : ""} on ${node} · ${state}`,
		hasSnapshotsState: "has Proxmox snapshots",
		replaceWarningTitle: (vmid: number, name?: string | null) =>
			`All disks of VM ${vmid}${name ? ` · ${name}` : ""} are replaced with the snapshot`,
		replaceWarningBody: (vmid: number) =>
			`VMID ${vmid} and the MAC addresses of its interfaces stay; an interface it lacks gets a new one.`,
		unusedKept: (disk: string, size: string | undefined) =>
			`${disk} (not in the snapshot${size ? `, ${size}` : ""}) stays attached as an unused disk.`,
		replaceFailureRisk: "If the restore fails, the replaced disks are lost.",
		replaceConfirm: (
			vmid: number,
			name: string | null | undefined,
			node: string,
		) => `Replace VM ${vmid}${name ? ` · ${name}` : ""} on ${node}`,
		replaceButton: (vmid: number) => `Replace VM ${vmid}`,
		otherGuest: (vmid: number) =>
			`This snapshot is of another VM than VM ${vmid}. Replacing it puts that VM's disks into VM ${vmid}.`,
		otherGuestUnknown:
			"This snapshot doesn't say which VM it came from. Check that it is the right one before you replace.",
		factsStale: "The node hasn't reported its VMs recently. Retry in a minute.",
		targetUnverifiable: (vmid: number) =>
			`VM ${vmid} has too many disks to check. Replace it in Proxmox instead.`,
		effectsTitle: "The new VM",
		effects: {
			stopped: "Stays stopped and won't start on boot",
			newMacs: "Gets new MAC addresses",
		},
		unreliableRestore: {
			title: "This snapshot is marked Unreliable",
			body: (disk: string) => `${disk} may be missing writes.`,
			safe: (dates: string, n: number) =>
				`${dates} ${n === 1 ? "is a safe copy" : "are safe copies"}.`,
		},
		reasons: {
			hookscript: "Runs a script as root on the node",
			lxc: "A container setting that a VM doesn't use",
			bind_mount: "A container setting that a VM doesn't use",
			device: "Passes a device or file of the node into the VM",
			privileged: "A container setting that a VM doesn't use",
			features: "A container setting that a VM doesn't use",
			args: "Raw QEMU arguments run as root on the node",
			network:
				"The interface uses a bridge that this node doesn't have, or a setting Lodestore doesn't restore",
			firewall: "Firewall rules aren't restored. Add them in Proxmox",
			unknown: "Lodestore doesn't know this setting",
			section: "Snapshot sections and pending changes aren't restored",
			hostpci: "Passes a device of the node into the VM",
			usb: "Passes a USB device of the node",
			snippet: "Reads a file of the node into the VM",
			iso_missing:
				"The storage of this ISO isn't on the node, so the drive is empty",
			not_in_snapshot:
				"The disk isn't in the snapshot, so there is nothing to restore",
			root_only: "Only an administrator of the node may set this in Proxmox",
		} as Record<string, string | undefined>,
		unreliable: {
			title: (disk: string) => `${disk} may be missing writes in this snapshot`,
			found: (date: string) =>
				`The verification read on ${date} found blocks that changed although the dirty bitmap reported them unchanged.`,
			marked: (n: number, disk: string, from: string | undefined) =>
				`The ${n === 1 ? "snapshot" : `${n} snapshots`} of ${disk}${from ? ` since the full read on ${from}` : ""} ${n === 1 ? "is" : "are"} marked.`,
			kept: "They are kept and retention is unchanged.",
			safeCopy: "For a safe copy, restore",
			or: "or",
			bodyNoRange: "Restore a snapshot that was read in full.",
		},
	},
	cliSource: (name: string) => `CLI · ${name}`,
	cliBadge: "CLI",
} as const;
