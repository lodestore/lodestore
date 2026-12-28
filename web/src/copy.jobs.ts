import { sentence } from "@/lib/sentence";

export const jobs = {
	title: "Jobs",
	breadcrumbRoot: "Jobs",
	emptyHeading: "No jobs yet",
	emptyBody:
		"Jobs appear here when a policy runs on a host. Create a policy and choose Run now.",
	filteredEmptyHeading: "No jobs match these filters",
	clearFilters: "Clear filters",
	searchPlaceholder: "Search by host",
	searchLabel: "Search jobs by host",
	allStatuses: "All statuses",
	allPolicies: "All policies",
	cliPolicy: "CLI (no policy)",
	statusFilterLabel: "Filter by status",
	allTypes: "All types",
	kindFilterLabel: "Filter by type",
	kinds: {
		backup: "Backups",
		restore: "Restores",
		download: "Downloads",
		agent_update: "Agent update",
	},
	agentUpdate: {
		kind: (from: string, to: string) => `Agent update · ${from} → ${to}`,
		rolledBack: "Rolled back",
		cardTitle: "Agent update",
		from: "From",
		to: "To",
		queued: "Queued",
		started: "Started",
		finished: "Finished",
		reason: (reason: string) =>
			reason
				? `The update was rolled back: ${reason}`
				: "The update was rolled back.",
		cancelledReason: (reason: string) => `Cancelled: ${reason}`,
		waitingBusy: (host: string) =>
			`Waiting for the running job on ${host} to finish.`,
	},
	restoreLine: (id: string) => `Restore · snapshot ${id}`,
	downloadLine: (format: string) => `Download · ${format}`,
	archiveFormat: { tar_gz: "tar.gz", tar_zst: "tar.zst", zip: "zip" },
	policyFilterLabel: "Filter by policy",
	cancelFailed: "cancel the job",
	rerunFailed: "run the job",
	cliBadge: "CLI",
	walBadge: "WAL archive",
	loadFailed:
		"Couldn't load jobs. Check that the server is reachable, then retry.",
	viewAll: "View all jobs",
	openInJobs: "Open in Jobs",
	recentJobs: "Recent jobs",
	hostEmptyHeading: "No jobs on this host yet",
	hostEmptyBody: "Run a policy on this host and its jobs appear here.",
	columns: {
		status: "Status",
		host: "Host",
		policy: "Policy",
		started: "Started",
		duration: "Duration",
		result: "Result",
		actions: "Actions",
	},
	status: {
		queued: "Queued",
		running: "Running",
		waiting: "Waiting",
		succeeded: "Succeeded",
		warnings: "Completed with warnings",
		failed: "Failed",
		cancelled: "Cancelled",
		interrupted: "Interrupted",
		not_started: "Not started",
	},
	statusHint: {
		queued:
			"Waiting for the host to connect or for another backup on the host to finish.",
		running: "",
		waiting: "",
		succeeded: "",
		warnings: "The snapshot was written. It may be incomplete.",
		failed: "No snapshot was written.",
		cancelled: "No snapshot was written.",
		interrupted:
			"The agent stopped while this job ran. It is not retried automatically.",
		not_started: "The host did not connect within 24 hours.",
	},
	queued: (relative: string) => `Queued ${relative}`,
	running: (elapsed: string) => `Running ${elapsed}`,
	policyLine: (name: string) => `Policy ${name}`,
	policyLineScheduled: (name: string) => `Policy ${name} · Scheduled`,
	policyLineCatchup: (name: string) => `Policy ${name} · Catch-up`,
	suspiciousSnapshot: "Suspicious snapshot",
	suspiciousSnapshotHint:
		"This snapshot looks unusual. Retention does not count it.",
	runFromCli: "Run from the command line",
	actionsFor: (name: string) => `Actions for ${name}`,
	openRow: (name: string) => `Open job on ${name}`,
	viewJob: "View job",
	viewJobs: "View jobs",
	cancelJob: "Cancel job",
	runAgain: "Run again",
	showing: (from: number, to: number, total: number) =>
		`Showing ${from}-${to} of ${total}`,
	previous: "Previous",
	next: "Next",
	gc: {
		repository: (name: string) => `Repository ${name}`,
		kind: "Cleanup",
		kindDryRun: "Cleanup · dry run",
		kindScheduled: "Cleanup · scheduled",
		progressLabel: "Cleanup progress",
		phases: {
			marking: "Checking snapshots",
			repacking: "Rewriting packs",
			waiting: "Waiting",
			verifying: "Checking again before deleting",
			sweeping: "Deleting unused data",
			done: "Done",
			failed: "Failed",
			aborted: "Cancelled",
		},
		deletesAfter: (when: string) => `Deletes after ${when}`,
		postponed: "Postponed by unfinished backups",
		freed: (size: string) => `Freed ${size}`,
		wouldFree: (size: string) => `Would free ${size}`,
		nothingToFree: "Nothing to free",
		stoppedNothingDeleted: "Stopped, nothing deleted",
		stoppedWhileDeleting: "Stopped while deleting",
		heldByLock: "Some data is held by Object Lock",
		frees: (size: string, date: string) => `${size} frees after ${date}`,
		freesUnknown: (size: string) => `${size}, release date unknown`,
	},
	check: {
		repository: (name: string) => `Repository ${name}`,
		levels: {
			structure: "structure",
			packs: "pack reading",
			restore: "test restore",
		},
		kind: (level: string, scheduled: boolean) =>
			`Check · ${level}${scheduled ? " · scheduled" : ""}`,
		progressLabel: "Check progress",
		passed: "Passed",
		cancelled: "Cancelled",
		stopped: (reason: string) => (reason ? `Stopped: ${reason}` : "Stopped"),
	},
	otherStatusHint: {
		queuedDownload: "Waiting for the browser to start the download.",
		failedDownload: "The archive could not be built. Download it again.",
		cancelled: "Files already written stay on the host.",
		notStartedDownload: "The browser did not start the download.",
	},
	result: {
		downloadSent: (size: string, format: string) => `${size} sent · ${format}`,
		archiveIncomplete: "Archive incomplete",
		restoreProgressLabel: "Restore progress",
		scanning: (files: string) => `Scanning · ${files} files`,
		percent: (pct: number) => `${pct}%`,
		succeeded: (size: string, files: string) => `${size} · ${files} files`,
		warnings: (size: string, warnings: string) => `${size} · ${warnings}`,
		progressLabel: "Backup progress",
		dbCreated: (name: string) => `Created ${name}`,
		dbReplaced: (db: string) => `Replaced ${db}`,
	},
	queueReason: {
		offline: "Waiting for the host to connect",
		offlineShort: (host: string) => `Waiting for ${host} to connect.`,
		busy: "Waiting for another backup on this host",
		offlineLong: (host: string) =>
			`Waiting for ${host} to connect. The job is dropped if it does not connect within 24 hours.`,
		busyLong: (host: string) =>
			`Waiting for another backup on ${host} to finish.`,
		busyJob: "Waiting for another job on this host",
		busyJobLong: (host: string) =>
			`Waiting for another job on ${host} to finish.`,
		dropAfter:
			"The job is dropped if the host does not connect within 24 hours.",
	},
	detail: {
		offlineWhileRunning: (host: string) =>
			`${host} is offline. The agent keeps backing up and reports the result when it reconnects.`,
		offlineWhileRestoring: (host: string) =>
			`${host} is offline. The agent keeps restoring and reports the result when it reconnects.`,
		restoreOf: "Restore of snapshot",
		containerRestore: (src: string, dst: string) =>
			`Restore of ${src} as ${dst}`,
		containerReplace: (src: string, dst: string) =>
			`Restore of ${src} over ${dst}`,
		vmRestore: (src: string, dst: string) => `Restore of ${src} as ${dst}`,
		vmReplace: (src: string, dst: string) => `Restore of ${src} over ${dst}`,
		dbRestore: (db: string, name: string, host: string) =>
			`Restore of ${db} as ${name} on ${host}`,
		dbRestoreFrom: (db: string, src: string, name: string, host: string) =>
			`Restore of ${db} from ${src} as ${name} on ${host}`,
		dbReplace: (db: string, host: string) => `Replace of ${db} on ${host}`,
		downloadOf: "Download of snapshot",
		lastUpdate: (time: string) => `Last update ${time}`,
		scanningNote:
			"Scanning the file tree. The time estimate appears when the scan finishes.",
		notFoundHeading: "Job not found",
		notFoundBody: "It may have been removed, or the link is wrong.",
		backToJobs: "Back to Jobs",
		loadFailed:
			"Couldn't load this job. Check that the server is reachable, then retry.",
		announce: {
			queued: "Job queued",
			running: "Job running",
			waiting: "Job waiting",
			succeeded: "Job succeeded",
			warnings: "Job completed with warnings",
			failed: "Job failed",
			cancelled: "Job cancelled",
			interrupted: "Job interrupted",
			not_started: "Job not started",
		},
	},
	phases: {
		queued: "Waiting in the queue",
		pre_hook: "Running the before-backup hook",
		backup: "Backing up",
		post_hook: "Running the after-backup hook",
		finalize: "Writing the snapshot",
		retention: "Applying retention",
		restore_plan: "Preparing the restore plan",
		restore_files: "Restoring files",
		restore_metadata: "Applying permissions and times",
		restore_finishing: "Finishing",
		pg_replay: "Replaying WAL",
		download_queued: "Waiting for the browser to start the download",
		download_stream: "Streaming the archive",
	},
	metrics: {
		files: "Files",
		data: "Data",
		uploaded: "Uploaded",
		uploadedSub: "new data after dedup",
		readFromStorage: "Read from storage",
		readFromStorageSub: "data downloaded from the bucket",
		sent: "Sent",
		speed: "Speed",
		speedSub: "average of the last 10 s",
		speedLimit: (rate: string) => `of ${rate} limit`,
		throttled: "Throttled",
		throttledHint: "The upload is held at the limit set in the policy.",
		timeLeft: "Time left",
		of: (total: string) => `of ${total}`,
	},
	timeLeft: {
		minutes: (n: number) => `About ${n} min`,
		hoursMinutes: (h: number, m: number) => `About ${h} h ${m} min`,
		soon: "Less than 10 s",
	},
	cards: {
		job: "Job",
		result: "Result",
		host: "Host",
		policy: "Policy",
		source: "Source",
		sourceRunNow: "Run now",
		sourceSchedule: "Schedule",
		sourceCatchup: "Catch-up after a missed run",
		limits: "Limits",
		limitUpload: (rate: string) => `Upload ${rate}`,
		limitNice: (n: number) => `nice ${n}`,
		limitIo: (name: string) => `I/O ${name}`,
		ioClass: { "best-effort": "best effort", idle: "idle" },
		retention: "Retention",
		retentionForgot: (forgot: number, kept: number) =>
			`Forgot ${forgot}, kept ${kept}`,
		retentionNothing: "Nothing to forget",
		retentionBlocked: (forgot: number, blocked: number) =>
			`Forgot ${forgot}. ${blocked} could not be deleted.`,
		suspiciousBadge: "Suspicious",
		suspiciousNote: "Retention does not count this snapshot.",
		reviewSnapshot: "Review snapshot",
		sourceCli: (uid: number) => `Command line (uid ${uid})`,
		sourceWal: "WAL archive",
		queued: "Queued",
		started: "Started",
		finished: "Finished",
		duration: "Duration",
		snapshot: "Snapshot",
		viewSnapshots: "View host snapshots",
		snapshotId: "snapshot ID",
		size: "Size",
		files: "Files",
		uploaded: "Uploaded",
		parent: "Parent",
		parentNone: "None, first backup",
		incompleteBadge: "Incomplete snapshot",
		incomplete:
			"Incomplete snapshot. Some files could not be read. See the warnings in the log.",
		browseFiles: "Browse files",
		sourceHost: "Source host",
		node: "Node",
		container: "Container",
		vm: "VM",
		containerValue: (label: string, storage: string) => `${label}, ${storage}`,
		sourceOnNode: (label: string, node: string) => `${label} on ${node}`,
		droppedTitle: (n: number) => `Config keys not restored · ${n}`,
		droppedHint: "Add them back in Proxmox if you trust them.",
		droppedCut: (shown: number) => `Showing the first ${shown}.`,
		docsLabel: "Why Lodestore drops these keys",
		docsUrl: "https://lodestore.dev/docs/guides/proxmox-containers/",
		vmDocsUrl: "https://lodestore.dev/docs/guides/proxmox-vms/",
		networkKept: "Network interfaces kept",
		database: "Database",
		dbServer: "Server",
		dbServerValue: (engine: string, port: number) => `${engine} · port ${port}`,
		dbEffects: {
			created: (name: string, host: string) => `Created ${name} on ${host}`,
			replaced: (db: string, host: string) => `Replaced ${db} on ${host}`,
			renamed: (db: string, before: string) => `Renamed ${db} to ${before}`,
			roles: (total: number, names: string[]) =>
				`Created ${total} ${total === 1 ? "role" : "roles"} without login${
					names.length > 0
						? `: ${names.join(", ")}${total > names.length ? ` and ${total - names.length} more` : ""}`
						: ""
				}`,
			lockedAccounts: (total: number, names: string[]) =>
				`Created ${total} locked ${total === 1 ? "account" : "accounts"} for definers${
					names.length > 0
						? `: ${names.join(", ")}${total > names.length ? ` and ${total - names.length} more` : ""}`
						: ""
				}`,
			eventsOff: (n: number, name: string) =>
				`Turned off ${n} ${n === 1 ? "event" : "events"} in ${name}`,
			notApplied: (name: string, props: string[]) =>
				`Not applied to ${name}: ${props.join(", ")}`,
			props: {
				acl: "database grants",
				settings: "settings",
				comment: "comment",
				connlimit: "connection limit",
			} as Record<string, string | undefined>,
		},
		dbDocsUrl: (engine: string, anchor: string) =>
			`https://lodestore.dev/docs/guides/${engine === "postgres" ? "postgresql" : "mysql"}/#${anchor}`,
		dbCredentialsLink: "How the agent signs in to the database server",
		dbRecoveryLink: "Recovery by hand",
		dbLoadAccountLink: "What the account that loads the dump may do",
		dbDefinersLink: "How a restore keeps definers",
		containerEffects: {
			stopped: (vmid: number) => `CT ${vmid} is stopped, start on boot is off`,
			replaced: (vmid: number) =>
				`All volumes of CT ${vmid} were replaced with the snapshot`,
			newMacs: (nets: string) => `New MAC addresses on ${nets}`,
			unprivileged: (base: number | null | undefined) =>
				base == null ? "Unprivileged" : `Unprivileged, 0 → ${base}`,
		},
		vmEffects: {
			stopped: (vmid: number) => `VM ${vmid} is stopped, start on boot is off`,
			replaced: (vmid: number) =>
				`All disks of VM ${vmid} were replaced with the snapshot`,
			newMacs: (nets: string) => `New MAC addresses on ${nets}`,
		},
		destination: "Destination",
		copyDestination: "destination",
		ifExists: "Existing files",
		conflict: {
			overwrite_changed: "Overwrite changed files",
			skip_existing: "Skip existing files",
			stop_if_not_empty: "Stop if the folder is not empty",
		},
		owners: "Owners",
		ownersOriginal: "Restore original owners",
		ownersAgent: "Owned by the user the agent runs as",
		startedBy: "Started by",
		items: "Items",
		format: "Format",
		created: "Created",
		overwritten: "Overwritten",
		skipped: "Skipped",
		warnings: "Warnings",
		sent: "Sent",
		pitr: {
			title: "Restore",
			base: "Base backup",
			target: "Target",
			timeline: "Timeline",
			reached: "Reached",
			reachedValue: (lsn: string, timeline: number) =>
				timeline ? `${lsn} on timeline ${timeline}` : lsn,
			folder: "Folder",
			port: "Port",
			latest: "Latest",
			immediate: "the end of the base backup",
			lsn: (lsn: string) => `WAL position ${lsn}`,
			name: (name: string) => `restore point ${name}`,
			time: (wall: string, offset: string) => `${wall} UTC${offset}`,
			cluster: (port?: number | null) =>
				port ? `postgres:${port}` : "a PostgreSQL cluster",
			subline: (cluster: string, target: string) =>
				`Restore of ${cluster} to ${target}`,
			line: (port: number | null | undefined, target: string) =>
				`PostgreSQL · ${port ? `postgres:${port}` : "cluster"} to ${target}`,
			restoredTo: (target: string) => `Restored to ${target}`,
			beforeGap: (time: string) => `${time}, before the gap in the archive`,
			setAt: (time: string) => `Set at ${time}.`,
			paused: "Paused. The data is read-only until you promote it.",
			promoted: "Open for writes.",
			running: "PostgreSQL is running.",
			ended:
				"The restore finished, but PostgreSQL is not running anymore. The host may have restarted.",
			acceptedGap: [
				"You accepted that WAL segment ",
				" is missing or unusable, so later changes are not in this copy.",
			],
			stopped: (folder: string) =>
				`PostgreSQL is stopped. The files are kept in ${folder}.`,
			notStarted: "PostgreSQL was not started.",
			stillRunning:
				"PostgreSQL is still running. Stop it before you remove the files.",
			otherHosts: (n: number) =>
				`${n === 1 ? "also has" : "also have"} WAL of this cluster. This restore used only the WAL of`,
			asRoot: (host: string) => `As root on ${host}`,
			commands: {
				connect: "Connect",
				promote: "Promote",
				promoteHint: "Opens the copy for writes",
				stop: "Stop",
				stopFirst: "Stop first",
				stopHint: "Keeps the files",
				remove: "Remove",
				removeAfterStop: "Deletes the folder. Stop the copy first.",
				removeHint: "Deletes the folder when you no longer need it",
				label: "Label",
			},
			copyName: (command: string) => `${command.toLowerCase()} command`,
			log: "PostgreSQL log",
			logAll: (n: number) => `Show all ${n} lines`,
			logLast: (n: number) => `Show last ${n} lines`,
			replayNote: (wal?: string) =>
				`All files are downloaded. PostgreSQL replays ${wal ? `up to ${wal} of WAL` : "the WAL"} and reports no percentage.`,
			cancelled: "The restore was cancelled",
			interrupted: "The restore was interrupted",
			interruptedText: "The agent stopped while this restore ran.",
			reportedLate:
				"The server lost contact with the agent during this restore. The agent reported the copy later.",
			unknownCopy: (host: string, unit: string) =>
				`The server doesn't know what became of the copy, and PostgreSQL may still run on ${host}. Look for its unit there: systemctl status ${unit}`,
			didNotStart: "The restore did not start",
			failed: "The restore failed",
			nameNotFound: "The restore point was not found",
			targetNotReached: "The target was not reached",
			tablespace: (path: string) =>
				`The WAL creates a tablespace at ${path}, outside the restore folder, which the copy is not allowed to write to. Pick a moment before the tablespace was created, or a base backup taken after it.`,
			labelRoot:
				"Label the restore root and the port, then start the restore again.",
			failures: {
				pitr_needs_systemd: "The host has no systemd",
				pitr_selinux_label: "SELinux would keep PostgreSQL out of the folder",
				pitr_confinement_unavailable: "The host can't confine the copy",
				pitr_start_failed: "PostgreSQL could not run the copy",
				pitr_no_server_binaries: "PostgreSQL programs are missing on the host",
				pitr_no_account: "The host has no account to run PostgreSQL",
				pitr_port_in_use: "The port is in use",
				pitr_directory_not_allowed: "This folder can't be used",
				pitr_directory_not_empty: "The folder is not empty",
				pitr_layout_failed: "The files can't be made into a cluster",
				pitr_plan_lost: "The planned backups are no longer whole",
				pitr_no_space: "The disk ran out of space",
				restore_no_space: "The disk ran out of space",
				pitr_short_recovery: "Recovery ended before the target",
				pitr_role_refused: "The agent can't sign in to the copy",
				pitr_stalled: "Replay stalled",
				pitr_settings_too_low: "A limit was raised after the base backup",
				pitr_tablespace_outside: "A tablespace would be outside the folder",
				pitr_left_recovery: "PostgreSQL did not pause at the target",
				pitr_target_not_reached: "The chosen moment was not reached",
			} as Record<string, string | undefined>,
		},
	},
	cancel: {
		title: "Cancel job",
		heading: "Cancel this job?",
		body: "The backup stops and no snapshot is written. Data already uploaded stays in the repository, so the next run is faster.",
		bodyQueued: "The job is removed from the queue.",
		confirm: "Cancel job",
		keep: "Keep running",
		toast: "Job cancelled.",
		restoreHeading: "Cancel this restore?",
		restoreBody:
			"The host stops writing. Files already written stay on the host, so run it again to finish.",
		restoreBodyQueued: "The restore is removed from the queue.",
		pitrBody:
			"PostgreSQL on the host is stopped. Files already downloaded stay there.",
	},
	log: {
		title: "Log",
		filterLabel: "Log level filter",
		filter: { all: "All", warnings: "Warnings", errors: "Errors" },
		level: { info: "Info", warning: "Warning", error: "Error" },
		warningKind: {
			changed: "Changed while reading",
			unreadable: "Unreadable",
			disappeared: "Disappeared",
			special: "Special file skipped",
			owner_not_applied: "Owner not applied",
			attributes_not_applied: "Attributes not applied",
			time_not_applied: "Time not applied",
			unsafe_path_rejected: "Unsafe path rejected",
			link_not_created: "Link not created",
			restore_integrity: "Data failed the integrity check",
			plan_restarted: "Restore plan reopened",
			restore_entry_failed: "Item not restored",
			snapshot_forgotten: "Snapshot forgotten",
			forget_blocked: "Forget blocked",
			suspicious_snapshot: "Suspicious snapshot",
			catch_up: "Catch-up",
			limits_ignored: "Limits not applied",
		},
		jumpToLatest: "Jump to latest",
		hookOutput: (script: string) => `Output of ${script} (last 64 KiB)`,
		hookFallback: "hook",
		limitReached: "Log limit reached. Later events are not kept.",
		empty: "Nothing logged yet.",
		noMatches: "No events at this level.",
		loadFailed: "Couldn't load the log.",
		expired:
			"Logs for this job were removed after 30 days. The result above is kept.",
		time: "Time",
	},
	errors: {
		failed: (message: string) =>
			`The backup failed. ${message} Check the log, then run again.`,
		path_missing: (path: string, host: string) =>
			`A backup path is missing. ${path} does not exist on ${host}. Fix the path in the policy or create it on the host, then run again.`,
		pre_hook_failed: (script: string, code: number) =>
			`The before-backup hook failed. Script ${script} exited with code ${code}, so nothing was backed up. Check its output in the log, then run again.`,
		hook_rejected: (script: string, host: string) =>
			`A hook script was rejected. ${script} on ${host} must be owned by root and not writable by group or others. Fix its permissions in /etc/lodestore/hooks.d, then run again.`,
		hook_missing: (script: string, host: string) =>
			`A hook script was not found. ${script} is not in /etc/lodestore/hooks.d on ${host}. Install it there, then run again.`,
		inline_not_allowed: (host: string) =>
			`Inline hook commands are turned off on ${host}. Set hooks.allow_inline: true in the agent config on that host, or use a named script, then run again.`,
		hook_timeout: (script: string, timeout: string) =>
			`A hook timed out. ${script} ran longer than ${timeout}. Raise the timeout in the policy or fix the script, then run again.`,
		gc_agent_outdated: (host: string) =>
			`The agent on ${host} is too old for cleanup. A cleanup cycle is running in this repository, and this agent can't see the data it marked for deletion. Update the agent on ${host}, then run again.`,
		source_agent_outdated: (host: string, noun: string) =>
			`The backup did not start. The agent on ${host} is too old to back up ${noun}. Update the agent on ${host}, then run again.`,
		source_not_found: (host: string, noun: string) =>
			`The backup did not start. No ${noun} were found on ${host}, or the policy selects none of them. Check what the policy backs up, then run again.`,
		source_agent_outdated_any: (host: string) =>
			`The backup did not start. The agent on ${host} is too old to back up this source. Update the agent on ${host}, then run again.`,
		source_not_found_any: (host: string) =>
			`The backup did not start. Nothing the policy selects was found on ${host}. Check what the policy backs up, then run again.`,
		short: {
			source_agent_outdated: (noun: string) => `Agent too old for ${noun}`,
			source_agent_outdated_any: "Agent too old for this source",
			source_not_found: (noun: string) => `No ${noun} found on the host`,
			source_not_found_any: "Source not found on the host",
		},
		interrupted:
			"The agent stopped while this job ran. Run it again; data already uploaded is not sent twice.",
		restoreFailed: (message: string) =>
			`The restore failed. ${sentence(message)}Check the log, then restore again.`,
		restore_target_unwritable: (host: string, path: string) =>
			`The destination is not writable. The agent on ${host} cannot write to ${path}. Choose another folder or fix its permissions, then restore again.`,
		restore_target_not_empty: (host: string, path: string) =>
			`The destination folder is not empty. ${path} on ${host} has content and the restore was set to stop. Choose an empty folder or another option, then restore again.`,
		restore_disk_full: (host: string, path: string) =>
			`The host ran out of space. ${host} has no space left at ${path}. Free some space or choose another folder, then restore again.`,
		restore_no_space: (host: string, path: string) =>
			`The restore stopped to keep space free on ${host}. Restoring a container's files leaves at least 2 GiB or 5% of the disk at ${path} free. Free some space or choose another folder, then restore again.`,
		restore_outside_roots: (host: string, path: string) =>
			`The destination is outside the allowed folders. The agent on ${host} only restores into the folders in its restore.allowed_restore_roots setting, and ${path} is not one of them. Choose a folder under an allowed root, then restore again.`,
		restore_in_place_disabled: (host: string) =>
			`Restoring over the original files is turned off on ${host}. Set restore.allow_in_place: true in /etc/lodestore/agent.yaml on that host, or restore into a new folder.`,
		restore_data_missing:
			"Data is missing from storage. A pack this snapshot needs was not found in the bucket. Run a storage check in Settings, or restore another snapshot.",
		restore_integrity:
			"Data failed the integrity check. A chunk read from storage does not match its hash, so that file was not written. Try another snapshot and check the repository.",
		restore_access_denied: (host: string) =>
			`The host could not read from storage. The temporary access link expired or was refused. Check that ${host} can reach the bucket, then restore again.`,
		guestInPlaceDisabled: (host: string) =>
			`Replacing containers is turned off on ${host}. Run lodestore-agent pve install --allow-guest-in-place on the node, then restore again.`,
		vmInPlaceDisabled: (host: string) =>
			`Replacing VMs is turned off on ${host}. Run lodestore-agent pve install --allow-guest-in-place on the node, then restore again.`,
		guestRunning: (vmid: number) =>
			`CT ${vmid} is running. Stop it in Proxmox, then try again.`,
		guestHaManaged: (vmid: number) =>
			`CT ${vmid} is managed by HA. Remove it from HA in Proxmox, then try again.`,
		guestTargetChanged: (vmid: number) =>
			`CT ${vmid} changed after you confirmed the replace. Nothing was restored. Check the container and confirm again.`,
		restoreExpired:
			"The replace was confirmed more than 15 minutes ago. Confirm it again.",
		restoreVmidTaken: (vmid: number) =>
			`VMID ${vmid} is taken. Nothing was restored. Restore again with another VMID.`,
		restoreSnapshotNotCt:
			"This snapshot is not of a container, so nothing was restored. Choose a container snapshot.",
		restoreIncomplete:
			"Some files of the snapshot could not be read, so the container was not restored and nothing was replaced. Check the log and the repository, or restore another snapshot.",
		guestTargetHasSnapshots: (vmid: number) =>
			`CT ${vmid} has Proxmox snapshots, which a replace would delete. Nothing was restored. Remove the snapshots in Proxmox or restore to a new VMID.`,
		guestPluginMissing: (node: string) =>
			`The Lodestore plugin is missing or was changed on ${node}. Run lodestore-agent pve install there.`,
		guestNotLocal: (host: string) =>
			`The container is not on ${host}, so nothing was backed up. Check where it runs in Proxmox, then run again.`,
		sourceUnknown: (host: string, noun = "sources") =>
			`The backup did not start. The agent on ${host} has not listed its ${noun} since the job was queued. Check that the agent is running, then run again.`,
		ctModeMismatch:
			"The container was backed up in a mode Lodestore did not expect, so no snapshot was written. Check the log, then run again.",
		coalesced: "Every selected source already has a job in progress.",
		authorLostAccess:
			"Not started: the user who asked for this restore no longer has the right to it.",
		db_access_denied: (host: string) =>
			`The agent on ${host} could not sign in to the database server. Nothing was restored. Check the credentials the agent uses for this server, then restore again.`,
		db_exists: (name: string, host: string) =>
			`${name} already exists on ${host}. Nothing was restored. Restore again with another name.`,
		db_client_too_old: (host: string) =>
			`The dump tools on ${host} are older than the server the dump came from. Nothing was restored. Update the database client tools on ${host}, or restore on another server.`,
		db_in_place_disabled: (host: string) =>
			`Replacing databases is turned off on ${host}. Set restore.allow_db_in_place: true in /etc/lodestore/agent.yaml on that host, or restore into a new database.`,
		db_no_space: (host: string) =>
			`There is not enough free space on ${host} for the restore. Nothing was replaced. Free some space, then restore again.`,
		db_restore_interrupted: (name: string) =>
			`The agent stopped while restoring into ${name}. ${name} is not complete. Drop it if it is still on the server, then restore again.`,
		db_replace_interrupted: (db: string) =>
			`The agent stopped before it changed ${db}. ${db} is not touched. Start the replace again.`,
		db_replace_incomplete: (
			db: string,
			step: string,
			journal: string,
			record: string,
		) =>
			[
				`The replace of ${db} did not finish${step ? ` (step: ${step})` : ""}.`,
				journal && `Journal: ${journal}.`,
				record && `Record: ${record}.`,
			]
				.filter(Boolean)
				.join(" "),
		db_replace_incomplete_pending_pg: (db: string) =>
			`The agent stopped while replacing ${db}. ${db} may not accept connections (datallowconn = false) until the agent opens it again. The agent retries every minute and before each database job. To roll back by hand, run:`,
		db_replace_incomplete_mysql: (
			db: string,
			journal: string,
			triggers: number | undefined,
		) =>
			`The agent stopped while replacing ${db}. ${
				triggers === undefined
					? "The agent puts the triggers back by itself. "
					: `Put back ${triggers} ${triggers === 1 ? "trigger" : "triggers"}. `
			}Finish views, routines and events by the journal ${journal}, then delete the record.`,
		db_restore_pending: (record: string) =>
			`An earlier restore on this server is not finished: ${record}. Finish or roll back the earlier restore first.`,
		restoreInterrupted:
			"The agent stopped while this restore ran. Files already written stay on the host. Start the restore again to finish.",
		restoreNotStarted: (host: string) =>
			`${host} did not connect within 24 hours, so the restore was dropped. Check that the agent is running, then restore again.`,
		downloadInterrupted:
			"The connection closed before the archive was complete. The file you received is incomplete. Download it again.",
		downloadNotStarted:
			"The browser did not start the download in time. Download it again.",
		notStarted: (host: string) =>
			`${host} did not connect within 24 hours, so the job was dropped. Check that the agent is running, then run it again.`,
	},
	run: {
		queuedOne: (host: string) => `Backup queued for ${host}.`,
		queuedMany: (n: number) => `${n} jobs queued.`,
		alreadyQueued: (k: number) => `${k} already queued or running.`,
		allAlreadyQueued: (host: string) =>
			`Already queued for ${host}. Showing the existing job.`,
	},
} as const;
