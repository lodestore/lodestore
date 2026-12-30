---
title: "Alerts and notifications"
description: "Lodestore alerts for failed or missing backups, offline agents, failed checks and weakened storage protection, sent to Telegram, Slack, email or a webhook before you need a restore."
---
Lodestore watches the fleet and raises an alert when something needs a person. Alerts show on the Overview page and on the host page. Notifications send them out to Telegram, Slack, email or a webhook, so you hear about a failed backup before you need the restore.

## Alert types

| Type | Severity | Fires when | Clears when |
|------|----------|------------|-------------|
| Backup failed | critical | The last attempt of a policy on a host failed. Consecutive failures are one alert and show the latest error. A job that is refused before it starts, because the agent cannot back up the type of the policy (`source_agent_outdated`) or the host has nothing the policy selects (`source_not_found`), and a container job that got no list of containers (`source_unknown`) or runs on a node without the plugin (`guest_plugin_missing`), is a failed job like any other, see [Jobs that do not start](/docs/guides/policies/#jobs-that-do-not-start). | The policy has a successful backup on that host. |
| No recent backup | warning | A policy has no successful backup of a source on a host within its limit, see [the limit](#no-recent-backup-the-dead-man-rule). For a policy of files the source is the host; for guests and databases it is each guest or database. | The policy has a successful backup of that source on that host. |
| Source no longer selected | warning | A guest or database that the policy backed up on a host is no longer selected by the policy (deleted, replaced or out of the selector), see [below](#source-no-longer-selected). One alert for 24 hours, an hour after the policy stopped selecting it. | After 24 hours, or when the policy selects the source again. |
| Guest not protected | warning | A virtual machine or container that was backed up once is found in the latest complete list of its host and no policy selects it now, see [below](#guest-not-protected). An hour after the server first saw it unselected. | A policy selects the guest again, or the guest is gone from the latest complete list. |
| Proxmox plugin missing | warning | In a Proxmox VE cluster that a guest policy covers, a node has no Lodestore plugin marker, or the host of a node reports that the plugin is missing or does not match the agent, see [below](#proxmox-plugin-missing). One alert per node. | The node has the marker and the plugin is in order. |
| Incremental mismatch | critical | A verification read of a virtual machine found that an incremental backup missed writes, or a disk was read in full only because its parent is marked unreliable, see [below](#incremental-mismatch). One alert for each virtual machine (instance) and policy. | The next verification of the same disk, on any host, compares it and finds no difference (`matched`). A partial or inconclusive result does not clear it. |
| Agent offline | warning | The agent has not been connected for longer than the offline threshold (default 15 minutes). | The agent connects. |
| Check failed | critical | The last finished [integrity check](/docs/guides/checks/) of a repository and level failed or stopped. | The next finished check of that level passes. |
| Certificate expiring | warning, critical once expired | A certificate expires in fewer days than the certificate threshold (default 14): an agent certificate or the server gRPC certificate. | The certificate is renewed or replaced. |
| Agent update failed | critical | The latest finished agent self-update of a host was rolled back and the host still runs another version than the target. The alert shows the reason. | The host runs the target version (a later update succeeded or the agent was reinstalled). A revoked host raises none. |
| Snapshot quarantined | critical | Cleanup could not read a snapshot of a repository and set it aside, and nobody has confirmed its exclusion from cleanup yet. One alert per repository, counting its waiting snapshots. | Every quarantined snapshot of the repository is confirmed, or a later cleanup no longer finds an unreadable one. |
| Repository unavailable | critical | The server does not open a repository because the configuration stored in the bucket does not match what the server recorded. One alert per repository. | The configuration matches again and the repository opens. |
| Agent session conflict | warning | Two live sessions of one agent from different addresses (for IPv6, different /56 prefixes), or five live sessions of one agent replaced within ten minutes. The alert shows both addresses. | No such conflict for 24 hours. A revoked host raises none. |
| Agent certificate rejected | critical | The server refused a certificate of an agent because it is not the one the server issued last. The alert shows the serial and the address of the caller. | No such refusal for 24 hours. A revoked host raises none. |
| Storage protection weakened | warning | The daily storage check of a repository finds one of five causes (`guarantee_reason`): `lower`, the measured level is below the accepted one; `weak_unaccepted`, the accepted level is `unchecked` and the measured one is "host can overwrite or delete"; `inconclusive`, the probe ran but measured nothing three times in a row; `recheck_failing`, the check failed three times in a row before it recorded a result (for example before it reached the storage); `recheck_not_running`, the check has not run for more than two days. One alert per repository. | The measured level is back at or above the accepted one, you accept the new level on the repository page, the next recorded result clears `inconclusive` and `recheck_failing`, or the next run of the check clears `recheck_not_running`. |
| SFTP host key changed | critical | The daily or a manual check of an SFTP repository met a host key other than the pinned one. One alert per repository. | The server presents the pinned key again, or a new key is pinned. |
| WAL archive failing | critical | The WAL archive of a PostgreSQL cluster has stood still for longer than its threshold (default 15 minutes): `.ready` files wait, the archiver keeps failing, files wait in the agent's spool, the archive helper keeps being refused, the agent cannot read the archive status, or archiving was turned off while a physical policy still covers the host, see [below](#postgresql-wal-archive). One alert per cluster. | The archive moves again. |
| pg_wal running out of space | warning | The filesystem of `pg_wal` of a PostgreSQL cluster has less free space than its threshold (default 20 %). One alert per cluster. | Free space is above the threshold again. |
| WAL chain gap | warning | A WAL file is missing or unusable after the newest restorable base backup of a PostgreSQL cluster, or the newest base backup still waits for the WAL it needs, for longer than the grace (default 15 minutes). One alert per cluster. | The gap closes, or a newer base backup is restorable with no gap after it. |
| WAL archive conflict | warning | A WAL file of a PostgreSQL cluster arrived twice with different contents: the agent refused one in the last 24 hours, or two batches of the cluster, in any of its repositories, hold different contents for one file. One alert per cluster. | 24 hours after the last refusal, while no two batches in the catalog disagree. |
| Audit log does not match | critical | The [check of the audit log](/docs/security/threat-model/#audit-log) finds a problem that nobody acknowledged, see [below](#audit-log-alerts). One alert per server. | An administrator acknowledges the problems, or a check confirms the log. |
| Audit log not confirmed | warning | A repository no longer confirms the audit log, or the server cannot check it, see [below](#audit-log-alerts). One alert for each repository, and one for the server. | The repository confirms the log again or is no longer used for it; the alert of the server when a check finishes. |

`source_instance_gone` is raised once for each source that a policy used to back up on a host and no longer expects. It does not depend on when the last backup of that source succeeded or on the limit of the policy. It does not appear for a policy of files, whose source is the host. See [below](#source-no-longer-selected).

`snapshot_quarantined` means cleanup is stopped for that repository until you deal with the snapshot: open the repository page and use the **Free up space** card to review the quarantined snapshots. See [Freeing up space](/docs/guides/gc/).

`repository_unavailable` means the server does not open the repository until its configuration in the bucket matches what the server recorded. Open the repository page and read the **Storage checks** card to see which setting differs. After you fix the configuration, **Check storage again** on the repository page opens the repository again and clears the alert; the server checks it again by itself at its next open as well. This alert covers a configuration mismatch only; a bucket that cannot be reached because of a network error does not raise it, and shows as failing jobs and failing storage checks instead.

`agent_session_conflict` usually means that a host was cloned (a disk image, a restored virtual machine) and both copies run the same agent. Keep the host that should stay and enrol the other one again with `install.sh --force` and a new join token; or revoke the host if neither should. The server decides by the address of the connection: behind a load balancer that replaces it, only the count of five replacements in ten minutes can fire the alert, and an agent whose traffic leaves through a pool of addresses can raise it without a clone (see [Networking](/docs/reference/networking/#grpc-layer-4-or-tls-passthrough)).

`agent_certificate_rejected` means a certificate that the server replaced, or never issued, was used: the host came back from an old image or snapshot, a copy of an old certificate is in use, or the server database was restored from a backup older than the host's last renewal. The agent logs the error and keeps retrying. If the host is legitimate, enrol it again with `install.sh --force` and a new join token; there is no way to trust the old serial. See [Agent credentials](/docs/security/threat-model/#agent-credentials).

Both alerts are built from events that the server keeps in memory for 24 hours. After a restart an alert that was open stays open until 24 hours after it first opened, and an event that had not raised an alert yet is forgotten; the alert appears again at the next attempt of the agent.

`guarantee_downgraded` comes from a check the server runs by itself once a day for every repository, with the same probe as **Check storage again** on the repository page. One failed check, one inconclusive probe or one temporary error changes nothing and raises nothing: the alert needs the repeats listed in the table. The alert names the repository and the cause, with the measured and the accepted level where they apply. Fix the storage settings so the level is back, or accept the measured level on the repository page if you chose it on purpose. Backups go on as long as the agents' credentials can still write. When the last check shows that they cannot, the alert says so and that backups from the agents fail; replace the credentials through the API: `PUT /api/v1/repositories/{id}/agent-key` for S3, `PUT /api/v1/repositories/{id}/agent-options` for an Azure Blob Storage, Google Cloud Storage or SFTP repository with separate agent credentials (see [the API reference](/docs/reference/api/#repositories-and-the-storage-guarantee)).

`host_key_changed` means the SFTP server presented a host key other than the one pinned for the repository, so backups of agents to that repository fail until it is resolved. The alert shows the pinned and the offered fingerprint. If the server was reinstalled or its key was rotated, confirm the new key through the API (`POST /api/v1/repositories/{id}/host-key/check` shows it, `PUT /api/v1/repositories/{id}/host-key` pins it after you compare the fingerprint, see the [API reference](/docs/reference/api/#repositories-and-the-storage-guarantee)). Agents of an older version cannot take the new key and are listed as `needs_update` in the answer. If nobody changed the key, treat it as an interception attempt and do not confirm it.

An alert is one object per cause, not per evaluation: it fires once, may remind, and resolves once. Resolved alerts stay in the history.

The certificate of an agent renews by itself while the agent is online, so an alert about one means the agent has been away for a long time. The built-in server certificate renews itself too. A certificate you supply with `grpc.tls_cert_file` is yours to renew. The web interface has no certificate of its own to watch; put TLS for it in your reverse proxy.

### Thresholds

Two thresholds can be changed under Settings, Notifications, or with `PUT /api/v1/notifications/thresholds`:

| Threshold | Default | Range |
|-----------|---------|-------|
| Agent offline after | `15m` | `5m` and up |
| Certificate expires in | `14` days | 1 to 60 days |

The thresholds of the PostgreSQL WAL alerts have no form and are not accepted by `PUT /api/v1/notifications/thresholds` in this version. The server reads them from the `settings` table of its database, under these keys, and takes a value outside the range as the nearest end of it:

| Key | Default | Range |
|-----|---------|-------|
| `alerts.wal_archive_failing_s` | `900` seconds | 60 to 86400 |
| `alerts.pg_wal_free_pct` | `20` percent | 5 to 90 |
| `alerts.wal_chain_gap_grace_s` | `900` seconds | 60 to 86400 |

### No recent backup: the dead-man rule

A policy that stays silent is the failure no error message reports, so Lodestore also watches for the absence of success. The limit is worked out for each policy and host:

- If the policy sets `spec.alerts.maxAge`, that is the limit, see [Backup policies](/docs/guides/policies/#alerts).
- Otherwise it is twice the longest gap between the next scheduled runs plus the jitter. A daily policy with 15 minutes of jitter gets about 48 hours and 15 minutes.
- A policy with no schedule and no `maxAge` has no limit and never raises this alert.
- The limit and the age are counted for each source the policy expects on the host. For a policy of files that is the host, and nothing differs from before. For guests and databases it is each guest or database, so one overdue backup of forty is one alert and a guest backed up often does not hide another. The sources expected are the ones the agents found on the host that the policy selects, together with any source whose latest backup failed. While the server has no recent, complete list for a host (the agent is offline, its scan failed or was cut short), every source of the policy that has snapshots is expected too, so that an unknown list never silences the alert: a guest that drops out of a cut-short list raises **No recent backup** when its backups stop, not **Source no longer selected**. A policy for guests or databases on a host where nothing is known keeps one placeholder source, so that a refused job still raises an alert. A source that is no longer expected does not make its host healthy and does not set the last success of the Overview.

The age counts from the last successful backup, which is the newest complete snapshot that the server has signed, by the time the server received it. A snapshot that nothing signed, such as one planted with stolen writer keys, does not reset the age. When there is no successful backup yet, it counts from the later of the time the host enrolled and the time the policy was created. The same limit decides which hosts the Overview shows as overdue and the value of the metric `lodestore_backup_overdue_after_seconds`.

After the server restarts, an agent that is not yet connected is not reported offline until the offline threshold has passed since the start, so a restart does not send a wave of alerts.

### Guest not protected

A guest that was backed up and that no policy selects any more is a hole in the protection, not a departure: the guest is still there, and nothing backs it up. The server checks every guest in the latest list of a host. A guest counts as protected before when it has a snapshot or a backup job on that host. When no policy of the host selects such a guest, the server stores the moment it first saw this. An hour later it raises one alert, **Guest not protected** (`guest_unprotected`), that names the guest, the host, the last snapshot and the policy that made it. The hour lets a scan that missed a guest or a policy edit that you are still making pass without an alert.

The alert clears when a policy selects the guest again, or when the guest is gone from the latest complete list (a guest that is deleted is covered by **Source no longer selected**). A list that is old, missing or cut short changes nothing: it neither opens the alert nor closes it. A new guest that was never backed up raises no alert; the Sources tab of the host shows it as **Not protected**, and an open alert is marked next to it. Virtual machines and containers behave the same. Silences of the host apply as for every other alert.

### Proxmox plugin missing

A cluster node that has no Lodestore plugin removes the Lodestore storage for the whole cluster the next time it writes `storage.cfg`: any `pvesm add` or any change in the Proxmox interface on that node does it. Backups of containers and virtual machines then fail on every node. The server tells you before that happens. **Proxmox plugin missing** (`pve_plugin_missing`) is raised for each node, from the facts of the agents of the cluster. A node is reported when its plugin marker in `/etc/pve/lodestore/plugin` is empty, when the agent on it says the plugin files are missing (the alert says the plugin is missing), or when the files do not match the agent (the alert says the plugin is outdated). Run `lodestore-agent pve install` on the node named in the alert. The alert watches only clusters where a `proxmox-ct` or `proxmox-vm` policy applies to at least one host, so a Proxmox node that backs up only files raises nothing. The alert needs no hour of waiting, because a marker is a stable file. It is carried by the agent of the cluster with the smallest node name among the agents with fresh facts, so a node without an agent has an alert too. Facts that are old or cut short change nothing.

### Incremental mismatch

An incremental backup of a virtual machine reads only the blocks that the dirty bitmap of QEMU reports as changed. If the bitmap missed a write, the snapshot restores to a disk that never existed, and nothing in the chain can show it. Lodestore therefore reads every disk in full once in a while (the policy field `verify_every`, 7 incremental backups in a row by default, see [Backup policies](/docs/guides/policies/#source-what-a-policy-backs-up)) and compares that read with what the increments say. When they differ, the server raises **Incremental mismatch** (`incremental_mismatch`, critical) for the virtual machine. The alert names the disks and how many snapshots it marked. The method is in [ADR 0009](/docs/adr/0009-proxmox-vms/#verification-read).

The server marks the disk **Unreliable** in every snapshot of its chain, from the last full read of the disk to the snapshot that carried the result. The next backup reads the disk in full. The alert links to the host. The snapshots that are safe, the verification read and the full read at the base of the chain while retention still keeps them, are shown on the page of an unreliable snapshot. Nothing is deleted and retention does not change.

There is one alert for each virtual machine, keyed by the policy and the machine, not by the host: a mismatch found after the machine moved to another node keeps the same alert. The alert clears only when a later verification of the same policy, virtual machine and disk finds no difference (`matched`), on any host. Revoking the host that found the mismatch does not clear it, and neither does retention that forgets the snapshots involved. A verification that compared less than half of the disk (`partial`) or could not compare at all (`inconclusive`, for example after a restart of the virtual machine) neither opens nor clears it.

The same alert is raised when a disk was read in full because its parent was marked unreliable and the server knows of no mismatch for it, as when the result of a check was lost with its snapshot. Its text says so. Silences of the host apply as for every other alert.

### Source no longer selected

A source stops being expected when its policy no longer selects it, or when the agent no longer finds it on the host: a guest was deleted or replaced, a database was recreated or its server stopped, or the policy's selector changed. The server then stops the missing-backup alert for that source and records the moment it first saw the source missing, in the first alert cycle after the change. An hour later it raises exactly one alert, **Source no longer selected** (`source_instance_gone`), for 24 hours, whatever the time of the last successful backup and whatever the limit of the policy. The hour lets a database restart or a scan that missed a guest pass without an alert. The alert names the source and the host. It is not raised again within 24 hours of the last one, also when the source comes back and leaves again; after that a new departure opens a new alert. An old or missing list from the agent is not a departure.

The snapshots of the source stay under the retention rules, and its two newest good snapshots are kept even when nothing new arrives (see [retention](/docs/guides/policies/#retention)). Delete them by hand when you no longer need them. A guest that moves to another node, or a database that fails over to another host, is a new source of the new host: the old one raises this alert once and the new one has its own missing-backup alert and retention.

### PostgreSQL WAL archive

A cluster backed up with `mode: physical` hands its WAL to the agent all the time, see [PostgreSQL physical backups and WAL archiving](/docs/guides/postgresql-pitr/). Four alerts watch that archive, one of each per cluster. The agent measures the cluster once a minute and sends the figures with its heartbeat; figures older than 10 minutes are not judged, because **Agent offline** covers a host that stopped sending them.

**WAL archive failing** (`wal_archive_failing`) is raised for the first of these causes that holds, with `alerts.wal_archive_failing_s` as the threshold:

- a physical policy covers the host, the cluster is not a standby and its status was read, but `archive_mode` is off, `archive_command` is not the line of the agent (for example `/bin/true`) or `archive_library` is set (PostgreSQL 15 then ignores `archive_command`), and the archive helper has accepted no file for longer than the threshold or never (`archive_off`). The steps of [Turning PITR off](/docs/guides/postgresql-pitr/#turning-pitr-off) done within the threshold raise nothing; a physical policy left behind after the archive was turned off does;
- the oldest `.ready` file in `pg_wal/archive_status` is older than the threshold;
- the archiver of PostgreSQL failed more recently than it succeeded (`pg_stat_archiver`), and its last success is older than the threshold;
- the oldest file in the agent's spool has waited longer than the threshold for the server;
- the archive helper refused a file more recently than it accepted one, and its last accepted file is older than the threshold or there is none;
- the agent has not been able to read the archive status of the cluster for longer than the threshold, for example because its login was refused.

The age of the last archived segment is shown in the [recovery window](/docs/reference/api/#recovery-window) and never raises the alert on its own: an idle cluster switches no segments and archives nothing for hours. The text names the cluster, the cause, the last refusal of the helper and the last WAL batch the server refused. `wal_no_physical_policy` there means the host has no physical policy any more: give the cluster one again, or turn the archive off as in [Turning PITR off](/docs/guides/postgresql-pitr/#turning-pitr-off). Fix the archive first: PostgreSQL keeps every file that is not archived in `pg_wal`.

**pg_wal running out of space** (`pg_wal_size`) is raised when the filesystem of `pg_wal` has less than `alerts.pg_wal_free_pct` percent free. It needs only the files, so it is raised also while the agent cannot sign in. The text gives the free space, the size of `pg_wal` and how many files wait. PostgreSQL stops when that filesystem is full: fix the archive, then free space. The last resort is in [When pg_wal is about to fill the disk](/docs/guides/postgresql-pitr/#when-pg_wal-is-about-to-fill-the-disk).

**WAL chain gap** (`wal_chain_gap`) is raised when WAL is missing after the newest restorable base backup on the timeline the cluster writes now, or when the newest base backup is waiting for WAL or broken, for longer than `alerts.wal_chain_gap_grace_s`. It waits while WAL batches that arrived before the gap (or before the base was checked) are still being checked, for at most an hour, because a gap may close when they are; batches that arrived later do not hold it back. It is not raised while the server has not read every snapshot of the cluster, as after a rebuild of the catalog, because the WAL that seems to be missing may be in one of them. That too holds it back for at most an hour, so a snapshot that can never be read hides no gap; see [what else you see then](/docs/guides/postgresql-pitr/#retention). After a rebuild of a large catalog the alert can therefore be raised until the rest is read. The alert pass reads the stored window and computes it again at most once a minute per cluster and at most 16 windows in one pass, those behind their facts first (one that cannot be computed waits 10 minutes), so new WAL changes the alert within about a minute, and later on a server with many busy clusters. The timeline the cluster writes now is the one of the WAL segment closed last among those archived and checked, leaving out a timeline above 1 whose `.history` file is missing, unreadable or archived with two contents; after a restore in place or a failover the recovery window can still show the old one while its data reaches further. With an ambiguous timeline the text lists the timelines. A gap cannot be filled later: take a new base backup (run the policy by hand) once the archive works. Take one after a restore in place or a failover too: when no base backup restores on the new timeline, this alert does not say so.

**WAL archive conflict** (`wal_archive_conflict`) is raised when the helper sent a file whose name the agent already had with other contents in the last 24 hours, or when two WAL batches of the cluster, in any of its repositories, hold different contents for one file. The usual cause is a second cluster with the same system identifier, such as a restored copy, archiving into the same repository. The server notes two contents of one file when it writes a batch. When it forgets the batch a noted conflict rested on, the alert pass checks the cluster again, at most 16 clusters per pass, and the alert stays raised until a check finds the files agree. The first copy of a file is kept, and the window shows the file as a `conflict` gap.

Silences of the host apply as for every other alert.

### Audit log alerts

The server writes [anchors](/docs/security/threat-model/#audit-log) of its audit log to the repositories and checks the log against them. Both alerts belong to the server, not to a host, so no silence of a host applies to them.

**Audit log does not match** (`audit_log_mismatch`, critical) says what was found: records that are missing or changed, a list that shows something else than the records, an anchor that is gone, another copy of the server writing to the bucket, anchors of an earlier log, or more than the server can remember: over 100,000 breaks, which acknowledging does not end, or over 5,000 anchors that do not match, where every repository used for the log has to be read again as well. It stays open until the log is `ok` or `acknowledged`; a check that can only say `unconfirmed` does not close it, unless no repository is used for the log any more and nothing is left to acknowledge. The server remembers the anchors that showed the problem, so it does not close either when their repository stops answering, is removed or is no longer used for the log. After an acknowledgement the resolved alert names who acknowledged and why.

Some of these are expected. After you restore the server database from a backup, records are missing: acknowledge the gap. After you install the server again over the same bucket, or where two servers share a bucket, the anchors of the other log are found: each server asks to acknowledge them once.

**Audit log not confirmed** (`audit_log_unconfirmed`, warning) is raised for a repository

- at once, when it moved, holds another key or other contents, is no longer connected or was added outside Lodestore;
- when it has not taken or shown an anchor for more than 12 hours;
- when two checks an hour apart did not confirm the log from it.

The server has its own alert of this type when it lost its list of repositories, when a check stalled, when two checks in a row could not finish, or when the state of the log could not be read twice in a row. While this keeps retention from deleting any record of the log, the text says so.

### What to do when the log is not confirmed

Where an alert names the Audit log page, that is **Settings, Audit log** in the web interface: the [audit log guide](/docs/guides/audit-log/) says how to acknowledge a gap and how to accept a repository or stop using it. Each asks for the password of an administrator who has not entered it in the last 15 minutes. The same decisions can be made through the [REST API](/docs/reference/api/#checking-the-log), with `"use": true` to accept a repository and `"use": false` to stop using it.

| What happened | What to do |
|---|---|
| A repository moved. | If you changed its address yourself, compare the old and the new address in the alert with what you set, then accept it. If you did not, find out who edited the database. |
| You no longer use a repository for the log, or it is disconnected. | Stop using it. Backups to a repository that is only removed from the log go on. To use it again, choose **Use again** and give a reason; the decision is recorded. |
| A repository holds another key or other contents. | If you put another repository in its place yourself, accept it: that works when the server opens it with its own key. If you did not, find out who edited the database or the bucket, then stop using it. The alert also gives both addresses if the repository moved as well. |
| The server lost its list of repositories. | Accept or stop using every repository. Until the last decision, no gap can be acknowledged and no retention period set. |
| It cannot be reached or listed. | Check the network and the credentials of the server. For `s3:ListBucketVersions`, allow the server to list versions. |
| No recent anchor was taken or shown. | Check that the server can reach the repository and write to it, under `locks/` included. |
| Its anchors were made by a newer version. | Update the server. |
| It has too many objects under `locks/audit-v1-`. | Revoke the key of the host that writes them, or connect another repository and stop using this one for the log. The server removes those names itself once the host stops, except under Object Lock. Other objects under `locks/` it does not touch: list them with your storage tool, for example `aws s3 ls s3://BUCKET/PREFIX/locks/`, and remove what does not belong there. |
| A check stalled or could not finish, or the state of the log could not be read. | Read the error in the server log; after a stall, restart the server. |
| Another copy of the server writes to the bucket. | Stop the extra one, then acknowledge once. |

Nothing is deleted from the log while it is not confirmed, so the database grows by the records written meanwhile. To end that: fix the repository, connect another one, stop using this one for the log, or give up cleaning the log.

## Reminders and silences

A notification goes out when an alert fires and when it resolves. While it keeps firing, a reminder repeats it every 24 hours. Resolved messages are always sent for the alert types a channel has chosen.

To work on a host without noise, silence its alerts: **Silence alerts** on the host page offers 1 hour, 1 day, 1 week or until you remove it. A silenced host sends no new notifications and no reminders, but its alerts stay visible, marked as silenced. An alert that fires during a silence is announced when the silence ends if it is still firing; if it resolves before that, nothing is sent. A resolved message is sent only for an alert that was announced before, even if the host is silenced by then. Over the API:

```sh
curl -X PUT -H "Authorization: Bearer $LODESTORE_TOKEN" -H 'Content-Type: application/json' \
  -d '{"duration": "day"}' https://lodestore.example.com/api/v1/hosts/$HOST_ID/silence
curl -X DELETE -H "Authorization: Bearer $LODESTORE_TOKEN" \
  https://lodestore.example.com/api/v1/hosts/$HOST_ID/silence
```

The durations are `hour`, `day`, `week` and `forever`. The token needs `alerts:write`.

## Channels

A channel is a place alerts are sent to. Add them under Settings, Notifications, or define them in the server configuration. Every channel has a list of alert types it receives (all of them by default) and an on/off switch. There is no routing by host, label or policy: an alert goes to every enabled channel that has its type checked.

| Type | What it needs |
|------|---------------|
| Telegram | Bot token from @BotFather and a chat id (a number, or `@channelname` for a public channel). |
| Slack | An incoming webhook URL. It must start with `https://`. |
| Email | SMTP host, port, security (`starttls` or `tls`), optional user name and password, a `from` address and the recipients. Without recipients the message goes to the email (Settings, Account) of the oldest administrator that is not disabled and has one. Plain SMTP without TLS is not supported. |
| Webhook | A URL and an optional secret. See [the webhook payload](#the-webhook-payload). |

A channel created in the web interface before 0.2 with every alert type checked also receives `snapshot_quarantined`, `repository_unavailable`, `agent_session_conflict` and `agent_certificate_rejected` after the update. A channel created in the web interface with every alert type checked also receives `source_instance_gone`, `guarantee_downgraded` and `host_key_changed`, and after the update to the version that adds `guest_unprotected` and `pve_plugin_missing`, those two as well, after the update to the version that adds `incremental_mismatch`, that one as well, and after the update to the version that adds the PostgreSQL WAL alerts, `wal_archive_failing`, `pg_wal_size`, `wal_chain_gap` and `wal_archive_conflict` as well, and after the update to the version that adds the audit log alerts, `audit_log_mismatch` and `audit_log_unconfirmed`. A channel with a chosen list is left as it is; check the new types yourself if you want them.

Use **Send test message** on a channel to check it end to end. The result of the last delivery is shown in the channel list. Secrets entered in the web interface are encrypted in the server database and are never shown again; leaving a secret field empty on edit keeps the saved one.

### Channels in server.yaml

Channels can live in `server.yaml` (`/etc/lodestore/server.yaml`, or the file named by `LODESTORE_CONFIG`), which suits Helm and GitOps. They show in the web interface read-only, marked **From server config**; **Send test message** works for them. Change them in the file and restart the server. A channel removed from the file is removed from the list at the next start. A channel made in the web interface cannot use the name of a channel from the file; the server refuses to start on such a clash.

Secrets are never written in this file. Each secret is a path to a file, as with `database_url_file`; a trailing newline is ignored and an empty file is an error.

```yaml
notifications:
  channels:
    - name: ops-telegram
      type: telegram
      bot_token_file: /etc/lodestore/channels/telegram-token
      chat_id: "-1001234567890"
    - name: ops-slack
      type: slack
      webhook_url_file: /etc/lodestore/channels/slack-url
      alerts: [backup_failed, check_failed]
    - name: ops-mail
      type: email
      smtp_host: smtp.example.com
      port: 587
      security: starttls
      username: lodestore
      password_file: /etc/lodestore/channels/smtp-password
      from: lodestore@example.com
      to: [ops@example.com]
    - name: ops-hook
      type: webhook
      url: https://hooks.example.com/lodestore
      secret_file: /etc/lodestore/channels/hook-secret
```

`allow_private_targets` sits next to `channels` and is `false` by default; see [Delivery and retries](#delivery-and-retries). `proxy` sits there too and is not set by default; see [Sending through a proxy](#sending-through-a-proxy).

| Field | Meaning |
|-------|---------|
| `name` | Required, unique. |
| `type` | `telegram`, `slack`, `email` or `webhook`. |
| `enabled` | `true` by default. |
| `alerts` | List of `backup_failed`, `no_recent_backup`, `agent_offline`, `check_failed`, `certificate_expiring`, `agent_update_failed`, `snapshot_quarantined`, `repository_unavailable`, `agent_session_conflict`, `agent_certificate_rejected`, `source_instance_gone`, `guarantee_downgraded`, `host_key_changed`, `guest_unprotected`, `pve_plugin_missing`, `incremental_mismatch`, `wal_archive_failing`, `pg_wal_size`, `wal_chain_gap`, `wal_archive_conflict`, `audit_log_mismatch`, `audit_log_unconfirmed`. All when left out; an empty list is an error. |
| `bot_token_file`, `chat_id` | Telegram. |
| `webhook_url_file` | Slack. |
| `smtp_host`, `port`, `security`, `username`, `password_file`, `from`, `to` | Email. `port` is `587` by default, `security` is `starttls` by default (`tls` for a connection that is encrypted from the start, usually port 465). |
| `url`, `secret_file` | Webhook. `secret_file` is optional and is sent as a Bearer token. |

An unknown field, a missing secret file or an invalid address stops the server at start with a message that names the channel. In Kubernetes, mount the secrets from a Kubernetes Secret and the file from the chart value `config`, see [Deploying with Helm](/docs/install/helm/#server-configuration-and-notification-channels).

### The webhook payload

The webhook sends the format of the Alertmanager webhook receiver, version 4, so an Alertmanager-compatible receiver (a chat bridge, an incident tool, a script written for Alertmanager) works without an adapter. Each request is a `POST` with `Content-Type: application/json` and holds one alert. With a secret, the request carries `Authorization: Bearer <secret>`.

```json
{
  "version": "4",
  "groupKey": "lodestore:9c1f6b0a47e2d385",
  "truncatedAlerts": 0,
  "status": "firing",
  "receiver": "ops-hook",
  "groupLabels": { "alertname": "LodestoreBackupFailed" },
  "commonLabels": {
    "alertname": "LodestoreBackupFailed",
    "host": "web-1",
    "host_id": "0192a7c4-52f6-7a3b-8c1d-6a1f3e9b2c10",
    "policy": "etc-and-home",
    "severity": "critical"
  },
  "commonAnnotations": {
    "summary": "Backup failed on web-1",
    "description": "Policy etc-and-home: permission denied: /etc/shadow."
  },
  "externalURL": "https://lodestore.example.com",
  "alerts": [
    {
      "status": "firing",
      "labels": {
        "alertname": "LodestoreBackupFailed",
        "host": "web-1",
        "host_id": "0192a7c4-52f6-7a3b-8c1d-6a1f3e9b2c10",
        "policy": "etc-and-home",
        "severity": "critical"
      },
      "annotations": {
        "summary": "Backup failed on web-1",
        "description": "Policy etc-and-home: permission denied: /etc/shadow."
      },
      "startsAt": "2026-10-19T02:14:07Z",
      "endsAt": "0001-01-01T00:00:00Z",
      "generatorURL": "https://lodestore.example.com/hosts/0192a7c4-52f6-7a3b-8c1d-6a1f3e9b2c10",
      "fingerprint": "9c1f6b0a47e2d385"
    }
  ]
}
```

- `status` is `firing` for a new alert and for a reminder, and `resolved` when the cause is gone. A resolved message has the real `endsAt`.
- `receiver` is the name of the channel. `fingerprint` and `groupKey` stay the same for the whole life of an alert, so a receiver can match a resolved message to the alert it closes.
- `labels.alertname` is `LodestoreBackupFailed`, `LodestoreNoRecentBackup`, `LodestoreAgentOffline`, `LodestoreCheckFailed`, `LodestoreCertificateExpiring`, `LodestoreAgentUpdateFailed`, `LodestoreSnapshotQuarantined`, `LodestoreRepositoryUnavailable`, `LodestoreAgentSessionConflict`, `LodestoreAgentCertificateRejected`, `LodestoreSourceInstanceGone`, `LodestoreGuaranteeDowngraded`, `LodestoreHostKeyChanged`, `LodestoreGuestUnprotected`, `LodestorePvePluginMissing`, `LodestoreIncrementalMismatch`, `LodestoreWalArchiveFailing`, `LodestorePgWalSize`, `LodestoreWalChainGap`, `LodestoreWalArchiveConflict`, `LodestoreAuditLogMismatch` or `LodestoreAuditLogUnconfirmed`, the same names as in the [Prometheus rules](/docs/reference/metrics/#importing-the-dashboard-and-the-rules). `severity` is `critical` or `warning`.
- Other labels depend on the type and are present only when they apply: `host` and `host_id`, `policy`, `repository` and `level` (a check), `cert` (`agent` or `grpc`).
- `annotations.summary` is the title shown in the web interface and `annotations.description` its detail line. For the alerts of a guest or database, the title names the source (for example "VM 101 · web") next to the host.
- A test message has `alertname` `LodestoreTest` and severity `info`.

The target is a receiver that accepts this body, not the API of Alertmanager itself, which expects a different request. If you run Prometheus, let Prometheus and Alertmanager raise alerts from the [rules](/docs/reference/metrics/#importing-the-dashboard-and-the-rules) instead.

## Delivery and retries

Notifications go through a queue, so a slow or broken channel never delays alert evaluation. A delivery that fails is tried again 1 minute, 5 minutes and 30 minutes later. After the fourth failed attempt it is marked failed and shown with its error in the channel list; the alert itself is not sent again before its next reminder. Sent deliveries are kept for 30 days; resolved alerts with their events, and failed deliveries, for 90 days.

Webhook, Slack and Telegram requests time out after 10 seconds and do not follow redirects. Webhook, Slack, Telegram and email refuse loopback, private, link-local and similar addresses, so a receiver on your own network needs `allow_private_targets: true` under `notifications:` in `server.yaml`. Some addresses stay refused with it: link-local (`169.254.0.0/16` and `fe80::/10`, which holds the metadata service of the clouds), the metadata addresses `100.100.100.200`, `192.0.0.192` and `fd00:ec2::254`, unspecified, multicast and broadcast addresses, `0.0.0.0/8` and `240.0.0.0/4`. An IPv6 address that carries an IPv4 address (mapped, SIIT, NAT64, 6to4 or Teredo) is judged by the IPv4 address in it. The server resolves the name itself and refuses an answer in these ranges; email connects to the address it checked. The error of a failed webhook or Slack request holds the HTTP status, never the body of the answer. Error messages never contain a secret.

### Sending through a proxy

The server ignores `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` for notifications, because a proxy would resolve names and bypass the address filter above. To send webhook, Slack and Telegram requests through a proxy, set one under `notifications:` in `server.yaml`:

```yaml
notifications:
  proxy: http://user:password@proxy.example.com:3128
```

The value is an `http://` or `https://` URL; the server refuses to start with anything else. The proxy then resolves the name of the target, so the server checks only the addresses written as numbers in a channel URL, and keeping the proxy from reaching private addresses is the proxy's job. Email does not go through the proxy and connects to the SMTP host directly. Restart the server after you change the value.

## Without any channel

Alerts always show on the Overview, and the REST API lists them (`GET /api/v1/alerts`, with `state` of `active`, `resolved` or `all`, and `GET /api/v1/alerts/count`). If you run Prometheus, the metric `lodestore_alerts_active` and the ready-made rules in [Metrics](/docs/reference/metrics/) give you the same alerts through Alertmanager.
