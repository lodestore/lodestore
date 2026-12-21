---
title: PostgreSQL physical backups and WAL archiving
description: Back up whole PostgreSQL clusters with base backups and a continuous WAL archive, see the recovery window over the API, and turn the archive off safely.
---

A policy of type `postgres` with `mode: physical` backs up whole PostgreSQL clusters instead of single databases. The agent takes a base backup of the data directory and every tablespace on the schedule of the policy, and PostgreSQL hands each finished write-ahead log (WAL) file to the agent through `archive_command` all the time in between. Both go into the repository of the host. The server reads them back, checks them and works out the recovery window of each cluster: which base backups are restorable and up to which position the WAL reaches. Dumps of single databases are described in [PostgreSQL](/docs/guides/postgresql/); the source keys `postgres-cluster/<sysid>` and `postgres-wal/<sysid>` are in [ADR 0007](/docs/adr/0007-source-model/).

## Requirements

- The Lodestore agent on the host that runs PostgreSQL 15 to 18, installed as root with the install script, and a primary server: a standby is refused with `pg_standby_not_supported`.
- `wal_level` of `replica` or `logical`. A cluster with `minimal` is refused with `pg_wal_level_minimal`.
- The agent signs in to the cluster as for dumps, see [How the agent signs in](/docs/guides/postgresql/#how-the-agent-signs-in). A login of a [credentials file](/docs/guides/postgresql/#credentials) needs the rights to run `pg_backup_start` and `pg_backup_stop` and the role `pg_monitor`, which lets the agent read the archive settings and `pg_stat_archiver`.
- The agent binary under a path of letters, digits and `/ . _ - +` only, as the install script puts it (`/usr/local/bin/lodestore-agent`). Another path is refused with `pg_agent_path_unsupported`, because `archive_command` would need quoting.
- One policy with `mode: physical` per host. A second one fails the jobs of both with `pg_physical_policy_conflict` and makes the server refuse the WAL of the host.

The agent finds the cluster that calls it by reading the working directory of the archiver process, which belongs to the database account. Root on a host can do that. An agent that runs in a container next to PostgreSQL needs the capability `CAP_SYS_PTRACE` (`--cap-add SYS_PTRACE` for Docker) and a `/run/lodestore` directory; without the capability every WAL file is refused with `unknown_cluster`.

## Turning it on

Add a policy for the host:

```yaml
apiVersion: lodestore.io/v1alpha2
kind: BackupPolicy
metadata:
  name: pg-physical
spec:
  repository: main
  selector:
    matchLabels:
      role: db
  schedule:
    cron: "15 3 * * *"
  source:
    type: postgres
    mode: physical
  retention:
    keepDaily: 7
    keepWeekly: 4
```

`mode: physical` takes every cluster the agent finds on the host, one job per cluster, and refuses `databases`, `excludeDatabases` and `nonTransactional`. The schedule sets the base backups; WAL is archived continuously whatever the schedule says. See [Backup policies](/docs/guides/policies/#source-what-a-policy-backs-up).

The agent does not change the configuration of PostgreSQL and does not restart it. The first base backup of a cluster that does not archive through the agent fails with `pg_archive_not_configured`, and the error of the job shows the statements to run, built from the real path of the agent binary. On a host installed with the install script they are:

```sql
ALTER SYSTEM SET archive_mode = 'on';
ALTER SYSTEM SET archive_command = '/usr/local/bin/lodestore-agent wal-archive %p %f';
ALTER SYSTEM SET archive_timeout = '60s';
SELECT pg_reload_conf();
```

Take the lines from the error of the job, or from `archive.alter_system_lines` of the [recovery window](#the-recovery-window), rather than from this page: the path in `archive_command` must be the one of your agent. Run them as a superuser, then restart PostgreSQL, because `archive_mode` takes effect only after a restart. The next run of the policy takes the first base backup. A base backup is refused again with the same code while `archive_mode` is off, `archive_command` is not the agent's, `archive_library` is set or a change of these settings waits for a restart.

`lodestore-agent wal-archive` runs as the database account. It reads no key and no configuration of the agent: it passes the file to the agent over the socket `/run/lodestore/wal.sock` and exits `0` only when the agent has the file on disk. Every failure exits `1`, so PostgreSQL keeps the file in `pg_wal` and tries again. The protocol and the refusals are in [Local socket](/docs/reference/local-socket/#wal-archive-socket), the trust boundaries in the [threat model](/docs/security/threat-model/#postgresql-wal-archive).

## When a base backup is ready

A base backup is not usable without the WAL written while it ran. The agent therefore writes the snapshot of a base backup only after the segment that holds the end of the backup and the `.backup` file of the backup are in the repository, in a WAL batch that the server has accepted. The job waits for them up to the larger of `archive_timeout` and 60 seconds, plus 11 minutes, and then fails with `pg_base_wal_not_archived` without writing a snapshot. A green job means its base backup and the WAL that makes it consistent are both stored.

The agent reads every file of the data directory and of each tablespace again for each base backup. A symbolic link, a socket, a fifo or a device in the data directory or a tablespace, or a file the agent cannot read, fails the job with `pg_base_incomplete` and the first path, and no snapshot is written. A socket that PostgreSQL or another program puts inside the data directory counts too: move it out. The exceptions are the ones PostgreSQL makes itself: `pg_wal` may be a link to another directory (`initdb --waldir`), and the links in `pg_tblspc` are replaced by the tablespaces themselves. What a running server owns (`postmaster.pid`, the contents of `pg_wal`, `pg_replslot` and the other runtime directories) is left out.

The agent copies only what the account of the cluster could read itself. The data directory PostgreSQL names must belong to an account other than root, hold `PG_VERSION` and a `pg_control` with the system identifier of the job, and, once the WAL of the cluster is pinned (see [below](#the-spool-and-the-batches)), be the pinned directory of the pinned account; anything else fails the job with `pg_data_dir_untrusted` before a file is read. A tablespace or a config file that leads to a directory or a file of root or of another user, or that the account of the cluster cannot read, makes the base incomplete with `pg_base_incomplete`.

The server checks every snapshot it receives. A base backup or WAL batch whose layout breaks the rules fails the check of its job with `pg_base_malformed` or `wal_batch_malformed`, is not signed and does not count in the window. In the recovery window a base backup is `restorable`, `waiting_wal` while the WAL it needs has not arrived (also in a cluster with no WAL at all) or `broken`.

## The spool and the batches

The agent keeps each WAL file in its spool until it is in the repository. The spool is set in `/etc/lodestore/agent.yaml`:

```yaml
wal:
  spool_dir: /var/lib/lodestore/wal-spool
  spool_max_bytes: 8589934592
```

The keys, defaults and ranges are in [Installing the binary](/docs/install/binary/). Give the spool a filesystem of its own. On the filesystem of `pg_wal` a full spool also fills the disk PostgreSQL writes its WAL to; this is allowed, with a warning: a base backup logs `pg_spool_same_fs`, and the recovery window has `archive.spool_same_fs`. When the spool holds `spool_max_bytes`, or its filesystem would be left with less than the larger of 10 % and 2 GiB free, the agent refuses the next file with `spool_full`, and PostgreSQL keeps it in `pg_wal` and tries again. Nothing is lost while it waits; the [alerts](#alerts) tell you before `pg_wal` runs out of space.

The first file the agent accepts for a system identifier pins that cluster to the user id of the caller and to its data directory (the directory itself, by device and inode, not its path: a rename or a link at the same device, or a remount that changes the device number at the same path, does not matter; a clone made by a filesystem snapshot, which keeps the inode but changes both, is another directory). From then on a file with the same system identifier from another data directory or another user, such as a restored copy, a promoted replica or a clone, is refused with `cluster_mismatch`: PostgreSQL keeps it in `pg_wal`, and **WAL archive failing** is raised (`helper_refusing`). To move a cluster to a new data directory on purpose, wait until the spool of the old one is empty (`archive.spool_bytes` is `0` in the [recovery window](#the-recovery-window)), stop the agent, delete `<spool_dir>/<sysid>`, and start the agent again: the next file pins the new directory. A file whose header is wrong leaves no directory in the spool, the agent loads every cluster directory of the spool when it starts, and its limit of 64 clusters applies only to clusters it has not seen.

The agent uploads the spooled files of a cluster as a WAL batch, a snapshot of `postgres-wal/<sysid>`, when 64 MiB wait or the oldest file has waited 60 seconds, with at most 256 files and 4 GiB in one batch. Batches of one cluster are never made more often than once every 15 seconds: under heavy write load they grow, they do not come more often. A batch shows in **Jobs** with the source `wal`. A file leaves the spool only after the server has linked its batch in the catalog, so a refused or lost batch leaves the files for the next one. A batch the server holds no job of this host for is answered with `wal_not_linked`, and its files stay in the spool.

How much you can lose (the recovery point) is about `archive_timeout` plus the wait of the batch: with `archive_timeout = '60s'` a committed transaction is in the repository within about two minutes, and the agent stores no faster than its batches, at most once every 15 seconds. A busy cluster fills segments before `archive_timeout`, so its point is set by the batches. An idle cluster switches no segments and archives nothing new, which is not a failure.

## The recovery window

`GET /api/v1/hosts/{id}/postgres/{sysid}/recovery-window` shows what a cluster can be restored to, from the facts the server read itself:

```sh
curl -H "Authorization: Bearer $LODESTORE_TOKEN" \
  https://lodestore.example.com/api/v1/hosts/$HOST_ID/postgres/$SYSID/recovery-window
```

- `intervals`: stretches a restorable base backup reaches, from `start_lsn` to `end_lsn`. `max_target_lsn` is the highest position the server promises as a target: the start of the second-to-last segment of the interval, or `start_lsn`, where the base backup stopped, if that is later. The first record after a position can start in the last segment and run into the next one, so the last segment itself is not promised.
- `gaps`: holes in the archive after a restorable position, with the missing file and the reason: `missing_segment`, `conflict` when two batches hold different contents for one file, or `timeline_mismatch` when the first page of a file names a timeline that is not in the history or that cannot be there, such as its parent on a segment after the first one of the timeline.
- `bases`: every base backup with its state.
- `timeline` and `ambiguous_timeline`: the window follows the timeline whose data reaches furthest. When two timelines both have WAL of their own after they split, `ambiguous_timeline` is true and `leaves` lists both.
- `archive`: what the agent measured of the archiving of the cluster: whether the settings point at the agent, `alter_system_lines` when they do not, the number and age of `.ready` files, the size of `pg_wal` and the free space of its filesystem, the spool and the last refusals.

A WAL batch counts in the window only once the server has checked and signed it. A batch the server cannot check yet, for example because the storage is unreachable, is tried again every 10 minutes until the check runs; it does not fail after an hour, because the agent has already let go of its files. The server computes the window when it is read: by this endpoint and by retention after a base backup, from the newest facts. Writing a batch does not compute it, so a batch costs the same whatever the length of the stream. The alerts read the stored window and compute it again at most once a minute for each cluster.

The times of the window are approximate. A time is the moment PostgreSQL closed a WAL segment file, never a timestamp from inside the WAL, so use it to find a region, not an exact second. All fields are in the [API reference](/docs/reference/api/#recovery-window).

## Alerts

Four alerts watch the archive of each cluster, see [Alerts and notifications](/docs/guides/alerts/#postgresql-wal-archive):

- **WAL archive failing** (`wal_archive_failing`, critical): the archive is stuck: `.ready` files wait too long, the archiver keeps failing, files wait in the spool, the helper keeps being refused, or the agent cannot read the archive status. It is also raised as `archive_off` when `archive_mode` is off, `archive_command` is not the line of the agent or `archive_library` is set while a physical policy still covers the host, once the agent has accepted no file for longer than the threshold.
- **pg_wal running out of space** (`pg_wal_size`, warning): the filesystem of `pg_wal` has less than 20 % free.
- **WAL chain gap** (`wal_chain_gap`, warning): a WAL file is missing after the newest restorable base backup, or the newest base backup still waits for its WAL.
- **WAL archive conflict** (`wal_archive_conflict`, warning): a WAL file arrived twice with different contents, usually from a second cluster, such as a restored copy, archiving into the same repository.

## Retention

Retention of the policy applies to base backups only and runs after a base backup, not after a WAL batch. A base backup is forgotten only while the server counts it restorable. One that waits for WAL, is broken or has not been checked yet is never forgotten and takes no place among the backups the rules count, and the newest restorable base backup of the window is never forgotten, whatever the rules say. WAL batches are never forgotten in this version: the archive grows until WAL retention exists. See the [retention preview](/docs/reference/api/#retention-preview).

## Turning PITR off

Stop the archive before you change the policy, so that no WAL is left with nowhere to go:

1. In PostgreSQL, as a superuser, switch to a new segment so the current one is archived, and turn archiving off:

   ```sql
   SELECT pg_switch_wal();
   ALTER SYSTEM SET archive_mode = 'off';
   ALTER SYSTEM RESET archive_command;
   ```

   Wait until `pg_stat_archiver` shows the segment that `pg_switch_wal()` returned as `last_archived_wal`, then restart PostgreSQL. Do not only empty `archive_command`: with `archive_mode` on, PostgreSQL keeps every WAL file in `pg_wal` until a command is set again.
2. Wait until the spool of the agent is empty: `archive.spool_bytes` in the [recovery window](#the-recovery-window) is `0`. The agent measures it once a minute and needs the policy to accept the last batches.
3. Change or delete the policy. A policy without a schedule makes no base backups and still takes WAL, so removing the schedule alone does not stop the archive. While a WAL batch is open, deleting the policy answers `409`; try again a minute later.

Done within `alerts.wal_archive_failing_s` (15 minutes by default), these steps raise no alert. A physical policy left in place after the archive was turned off raises **WAL archive failing** (`archive_off`) once the threshold has passed, because nothing reaches the repository any more.

To remove the agent from such a host, follow these steps first. `install.sh --uninstall`, with or without `--purge`, refuses while the spool holds WAL that is not in the repository yet (a WAL file, or a batch on its way), or while `wal.spool_dir` in `/etc/lodestore/agent.yaml` cannot be read, and says so. After the steps the spool is empty and the uninstall goes ahead without `--force`, with a reminder about `archive_command`. `--force` removes the agent and keeps the spool; `--purge` deletes WAL that is not in the repository only with `--discard-wal`, which needs `--force` too. Without the steps, `archive_command` would name a binary that is gone, and PostgreSQL would keep its WAL in `pg_wal` with no agent left to report it.

## When pg_wal is about to fill the disk

Lodestore has no switch that drops WAL. If the archive cannot be fixed in time and the disk of `pg_wal` is about to fill up, you can tell PostgreSQL that every file is archived:

```sql
ALTER SYSTEM SET archive_command = '/bin/true';
SELECT pg_reload_conf();
```

PostgreSQL then removes the waiting files at the next checkpoint, and the WAL written meanwhile is gone for good. The chain breaks: the recovery window shows a `missing_segment` gap, and **WAL chain gap** is raised; while `/bin/true` stays in place for longer than the threshold, **WAL archive failing** (`archive_off`) is raised too. No position after the gap can be restored from the base backups before it. When the archive works again, set `archive_command` back to the line of the agent, reload, and run the policy by hand to take a new base backup; a new interval starts from it.

## Limits

- **Primary only.** A standby is refused, and `archive_mode = always` is not used.
- **Full base backups.** Every base backup reads every file again; the incremental backups of PostgreSQL 17 and later are not used.
- **`archive_command` only.** `archive_library` and `pg_receivewal` are not supported.
- **Long WAL records.** The window model does not cover a single WAL record longer than a whole segment.
- **Approximate times.** Times in the window are the closing times of segment files, see [above](#the-recovery-window).
- **Restore.** Restoring a cluster from these backups is not part of this release.
