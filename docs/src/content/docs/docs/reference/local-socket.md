---
title: "Agent local socket"
description: "Stream a database dump to Lodestore through the agent's local unix socket, with no repository password or key on the host."
---
The agent listens on a unix socket so that a user on the host can hand it a stream, for example a database dump, without holding any repository password or key. The agent writes the stream to the repository with its own keys and reports the job to the server like any other backup.

`lode backup --stdin` uses this socket when no repository is configured (no `-r`, no `LODE_REPOSITORY`, no profile repository) and the socket exists. `--agent` and `--agent-socket <PATH>` select it explicitly.

```sh
set -o pipefail; sudo -u postgres pg_dump app | lode backup --stdin --name app.dump
```

`set -o pipefail` matters: when `pg_dump` fails, `lode` still sees a clean end of its input. Only the shell can tell the two apart.

## Socket

| Setting | Value |
| --- | --- |
| Path | `socket` in `/etc/lodestore/agent.yaml`, default `/run/lodestore/agent.sock` |
| Mode | `0660` |
| Owner | `root:lodestore` when the agent runs as root and the group `lodestore` exists |

Only root and members of the `lodestore` group can connect. A user outside the group gets a permission error from the kernel. If the agent cannot bind the socket it logs a warning and keeps running; backups driven by the server are not affected.

The agent reads the caller's user and group id from the connection (`SO_PEERCRED`) and records them on the job as `caller_uid` and `caller_gid`.

## Operations

For a user the socket offers one operation, `backup_stdin`. It cannot read data, start a file backup, run hooks or print keys or credentials. Anything else is answered with `error` / `unsupported` and the connection is closed.

The operations whose names start with `pve_` belong to the Proxmox VE backup provider of the agent; see [Proxmox provider operations](#proxmox-provider-operations). Nobody else needs them, and the agent refuses them to every caller that is not that provider.

## Protocol, version 1

Every message from the agent is one JSON object per line with `"v": 1` and a `"type"`.

### Request header

One line of JSON ending in `\n`, at most 4096 bytes including the newline. Unknown fields are rejected.

```json
{"v":1,"op":"backup_stdin","name":"app.dump","policy":null}
```

| Field | Meaning |
| --- | --- |
| `v` | Protocol version, `1` |
| `op` | `backup_stdin` |
| `name` | Name of the file inside the snapshot: 1 to 1024 bytes, no `/`, no NUL, not `.` or `..` |
| `policy` | Optional policy name; adds the tag `policy=<name>` to the snapshot. The agent does not check it. The server keeps the name on the job only when the policy is in the repository of the agent and selects this host, and checks that again when the job finishes. Otherwise the job runs without a policy, and the server refuses the snapshot with the tag `policy=<name>`: the job ends `failed` with `snapshot_policy_mismatch` and the snapshot is not linked to the job |

The header must arrive within 5 seconds. A connection that sends nothing in that time gets `bad_request` and is closed, so idle connections do not hold a connection slot for long. Root has 16 slots of its own for connections that have not sent their first line yet; every other caller shares another 16. A connection past them gets `busy`.

### Frames

After the header the client sends the data as frames: a `u32` big-endian length followed by that many bytes. A frame holds 1 to 1 048 576 bytes.

A frame of length 0 is the commit frame. It states that the stream is complete. Without it the agent does not write a snapshot, whatever the reason the data stopped: a closed connection, a killed `lode`, a failed producer. The job ends as `failed` with `stream_incomplete`. A stream of zero data frames followed by the commit frame is valid and produces a snapshot with an empty file.

### Replies

| `type` | Fields |
| --- | --- |
| `accepted` | `job_id` |
| `backup_progress` | `files_done`, `bytes_done`, `bytes_added`, `current_path`, `files_total`, `bytes_total`, `scan_done`, `bytes_processed`; at most once a second |
| `backup_summary` | `snapshot_id`, `incomplete`, `parent` (always `null`), `stats`, `errors_total`, `warnings_total` |
| `error` | `code`, `message` |

After `backup_summary` or `error` the agent closes the connection.

### Error codes

| Code | Meaning |
| --- | --- |
| `unsupported` | Unknown `op` or protocol version |
| `bad_request` | Malformed or oversized header, invalid `name` or `policy` |
| `busy` | Two streams are already being written; retry later |
| `stream_incomplete` | The stream ended without the commit frame, or a frame was invalid |
| `backup_failed` | The repository could not be opened or written, or the job was cancelled |

## Jobs

A stream is a job of its own on the host with source `cli`, a generated id, the stream name, the caller and the policy name from the header when there is one (`policy_name`). The server accepts the policy name only when the policy is in the repository of the agent and selects this host, when the job is created and again when it finishes; otherwise the job has no policy and a snapshot tagged with one is refused (`snapshot_policy_mismatch`). The server records a CLI job only for a stream: a job without a stream name is not recorded and the agent is told to forget it. A stream is not the policy's own run: its snapshot takes no retention slot and is never forgotten by retention, and it is not the policy's last successful backup for alerts, metrics or the anomaly baseline. A policy that sets `spec.retention.includeStdin: true` opts in, and its stdin snapshots then form a retention pool for each stream name (one pool per `--name`, not one shared pool), so they never push out scheduled or run-now snapshots or the snapshots of a stream of another name. A stdin snapshot is a snapshot of files: it competes for `latest` like any other `files` snapshot. It does not wait for file backups and runs while one is in progress; at most two streams run at the same time. The server keeps at most eight open CLI jobs per host and tells the agent to forget any it reports beyond that; a result that finished while the agent was offline is always accepted.

The job is stored on the agent. While the server is unreachable the job and its result are kept and reported after the agent reconnects. The snapshot appears under the host with its `stdin_name`. A snapshot written directly to the repository with `lode backup --stdin -r ...` appears after the next catalog sync.

The server signs the snapshot of a stream that went through the agent, after it has checked it like any other backup. The host in the signature comes from the agent's client certificate, not from the snapshot, so a stream written through one agent is never signed as another host's, and it counts as a signed snapshot in `latest`, in the host picker and in the last snapshot of the host. A snapshot written directly with `lode backup --stdin -r ...` is checked and signed by `lode` itself with the repository password in a repository the server has upgraded, and then shows as signed with the password, without a host. See [Snapshot provenance and `latest`](/docs/security/threat-model/#snapshot-provenance-and-latest).

A stream has a fixed time limit of 12 hours. A stream that is still being written after that is stopped and writes no snapshot (`time_limit`). The `maxRuntime` of the policy named in the header does not apply to it: the agent does not know the policies, and the limit is what lets garbage collection prove that no running backup references data about to be deleted. Backups that need longer than 12 hours have to run as policy jobs.

The snapshot written through the agent has no parent snapshot, because the agent cannot read the repository.

## Proxmox provider operations

On a Proxmox VE node the agent installs a backup provider (a Perl module that vzdump and `pct restore` load through the `lodestore` and `lodestore-verify` storages). The provider only passes messages: it holds no repository key and writes no backup data. The provider and the storage plugin find the socket in `LODESTORE_AGENT_SOCKET`, which the agent sets for the processes it starts, then in `socket` of `/etc/lodestore/agent.yaml`, then at `/run/lodestore/agent.sock`. The storage counts as active only while a connection to the socket succeeds, so a socket file left by a stopped agent does not. It talks to the agent over this socket with these operations:

| `op` | Called when | Fields besides `v` and `token` |
| --- | --- | --- |
| `pve_job_check` | vzdump starts a job for the storage | none |
| `pve_ct_open` | vzdump has prepared a container backup | `vmid`, `info` (what vzdump passes as `$info`: `directory`, `sources`, `backup-user-id`, and when present `bandwidth-limit`, `firewall-config`, `guest-uid`, `guest-rtime`, `cluster-id`) |
| `pve_ct_data` | vzdump hands over the container configuration | `config` (UTF-8 text), `excludes` |
| `pve_ct_finish` | vzdump ends the backup | `success`, `error` |
| `pve_vm_open` | vzdump asks which disks of a virtual machine can be read for their changes only (`backup_vm_query_incremental`) | `vmid`, `storeid` (`lodestore` or `lodestore-verify`), `devices` (the disks by the names PVE uses, each with its `size`) |
| `pve_vm_data` | vzdump hands over the configuration and the exports of the disks | `config` (UTF-8 text), `firewall` (UTF-8 text or `null`), `volumes` (for each disk `size`, `bitmap_mode`, `bitmap_name` and `nbd_path`) |
| `pve_vm_finish` | vzdump ends the backup | `success`, `error` |
| `pve_restore_config` | `pct restore` asks for the configuration of the snapshot (twice per restore) | `restore_id` |
| `pve_restore_open` | `pct restore` asks where the files are | `restore_id` |
| `pve_restore_close` | `pct restore` is done with the files | `restore_id` |
| `pve_restore_kind` | A restore asks which kind of guest the snapshot holds (`restore_get_mechanism`) | `restore_id` |
| `pve_restore_vm_init` | `qm create --archive` asks for the disks of a virtual machine snapshot | `restore_id` |
| `pve_restore_vm_volume_init` | `qm create --archive` is about to copy one disk | `restore_id`, `device` (the name PVE uses, such as `drive-scsi0`) |
| `pve_restore_vm_volume_cleanup` | `qm create --archive` is done with that disk | `restore_id`, `device` |
| `pve_restore_vm_cleanup` | The restore of the virtual machine ends | `restore_id` |

You do not call these operations. The agent serves them only when all of this holds:

- The caller is root (`SO_PEERCRED`).
- `token` is the token of a job the agent started, 64 lowercase hex digits. The agent gives it to the process it starts in the environment variable `LODESTORE_JOB_TOKEN`, one token per guest and per restore, and compares it in constant time. The token never appears in the agent's log, in a reply or in the provider's output.
- The token was issued for this `vmid`, or for this `restore_id`.
- The calling process descends from the process the agent started for the job.

A backup runs over one connection: `pve_ct_open`, then `pve_ct_data`, then `pve_ct_finish`; a virtual machine backup runs `pve_vm_open`, then `pve_vm_data`, then `pve_vm_finish` the same way, and a call of the other kind on the connection is `bad_request`. The agent answers `pve_ct_data` when it has finished reading the container, and `pve_ct_finish` when the snapshot is committed or dropped. A token opens one backup connection only. For a virtual machine the agent answers `pve_vm_open` with `modes`, `use` or `new` for each disk (`use` only when the bitmap of the disk can be trusted, see [ADR 0009](/docs/adr/0009-proxmox-vms/#the-decision)), and `pve_vm_data` when it has read every disk from the NBD exports, whose sockets are the ones of the backup access that qemu-server created for this virtual machine and no other. `pve_vm_finish` answers with `archive_size`. The disks go by the names PVE gives them (`drive-scsi0`, `drive-virtio1`, `drive-efidisk0`, and `drive-tpmstate0-backup` for the TPM), which the agent maps to `scsi0`, `virtio1`, `efidisk0` and `tpmstate0`; the other names, more than 64 disks and a disk of size 0 are refused with `bad_volume`. `bitmap_name` is `snapshot-access:{storeid}` of the connection for `new` and `reuse`, and absent for `none`. The restore operations each use a connection of their own, and the agent returns for `pve_restore_config` exactly the bytes it registered for the restore, so the two calls of one restore always agree. `pve_restore_kind` answers `kind`, `lxc` or `qemu`. For a virtual machine, `pve_restore_vm_init` answers `disks`, the size of each disk the restore writes by its PVE name, and `pve_restore_vm_volume_init` answers `path`, the `/dev/nbdN` the agent attached read-only for that disk; any other path is refused, by the agent and by the provider. One disk of a restore is open at a time: a second `pve_restore_vm_volume_init` before the cleanup of the first is `restore_volume_busy`. A `device` that is not a disk of the restore is `bad_request`. The reply never carries firewall rules: the snapshot's firewall configuration is not restored, because Proxmox VE writes whatever the provider returns for it into `/etc/pve/firewall/{vmid}.fw` without checking it.

### Messages

One JSON object per line, in both directions, at most 262 144 bytes per line. Every request carries `"v"`, the provider protocol version. The agent supports 1 to 3, and the provider of this version speaks 3. The operations for containers and `pve_restore_config`, `pve_restore_open`, `pve_restore_close` and `pve_restore_kind` work with all three, the backup of virtual machines needs 2, and `pve_restore_vm_init`, `pve_restore_vm_volume_init`, `pve_restore_vm_volume_cleanup` and `pve_restore_vm_cleanup` need 3. A request from a provider outside that range, or an operation from a provider older than it needs, is refused with `protocol_mismatch` and the text `run lodestore-agent pve install on this node`: update the plugin files of the node.

```json
{"v":3,"op":"pve_job_check","token":"<job token>"}
```

A reply is `{"ok":true,...}` or `{"ok":false,"code":"...","message":"..."}`. `pve_ct_finish` and `pve_vm_finish` answer with `archive_size`, `pve_restore_config` with `config`, `pve_restore_open` with `directory`, `pve_restore_kind` with `kind`, `pve_restore_vm_init` with `disks` and `pve_restore_vm_volume_init` with `path`. After a refusal, and after `pve_job_check`, `pve_ct_finish`, `pve_vm_finish` and the restore operations, the agent closes the connection.

The first line of a connection must arrive within 5 seconds, like the header of `backup_stdin`. At most 8 provider connections are served at the same time; a ninth gets `busy`. They count apart from the connections of `backup_stdin`. Only root gets a provider slot, and a caller that is not root cannot take one of the 16 slots root has for its first line, so no other member of the `lodestore` group can keep the provider out.

### Refusal codes

| Code | Meaning |
| --- | --- |
| `forbidden` | The caller is not root |
| `bad_token` | The token is malformed, unknown, no longer valid, or already used for a backup connection |
| `wrong_guest` | The token was issued for another guest or another restore |
| `wrong_storage` | A virtual machine backup names a storage other than `lodestore` and `lodestore-verify` |
| `bad_volume` | A disk of a virtual machine has a name PVE does not use, a size of 0 or over the limit, an unknown bitmap mode, a bitmap name that is not `snapshot-access:{storeid}` of this connection, an NBD socket outside the backup access of this virtual machine, or a set of disks that differs from the one `pve_vm_open` gave |
| `wrong_process` | The calling process is not part of the job |
| `protocol_mismatch` | The provider's protocol version is outside the supported range |
| `bad_request` | A malformed, missing or oversized field, a line over the limit, or a message out of order |
| `unsupported` | An unknown `pve_` operation |
| `busy` | Too many provider connections |
| `refused` | The agent declined the step; `message` says why |
| `aborted` | The job is no longer running on the agent |
| `restore_volume_busy` | Another disk of this virtual machine restore is still open |
| `restore_nbd_unavailable` | The node has no free `/dev/nbdN`, or the module `nbd` is not loaded, or it is loaded with `max_part` other than 0; the agent cannot load it |
| `restore_volume_timeout` | The restore job did not answer within 60 seconds |

A backup that does not come from Lodestore (the Proxmox VE GUI, Datacenter → Backup, a vzdump started by hand) has no token and fails in the provider with `backups to this storage are started by Lodestore; start this backup from Lodestore`. Deleting backups is refused too: the storage plugin answers `deletion is managed by the Lodestore server`, and the agent has no operation that deletes data.

## WAL archive socket

A second socket carries the write-ahead log files of a PostgreSQL cluster from the database to the agent. PostgreSQL does not talk to it directly: its `archive_command` runs the agent binary in client mode, and that process connects.

```ini
archive_mode = on
archive_command = '/usr/local/bin/lodestore-agent wal-archive %p %f'
```

`lodestore-agent wal-archive` runs as the database account, so it needs no key, no repository password and no access to `/etc/lodestore`. It opens the file it is given (`%p`, no symlink), connects to the socket, sends the file and exits `0` only when the agent answers `{"ok":true}`. Every other outcome, including a missing socket, a refusal, a timeout (60 seconds) or an internal error, exits `1`, so PostgreSQL keeps the file in `pg_wal` and tries again. It never exits with a code above 125 and never dies on a signal of its own making. `--socket <PATH>` is for tests only.

| Setting | Value |
| --- | --- |
| Path | `/run/lodestore/wal.sock` |
| Mode | `0660` |
| Owner | `root:<primary group of the postgres account>` when the agent runs as root |

The agent binds the socket only when the account `postgres` exists, and tries again on every discovery cycle (5 minutes) when the account is missing or the bind fails. It does not use `agent.sock` for WAL: the group `lodestore` and the account `postgres` stay apart.

### How the agent finds the cluster

The header names no cluster, and the agent would not believe one. The archiver starts `archive_command` in the data directory, so the agent reads the caller's process (`SO_PEERCRED`, then `/proc/<pid>/cwd`) and accepts the directory only if all of this holds:

- The directory is owned by the user id of the caller.
- `PG_VERSION` and `global/pg_control` in it are regular files (no symlinks are followed).
- The first eight bytes of `pg_control` are the system identifier of the cluster, and it is not 0.

Anything else is `unknown_cluster`. Reading `/proc/<pid>/cwd` of a process of another user needs `CAP_SYS_PTRACE`, which root on a host has; an agent in a container next to PostgreSQL needs it added (`--cap-add SYS_PTRACE`), or every file is `unknown_cluster`. No SQL login of the agent is involved, so a broken login, a changed password or a restart of the agent does not stop the archive.

The first accepted file of a system identifier pins it to the user id of the caller and to the data directory itself (its device and inode, not its path). A remount that changes the device number keeps the cluster when the path is the same, and a rename keeps it when the device is the same; a directory whose device and path both differ, such as a clone made by a filesystem snapshot, is another directory. From then on only that user, in that directory, archives for that system identifier: a file from another directory (a restored copy, a promoted replica, a clone) or from another user is `cluster_mismatch`, and nothing is written to the spool. The same directory under another path, after a rename or through a link, is still the same cluster. How to move a cluster to a new data directory is in [PITR for PostgreSQL](/docs/guides/postgresql-pitr/).

### Request

One line of JSON ending in `\n`, at most 1024 bytes, then exactly `size` bytes of the file. Unknown fields are refused.

```json
{"v":1,"op":"wal_archive","name":"000000010000000000000003","size":16777216,"mtime_ms":1760000000123}
```

| Field | Meaning |
| --- | --- |
| `v` | `1` |
| `op` | `wal_archive` |
| `name` | `%f`: a segment (24 upper-case hex digits), a `.partial` segment, `<8 hex>.history` or `<segment>.<8 hex>.backup`. Anything else, including lower case and a `/`, is `bad_name` |
| `size` | Bytes that follow. A segment and a `.partial` file must be as large as the segment size of the cluster, which the first accepted segment fixes (a power of two from 1 MiB to 1 GiB); a `.history` file is 1 byte to 1 MiB, a `.backup` file 1 byte to 64 KiB |
| `mtime_ms` | Modification time of the file; the agent keeps it on the spooled copy |

For a segment the agent checks the first page before it writes the rest: the long page header must carry the system identifier of the caller's cluster, the segment size, the address that the name says and a timeline that is not above the name's. A mismatch is `bad_header`.

### Answer

One line: `{"ok":true}` or `{"ok":false,"code":"...","message":"..."}`. The agent says `ok` only after the file is flushed to disk and sits under its name in the spool, and the spool directory is flushed too. A refused sender still gets the answer: the agent reads what it was sent for up to two seconds before it closes.

| Code | Meaning |
| --- | --- |
| `spool_full` | The spool holds `wal.spool_max_bytes` already, or the filesystem would be left with less than the larger of 10 % and 2 GiB free. PostgreSQL keeps the file in `pg_wal` |
| `bad_name` | The name is not a WAL archive name |
| `bad_size` | The size does not fit the kind of file or the segment size of the cluster |
| `bad_header` | The first page of a segment does not match the cluster or the name |
| `conflict` | A file of this name is in the spool, or was uploaded recently, with other contents |
| `unknown_cluster` | The caller's working directory is not a PostgreSQL data directory of the caller's user |
| `cluster_mismatch` | The spool already holds this system identifier for another data directory or another user. PostgreSQL keeps the file in `pg_wal` |
| `busy` | Eight connections are open already |
| `io` | The header or the file did not arrive whole and in time (the file has 120 seconds), a header field is unknown, or the spool holds something it should not |
| `version` | A protocol version or operation this agent does not know |

### Repeats and conflicts

PostgreSQL may send a file again after a crash or a timeout. The same bytes under the same name are a success, whether the first copy still waits in the spool or has been uploaded. The agent remembers the 4096 most recent uploaded names. Other bytes under a remembered name are a `conflict`: the agent keeps the first copy, counts the conflict and remembers the name. A name older than the 4096 most recent is taken as a new file; the server drops what it already has.
