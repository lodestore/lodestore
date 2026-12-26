---
title: "ADR 0009: Proxmox VE virtual machines"
description: "How Lodestore backs up Proxmox VE virtual machines through the Backup Provider API: the bitmap contract of a provider that resets on connect, the commit point, the snapshot layout, the consumer record, the chunk table digest, the verification read, the fleecing rule and the names that end up in buckets and configuration."
---
Status: Accepted
Date: 2026-11-27

## Context

Proxmox VE 9 offers a backup provider one way to take a virtual machine backup: the `nbd` mechanism of the Backup Provider API. vzdump sets up a backup access to a snapshot of the running VM (fleecing is required), and the provider reads each disk over one Unix socket with one NBD export per disk. The agent has writer keys only (`keys.rs`): it creates objects and deletes nothing.

The dirty bitmap of such a backup belongs to the provider storage, not to Lodestore. There is one bitmap per disk and per `target-id`, which is `snapshot-access:{storeid}`. Proxmox VE decides at every connection whether the bitmap is reused (`reuse`), created (`new`) or absent (`none`), and a successful teardown resets it. On a reused export only the dirty areas can be read, and block status outside them fails; the clean areas must come from the parent snapshot. [ADR 0007](/docs/adr/0007-source-model/) supports one way of managing bitmaps, the rotation of phase 22.1, and leaves managers that reset on connect to this phase: "needs a contract of its own". This ADR is that contract.

The contract rests on the sources of `pve-manager` (`VZDump.pm`, `VZDump/QemuServer.pm`), `pve-qemu-server`, `pve-storage` and the `pve-qemu` patch series (the patches are cited by their number: `0015`, `0036`, `0042`), and on the nested lab of [ADR 0008](/docs/adr/0008-proxmox-integration/). A statement about Proxmox VE that the lab or the sources did not establish is marked as an assumption, together with the test that checks it.

A silent wrong increment is the one failure that cannot be tolerated: a snapshot that restores to a disk that never existed. Everything here fails towards a full read. The snapshot layout, the metadata keys, the codes of `full_reason`, the consumer record and the public names are one-way: they end up in buckets, in the cluster file system of the users and in their configuration. They are fixed here before any code writes them, and changed only by a new ADR.

## Decision

### Mechanism and job

One job is one VM. The agent spawns, without a shell,

```
vzdump {vmid} --storage lodestore --mode snapshot --fleecing enabled=1,storage={S} --remove 0 --protected 0
```

with the job token of [ADR 0008](/docs/adr/0008-proxmox-integration/#job-start-rule). A verification job is the same command with `--storage lodestore-verify`. Lodestore never stops a VM (the mode is always `snapshot`); a stopped VM is started by vzdump in a prelaunch state and backed up as such (see "Stopped VM, TPM, EFI and cloud-init").

Fleecing needs a storage. The key `pve.fleecing_storage` of `agent.yaml` names it and wins when set. Without the key the storage is the one that holds every disk of the VM, `efidisk0` and `tpmstate0` included, if it has the content type `images`. When the disks sit on several storages and the key is not set, the job fails with `vm_fleecing_storage` and a message that names the key. The CLI always passes the storage explicitly, so the setting of the node's `vzdump.conf` does not matter.

The provider stores nothing itself. Its operations on the agent socket are `pve_vm_open`, `pve_vm_data` and `pve_vm_finish`, the counterparts of the container operations of ADR 0008. `backup_vm_query_incremental` asks the agent for the bitmap mode of every disk; `backup_vm` hands over the socket and the exports; `backup_cleanup` reports the result.

### Commit point

The snapshot is committed, the markers are set and the consumer record is written in the handler of `backup_cleanup(success=1)`, before the provider answers OK to vzdump. The order is fixed: `Commit`, `AddMarkers`, `WriteRecord`, `DropMarkers`, `ReplyOk`. The state machine `VmRun` (plan 05 of the phase) enforces it, and the agent and the differential model execute the same one. Teardown of the backup access, which resets the bitmap, runs only after the OK, and only with success: an error answer leaves the bitmap with the writes of the failed run in it. The success of teardown is that of the whole task, not of `backup_vm`: `backup_cleanup(success=1)` runs inside the eval of the task (`pve-manager` 9.3.1 `PVE/VZDump.pm:1268`), an error of it or of a later step sets `$task->{err}` (`:1278`) before the plugin cleanup (`:1290`), and that cleanup calls `backup-access-teardown` with `success = $info->{success} && !$task->{err}` (`qemu-server` 9.2.24 `src/PVE/VZDump/QemuServer.pm:1336`; `$info->{success}` is set only after `backup_vm` returns, `:1701`). Both lines are in every version this ADR supports: `pve-manager` 9.2.33, the minimum of ADR 0008, has them and depends on `qemu-server` 9.2.21 or later, which has them too.

The bitmap is therefore always equal to the changes since the parent of the record, or a superset of them. The table shows where a failure can fall.

| Where it failed | Record | Bitmap | Next run |
|-----------------|--------|--------|----------|
| Before the commit | the old one | accumulated since the old parent, plus the failed run | increment from the old parent |
| After the commit, before the record | the old one | as above | increment from the old parent; the snapshot is an orphan |
| After the record, before the OK | the new one | not reset: it holds the writes since the old parent, a superset of those since the new one | increment from the new parent (a superset is read; extra chunks are only extra reads) |
| After the OK (hook `backup-end`) | the new one | not reset: the failed hook fails the task and teardown gets `success=0`, so it holds the writes since the old parent, a superset | increment from the new parent (a superset is read); the job ends with a warning and reports the snapshot |

The server is not waited for. PVE learns about success without the server confirming the snapshot signature; the parent is checked in the next run (see "Parent table from the server").

### Snapshot layout and metadata

A VM snapshot is an ordinary tree. The layout is final:

- `/disks/{device}`: the disk image layout of [ADR 0007](/docs/adr/0007-source-model/) (segments of 256 GiB, chunks of 4 MiB), one per disk. `{device}` is the canonical device name: `scsiN`, `virtioN`, `sataN`, `ideN`, `efidisk0`, `tpmstate0`.
- `/config/qemu-server.conf` and `/config/qemu-server.fw`: the configuration and the firewall file as vzdump delivers them, each at most 64 KiB.
- `/config/disks`: a protobuf `VmDisks` of at most 64 KiB with one entry per disk in the order of the configuration, `efidisk0` and `tpmstate0` last. An entry carries the name, the size, the read mode, the `full_reason`, `bytes_read`, `bytes_new` and the result of the verification comparison: `verification`, `verification_snapshot`, `checked`, `total`.
- `Snapshot.paths` is `["/disks"]`. `Snapshot.parent` is the parent when at least one disk is an increment.

The metadata keys are `vm_layout` (`1`), `chunk_size` (the existing key of the image layout), `vm_mode` (`snapshot` or `stop`), `vm_fs_freeze` (`frozen`, `failed`, `disabled`, `no_agent`, `stopped`), `vm_uuid` (the SMBIOS uuid of the VM) and `vmgenid` (as in the configuration). `vm_uuid` and `vmgenid` are the keys that ADR 0007 reserved. A VM has up to 64 disks (`MAX_VM_DISKS`); the disk keys of the metadata do not scale to that many (`disk_{h}_size` and the rest are limited by the 32 entries of the metadata), so a reader checks the segments against `/config/disks`, not against `disk_{h}_size`.

The new codes of `full_reason` are `bitmap_recreated`, `bitmap_other_consumer`, `vm_stopped`, `verification`, `tpm_state`, `parent_unverified`, `parent_unreliable`, `unaligned_dirty`, `vm_state_loaded`, `record_changed` and `disk_shared`. The codes of phase 22.1 stay as they are: `no_bitmap`, `bitmap_missing`, `no_state`, `state_unreadable`, `no_parent`, `parent_not_newest`, `parent_unreadable`, `name_changed`, `gen_mismatch`, `size_changed` and `source_changed`. The image path (`lode backup` of an NBD export) recognises only the eleven codes of 22.1; a VM code in the metadata of an image is an error. `no_bitmap` is used when PVE answers `none`; `state_unreadable` when the record or QMP cannot be read; `source_changed` when the VM was recreated under the same VMID; `no_parent` for a first backup or a disk the record does not list; `parent_not_newest` when the parent is not the newest snapshot of the instance; `size_changed` when the size of the disk differs from the record.

The snapshot of a verification read is an ordinary snapshot of the VM, every disk with `full_reason = verification`. Retention counts it as any snapshot.

### Consumer record

The consumer of the bitmap is whoever made the last backup that reset it. The record names it. It is the file `/etc/pve/priv/lodestore/vm/{vmid}.json` in pmxcfs: shared by the cluster, so the agent of the node a VM migrated to sees it. The directory `priv/` is readable by root only; an ordinary file under `/etc/pve` is readable by the group `www-data` (R15 of the review).

The file is canonical JSON with the fields `v` (`1`), `key` (the instance key), `repository` (the id), `policy` (the name), `storage` (the storeid), `snapshot` (the consumer X), `disks` (`name`, `size`, `table` for each disk), `pending` (`snapshot` and `disks` of the verification read F) and `restart` (the `full_reason` the next run must apply to all disks; only a code a run writes: `parent_unreliable`, `state_unreadable`, `size_changed`, `unaligned_dirty`, `parent_unverified` or `bitmap_recreated`). It is at most 64 KiB. An unknown version or a file that does not parse means a full read (`state_unreadable`).

A write rereads the file, compares it with the bytes read under the lock, writes a temporary file in the same directory and renames it. There is no compare-and-swap in pmxcfs: the comparison is a safety net, not the guarantee. The guarantee is the lock of the VM that vzdump holds. `lock_vm` (`VZDump.pm:1058`) is taken before `backup_vm_query_incremental`, and `backup_cleanup`, where the record is written, runs before `unlock_vm` (`VZDump.pm:1283-1284`). A lock is an entry in pmxcfs in the total order of corosync, so a read after it sees the record written on another node. Every writer of the record (an ordinary run, a failed run that sets `restart`, a verification run) works under this lock, and any later writer, the cleanup of records of VMs that are gone (R15) included, has to take it.

The cluster is one zone of trust: root on any node can edit the record, as it can edit the plugin files (ADR 0008). A record of a VM that is gone stays; a new VM with the same VMID has another key, which is `source_changed`. Cleaning old records is a todo.

### Chunk table digest

The record holds, for every disk, a digest of the chunk table of the consumer. It is BLAKE3 in `derive_key` mode with the context `lodestore 2026-11-27 vm chunk table v1`, over the size of the disk (u64, little-endian) and the entries of the table in order: the byte `0` for a hole, the byte `1` and the 32 bytes of the chunk id for data. It is computed as a stream (`TableDigest`), so a table never has to be held in memory. The golden vector is `vm-binding-vectors.json`.

### Device names

PVE passes `backup_vm_query_incremental` and `$volumes` the keys `drive-{dev}`; the TPM is `drive-tpmstate0-backup` (`VZDump/QemuServer.pm:156,161`), and the NBD export carries the same string. One function, `vm::device_from_pve`, maps it to the canonical name: `drive-(scsi|virtio|sata|ide)N` within the limits of PVE (scsi 0 to 30, virtio 0 to 15, sata 0 to 5, ide 0 to 3), `drive-efidisk0`, `drive-tpmstate0-backup`; anything else is refused with `bad_volume`. The record, `/config/disks`, `/disks/{device}` and the decision use the canonical name only; the export is opened with the string PVE gave.

### VM state from a snapshot or hibernation

The bitmap of the provider is saved in the vmstate. `qm snapshot --vmstate 1` calls `set_migration_caps` with `dirty-bitmaps` before `savevm-start` (`QemuConfig.pm:348-349`, `QemuMigrate/Helpers.pm:116-131`), hibernation does the same (`RunState.pm:76`), and `qm rollback` and the resume start QEMU with `-loadstate`, where patch `0015` brings the bitmap back. The record in pmxcfs is not rolled back. Without a defence, a rollback to a snapshot taken before backup Y gives `reuse` from Y with the bitmap as it was before Y: a silent corruption.

The defence is a disabled marker bitmap, `lodestore-consumer-{X}`, that travels in the vmstate with the main one. In `pve_vm_open`, before the backup access is set up, the agent reads through QMP (`query-named-block-nodes`) the node on which the main bitmap `snapshot-access:lodestore` of each disk lives: the first node down the `file` chain from the throttle node `drive-{dev}` that carries it, or, when it is not there yet, the node directly under the throttle (as `get_node_name_below_throttle`). The agent remembers the name at that point and does not search again at the commit. Reason (R2-01): setting up the access inserts a copy-before-write filter above this node (`bdrv_insert_node(di->bs, ...)`, `0036:271`); the main bitmap stays on `di->bs` (`0042:220,483-485`), and the node below the throttle at the commit is already the filter, with an automatic name `#blockN`, which teardown removes (`0042:617-619`) together with everything on it.

At the commit the agent adds the disabled bitmap `lodestore-consumer-{X}` of the maximal granularity to the remembered node and removes the earlier consumer markers from it. Before adding it, it checks that the main bitmap is on the node and the name does not start with `#`; otherwise the marker fails, and the record gets `restart = state_unreadable` (the job still succeeds).

An increment requires exactly one bitmap with the prefix `lodestore-consumer-` on the node of the disk, and it must be the marker of the snapshot of the record (R2-03: a stale marker after a failed removal does not allow an increment from an old record). A main bitmap without the marker, or more than one consumer marker, is `vm_state_loaded`. No main bitmap is `bitmap_recreated`. QMP that cannot be read is `state_unreadable`. Any failure here is a full read.

A disk the agent answers `new` for loses its main bitmap when the access is set up: Proxmox VE starts another one. `pve-qemu` marks every block of a new bitmap dirty (`0042:491`), so a failed run leaves a superset. Where the agent can act it does not rely on that (the paths that write nothing are listed below): the marker of the previous consumer would vouch for a bitmap it never saw, and with a bitmap that holds only the writes since the setup the next run would read an increment that misses the changes before it. So after `pve_vm_open` and before the access is set up, the agent removes every marker (`lodestore-consumer-*` and `lodestore-pending-*`) from the node of each disk in `VmRun::recreated()`; the next run of such a disk is `vm_state_loaded` until a run commits. If the monitor cannot be read, or the markers of a recorded disk cannot be removed, the job stops with `vm_marker_failed` before Proxmox VE sets anything up. The differential model finds this as a silent corruption without the step (`vm_props_keep_markers_on_new_is_caught`).

When the agent answers `use` and Proxmox VE finds no bitmap on the node at setup, it starts one as well (`missing-recreated`, `0042:483-494`), and `pve_vm_data` reports `new`: the disk is read in full (`bitmap_recreated`). Before it reads, the agent removes the markers of each disk in `VmRun::recreated_anyway()`, and the job stops with `vm_marker_failed` when it cannot. A run that then ends without a commit, through a read error, a cancel, the time limit, or a failed seal or commit, also writes `restart = bitmap_recreated` into the record. A run that ends between `pve_vm_open` and `pve_vm_data` after a `use` cannot know whether the bitmap was kept and writes `restart = state_unreadable`. The model checks both steps (`vm_props_scenario_recreated_on_use_then_failure`, `vm_props_keep_markers_on_recreate_is_caught`; its new bitmaps start empty, stricter than `0042`). Four paths write no `restart`, and on them the guarantee rests on `0042:491` (`pve-qemu` 11.1.3), which marks every block of a bitmap that Proxmox VE started anew dirty: a crash of the agent between the setup and `pve_vm_data`; vzdump killed before `backup_vm` (the agent sees the abort and the exit of the child, but does not abandon the run); a refusal of the data call itself (a bad volume ends the run without a later write); and a double failure in which removing the markers and writing the record both fail. A marker may then stay next to a bitmap that `0042` marked dirty in full, and the next increment reads the whole disk. This is the superset of the failure table, not a check by the agent, and the model, whose new bitmaps start empty, does not cover these paths. Closing them in the agent is open (a todo).

Whether QEMU runs is checked again in `pve_vm_open`, under the lock of vzdump. A VM that was stopped when the job was checked and runs at `pve_vm_open` (resumed while the parent tables were fetched) is still `vm_stopped`, but its markers are read and removed like those of any disk answered `new`.

The statement of ADR 0008 that stop and start gives `new` is true for a cold start and not for a start from a saved state. ADR 0008 is amended by a reference (plan 16 of the phase).

### Decision under the lock

vzdump takes the VM lock (`lock: backup`, cluster wide) before `backup_vm_query_incremental`. The agent fetches the record and the parent tables early, because the check on the server can take up to ten minutes, but it decides in `pve_vm_open`, when the lock is held. It rereads the record and requires byte equality with the one the tables were requested for; otherwise every disk is `record_changed`. In `pve_vm_finish(1)`, before the write, the bytes are compared again with those of `pve_vm_open`. The comparison is a safety net; the lock of the VM is the guarantee (see "Consumer record"). The order of the steps of a job is the pure state machine `VmRun`.

### The decision

One function, `vm_binding::decide_vm`, in two steps: before vzdump (pre) and after PVE has answered (post). The reasons apply in this order.

Pre:

1. `tpm_state`: the disk is `tpmstate0`.
2. `verification`: the job is a verification job.
3. `vm_stopped`: the VM is not running.
4. `no_parent`: there is no record.
5. `state_unreadable`: the record cannot be read.
6. `record_changed`: the record is not the one the tables were requested for.
7. the code in `restart`.
8. `source_changed`: the key of the record differs from the key of the job.
9. `bitmap_other_consumer`: the repository, the policy or the storeid of the record differs from the job.
10. `no_parent`: the disk is not in the record.
11. `disk_shared`.
12. the state of the bitmap on the node: `state_unreadable`, `bitmap_recreated` or `vm_state_loaded`.
13. the answer of the server: `parent_unverified`, `parent_unreliable`, `parent_not_newest`; a digest of the table that differs from the record is `parent_unverified`.
14. `size_changed`: the size of `block-node-size` differs from the size in the record or in the table (D-05: the agent compares the size and does not trust `reuse`, which PVE reports after an online resize with the grown area clean).

Post:

- `backup mode: stop` is `vm_stopped`.
- PVE returned `new` where the agent asked for `use` is `bitmap_recreated` (D-04: a full read after a restart of the VM is accepted as it is).
- `none` is `no_bitmap`.
- `reuse` with another size, or `reuse` where the agent answered `new`, fails the job with `restart` set (R11): on a reused export nothing outside the dirty areas can be read, so there is no attempt at `base:allocation`.

The agent answers PVE `use` only for `Use`, `new` for every full read, omits the TPM (no bitmap) and answers `{}` in a verification job. Any failure of the incremental path before the OK (a partly dirty chunk, `unaligned_dirty`; a chunk of the parent outside the index, `parent_unverified`; a read error, `state_unreadable`) writes `restart` before the job answers with an error, so a run does not fail every time (R11). A run with a bitmap Proxmox VE replaced after a `use` writes `restart` too, except on the four paths listed in "VM state from a snapshot or hibernation". Clocks play no part anywhere: a foreign connection with skewed clocks either wrote itself as the consumer (a full read, `bitmap_other_consumer`) or failed (the bitmap is a superset).

### Shared and passthrough disks

A volume that something other than this QEMU writes loses writes systematically. The agent reads such a disk in full (`disk_shared`): a passthrough path, a volume whose name has another VMID as the owner, the same volid in the configuration of another guest of the cluster. The walk of the configurations is bounded; exceeding the bound counts the disk as shared.

### Parent table from the server

A new gRPC call, `ParentTable`, returns the chunk table of a snapshot. The rules are one pure function, `vm_binding::parent_verdict`, called by the server and by the model. The server returns the table of X only when X is in the catalog of this repository; the key of X equals the key of the job (the host may differ: a migration inside the cluster); the pinned cluster of the requesting host equals the pinned cluster of the host of X and the cluster in the key (R10: the cluster of a host is pinned at the first scan and changes only by enrollment again); the policy of X is the policy of the job; X is signed (an unsigned one is checked on demand within a time limit); no disk of X is marked unreliable; and X is the newest snapshot of (repository, policy, key) by the order in which the server received them, among snapshots that came from jobs, verification snapshots excluded. A snapshot found only by catalog sync is never a parent, and the manifest time plays no part. For `pending` F the same checks apply, except "newest".

The agent accepts `head` only with the same disks and sizes as the record and compares the digest of each table with the record. Memory is bounded (R7): the agent writes the tables to temporary files in `state_dir` with the digest computed on the fly and reads them as a stream; the writer holds the table of one disk being read; the server holds the tree of one disk per request and limits the number of concurrent streams. One agent gets one request at a time, from the wait for a parent's verification to the end of its stream; the number of requests waiting for a verification is limited too; and a stream whose batch the agent does not take within 60 seconds is dropped, which the agent sees as a table shorter than its head. The format puts the segments of a disk into one tree, so the server cannot read less than one disk.

### Fleecing space

By default fleecing lives on the storage of the disks, and on LVM-thin and ZFS that is a pool shared with every guest of the node; a full pool is an error for all of them. Before vzdump the agent checks the free space of the chosen storage (`pvesm status`, and for LVM-thin the metadata from `lvs`) and refuses with `vm_fleecing_no_space` when less than the larger of 10 % of the pool and the total size of the disks of the VM would remain, or when the metadata of a thin pool is more than 90 % used. The docs recommend a storage of its own for fleecing.

### Verification read

An increment can be wrong in a way no check of the chain sees: the bitmap missed a write. A periodic read of the whole disk, compared with what the increments say, finds it.

The server queues a verification job when some disk has had `verify_every` increments in a row after its last full read and the last snapshot is not a verification one, and queues an ordinary run of the instance right after it accepts the verification snapshot (R4: the window [x, x'] shrinks to two backups). The default of `verify_every` is 7, a policy field with the range 1 to 100. A verification read is a full read of every disk, so it starts the count again. A planned run counts the planned snapshots only, and the run after a verification read is manual when the read was: a read adds a second snapshot, and manual runs must not push planned snapshots out of `keepLast`. The decision is made when the job is assigned and kept in the stored spec of the job, where the role of the snapshot it writes is read from. A verification job fails with `vm_verify_storage_missing` before vzdump starts when `storage.cfg` has no `lodestore-verify` section; the next run is then an ordinary one, so a node that cannot run the read still backs up.

The read goes through a second PVE storage, `lodestore-verify`, with its own `target-id` and so its own bitmap. The main bitmap is not touched (A1, checked against the sources: the name of the bitmap is the `target_id`, `none` and `new` free only the bitmap of their own target, a background bitmap is created only for `di->bitmap` of the own target; `0042:458-518`; the end-to-end test `vm_verify_match` confirms it). The snapshot F is written by a full read.

At the commit of F the agent adds to each disk, on the node of the main bitmap remembered in `pve_vm_open`, a disabled marker `lodestore-pending-{F}`, and writes the record with the consumer X unchanged and `pending = F`. The next ordinary increment x' from X compares, for every chunk i that x' took from X as clean, F[i] with X[i], and only if the marker `lodestore-pending-{F}` is on the node of the disk. Without it the result of the disk is `inconclusive`. A normal commit of x' removes the verification markers.

Why there are no false alarms: a chunk that is clean on [x, x'] is clean on [x, t_F] too, because t_F lies in the interval. Why the marker is needed (R2-02): a rollback to a snapshot with RAM, taken after X and before F, brings back the marker of X and a bitmap without the writes after the snapshot. x' then legitimately goes as an increment from X, but the disk is no longer the one F read, and the comparison would raise a false `incremental_mismatch`. The marker of F was set after that snapshot and is not in its vmstate, so the rollback removes it. The order "increment first, full read after" would give false alarms of its own, since a legitimate change between the two reads would look like a miss.

Only the part unchanged since F is checked: a gap in a chunk that the guest rewrote later affects only the older snapshots of the chain. The result therefore carries `checked` and `total`, and with less than half checked it is `partial` and does not close the alert (R4). The result is written into `/config/disks` of the snapshot x' (R5), so the server takes it from the bucket and needs no job report.

A mismatch raises `incremental_mismatch` and marks the disks of the chain unreliable, from the last full read of the disk to x' inclusive. Safe alternatives are F and the full read at the base of the chain, while they are still in the catalog. The record gets `restart = parent_unreliable`. A snapshot with a full read `parent_unreliable` and no mismatch known to the server raises the alert itself (the safety net of R5). Nothing is deleted and retention is unchanged: the verification snapshot is an ordinary snapshot and takes a slot. A restart of the VM, a change of consumer or size, or a missing marker `lodestore-pending-{F}` between F and x' makes the check `inconclusive` and leaves the alert as it is. The alert closes with the next `matched` result for the same (policy, key, disk) on any host, and is silenced like any alert. It is one alert per (policy, key), whatever host carried the result: a mismatch seen on another node keeps the same alert, and revoking the host closes nothing. The server keeps the newest decided result and the newest `parent_unreliable` full read of each disk apart from the snapshot rows, so retention forgetting those snapshots closes nothing either.

The server reads `/config/disks` of each verified snapshot of a VM. A snapshot whose disks it cannot read because the repository is unavailable is not taken as having no result: it is retried from the maintenance loop until its disks are recorded, and only a snapshot that does not open as a VM is given up. A snapshot of the chain whose disks are not recorded when a mismatch marks the chain is marked unreliable as a whole, the walk goes on past it as if it were an increment, and its disks take the mark when they are recorded. Until then, the count of increments towards the next verification read counts it as an increment of every disk.

### What the guarantee covers

An increment never silently diverges from a full read: that is proved for writes that go through QEMU (the model of plan 07, the end-to-end tests of plan 12). Writes that bypass QEMU, `dd` into a volume or a storage rolled back outside PVE, are not seen by a bitmap; the verification read finds them at the latest after `verify_every` increments. A known limit (R2-10): `disk_shared` is evaluated at the start of a job, so a volume that was attached to another VM, written and detached between two backups is not seen as shared by the next run. That too is a write around this QEMU, and only the verification read catches it.

Two assumptions are open. A6, a live migration with writes during mirroring, is checked by the end-to-end test `vm_migrate`; if it is wrong, the next verification read raises `incremental_mismatch` loudly. `qm disk move` changes the node by the sources, PVE answers `missing-recreated`, which is `new`, and the disk is read in full; the end-to-end test `vm_disk_move` confirms it.

Ceph (D-15): the end-to-end run makes one attempt with a Ceph storage, and its outcome goes into the support matrix of the docs, whichever way it falls. The contract does not depend on the storage type; it depends on the NBD export that PVE offers.

### Two policies on one VM

Allowed. Only the consumer of the record gets an increment, and two policies that alternate give full reads (`bitmap_other_consumer`). A storage per repository is deferred.

### Migration

The record in pmxcfs and `reuse` after a live migration give an increment on the new node. The retention group is new on the new host and the old host's instance is `source_instance_gone`, as in ADR 0007, with no amendment: only the chain of increments, retention, `latest` and the alerts continue as ADR 0007 defines them.

### Stopped VM, TPM, EFI and cloud-init

A stopped VM is backed up with `vm_mode = stop` and every disk `vm_stopped`. `tpmstate0` (the export `drive-tpmstate0-backup`) is read in full every time. `efidisk0` is an ordinary disk. A cloud-init disk is not passed by vzdump; PVE creates it again at restore (see [Restore](#restore)).

### Restore

A whole virtual machine is restored through the same provider with the `qemu-img` mechanism. The agent starts `qm`, as it starts `pct` for a container (ADR 0008), and runs `qemu-nbd` for each disk.

A new virtual machine:

```
qm create {vmid} --archive lodestore:backup/restore/{restore_id} --start 0 --onboot 0 --unique 1
```

Replacing an existing one uses `--force 1` without `--unique`, and `--allow-identity-mismatch 1` under the rule of ADR 0008 (both uids exist and differ). `qm restore` is not used because it has no `--onboot`. No storage option is passed, because `--storage` overrides the storage of every disk and would defeat the per-disk placement described below. `--live-restore` is not offered; the provider API has no support for it.

The provider answers `restore_get_mechanism` with `qemu-img` and `qemu` for a snapshot of a VM (`pve_restore_kind` tells it which kind of guest the snapshot holds), `restore_vm_init` with the size of every disk from `/config/disks`, and `restore_vm_volume_init` with the path of a block device. PVE takes the source of each disk with `stat`, so a URI does not pass. The agent serves the decrypted disk on a Unix socket in a directory of mode 0700 and attaches it to a free `/dev/nbdN` with `qemu-nbd -c` (without a shell). After the attach it compares the size of the device with the size of the disk and refuses a disk the device would truncate. The agent detaches the device in `restore_vm_volume_cleanup`, when `qm` ends, when the job is cancelled and when it starts again, and only devices that its own record files name and that `qemu-nbd` still holds for its own socket. One disk is open at a time (`restore_volume_busy`), and a missing `nbd` module is `restore_nbd_unavailable`. A snapshot that is not a virtual machine is `restore_snapshot_not_vm`.

**Image plan (D-20).** The plan of a disk image is a stream of its own, `RestoreImagePlan`, not the single message of the file restore. The request carries `job_id`, `disk`, `first_chunk` and `max_chunks`. The stream is a head (`disk`, `size`, `chunks`, `first_chunk`), then runs of `ChunkLoc` that follow each other, then `last` in the final batch. A hole is an empty id with zero fields. The server reads one segment of the layout at a time (`ImageLayout::segment_chunks`), so it never builds the merged node of the whole image. The agent checks the stream with the pure functions of `restore_table` and writes the table of a disk to a file of 49-byte records in the restore directory (mode 0600): the head must agree with the size in `/config/disks`, with `size <= MAX_IMAGE_SIZE` and with `chunks == ceil(size / 4 MiB)`; each run starts where the last one ended and holds at most `MAX_IMAGE_RUN` (4096) entries; a data entry has a 32-byte id, `ulen` equal to the length of its chunk, `offset >= PACK_PREFIX_LEN` and `offset + enc_len <= PACK_MAX_SIZE`. Anything else is `restore_plan_invalid`. The size of the table is `chunks × 49` bytes, 205 520 896 for a disk of 16 TiB, and is known before the stream starts, so the agent checks the free space first and refuses with `restore_no_space`. Memory does not depend on the size of the disk, and a disk of any size that Lodestore backs up (up to `MAX_IMAGE_SIZE`) is restored. References to packs go through the existing `RefreshPackAccess`; the pack numbers of a job are stable across disks and repeated requests.

**Order.** Every check of the target and the table of every disk are built before `qm` starts, so an error of the snapshot, the plan or the server does not touch the target. The provider answers `restore_vm_init` only after the tables are complete.

**Configuration.** The configuration the provider returns is the output of `filter_vm`, a pure function that prints from parsed fields by an allowlist (the model of `filter_ct`). The lines `#qmdump#map:{slot}:{device}:{storeid}:{format}:` are written by the filter. Every disk of the snapshot is printed as a placeholder volume `{storage}:lodestore-unmapped-{i}`, a name that no storage plugin of PVE parses as a volume of a disk image, and the `backup` option is not printed on a restored slot; the map line makes PVE allocate a new volume for it, so no line of the result names an existing volume. A slot that has a disk in `/config/disks` is restored this way even when its line in the snapshot is an absolute path (`scsi3: /dev/sdb`): the data is in the snapshot. Such a disk has no storage of its own, so it goes to the fallback storage or is `unplaced`, and the path is never printed. The reason `device` stays for a cdrom with an absolute path or with a volume that is not `{storage}:iso/{name}`, a `serialN` that is not `socket` and `rng0` with a source other than `/dev/urandom`, `/dev/random` or `/dev/hwrng`. The keys that only root@pam may set in `PVE::API2::Qemu` (`affinity`, `arch`, `hugepages`, `keephugepages`, and `rng0` with the source `/dev/hwrng`), `startup`, which also needs `Sys.Modify` on `/` because it changes the node, and `tags`, because a tag can be privileged in the `datacenter.cfg` of the target cluster (it then needs `Sys.Modify`) and the filter cannot see which, are dropped with the reason `root_only`; a test pins the kept keys against the option groups of `PVE::API2::Qemu` and names the two kept keys outside them, `meta` (PVE writes it and reads the identity from it) and `vmgenid` (kept only as 0, 1 or a uuid). A disk line with no entry in `/config/disks`, and every snapshot section, is dropped (`not_in_snapshot`, `section`). `hostpciN` is dropped with the reason `hostpci` and `usbN` with `usb`. `cicustom` is dropped with the reason `snippet`, because it reads a file of the node into the VM (D-19). A cdrom with an ISO that is not on the target node is replaced by an empty drive (`iso_missing`). The cloud-init disk is created again by PVE, and only on an `ide`, `sata` or `scsi` slot, the slots on which PVE creates one; on a `virtio` slot it becomes an empty cdrom (`device`). The firewall file `qemu-server.fw` is not returned and is reported as dropped (`firewall`). `vmgenid` is always generated again by PVE. A drive keeps only the keys its slot takes in `PVE::QemuServer::Drive` (an EFI disk: `efitype`, `pre-enrolled-keys`, `ms-cert` and `size`; a TPM state: `version` and `size`), and `name` is kept only as a DNS name; the rest is dropped (`unknown`), because PVE ignores a whole line it cannot parse. The values of the kept options are not checked: they cannot add an option, but a value PVE rejects (`cache=bogus`) makes it ignore that drive line. `onboot`, `lock`, `template`, `unusedN` and the state of PVE snapshots are left out without a report, so a template restores as an ordinary VM. The state of the TPM and the EFI variables is restored as it was, so a copy has the TPM state of the original, with its keys and sealed secrets.

**Storage (D-13).** A disk stays on its original storage when that storage exists on the target node and has the content type `images`. Every other disk goes to the one fallback storage the user chose (`GuestTarget.fallback_storage`), and the cloud-init disk follows the same rule. A disk that has a suitable original storage is not moved because of the others. With a storage chosen for all disks (`GuestTarget.storage`), every disk and the cloud-init disk go to it. A replace uses the same rule, with the storages of the node of the target.

**Replacement (D-14, D-21).** The VMID, the MAC address of every `netN` and the uuid of `smbios1` come from the configuration of the target; a `netN` that the target does not have gets a new locally administered unicast MAC from the filter, because `--force` keeps the MAC it is given and the snapshot's could be that of another card on the node or one a hostile bucket chose. The agent keys these MACs with random bytes it passes to the filter, so the filter stays a function of its input; a new MAC differs, in any case, from every MAC of the target and from the others the filter made, and the `netN` is listed in `new_mac_nets`. A MAC is kept only as a unicast address and a uuid only in the 8-4-4-4-12 form. PVE frees only the volumes of the slots that are restored; the other volumes of the target stay as `unusedN` (`restore_cleanup_oldconf`, then `rescan`), and the confirmation names them. PVE frees the old volumes before it copies, so a failure of the copy leaves the replaced slots without disks, as `pct restore --force` does. The replaced slots include the cloud-init slot of the snapshot, because PVE frees the target volume in it too. A target under HA is refused with `guest_ha_managed`, a running one with `guest_running`, one with PVE snapshots with `guest_target_has_snapshots`, a template (a volume `base-{vmid}-…` of its own) with `guest_target_template`, because linked clones may use its disks, and one with a `lock` line of any value (`backup`, `clone`, `migrate`, `suspended`, …) with `guest_target_locked`, because another task of PVE owns it. The agent alone decides a replacement, under the rules of ADR 0008 (`expected`, the check right before `qm`); the check right before `qm` also compares the target's configuration with the text the filter read. Because PVE frees the replaced slots before it copies, the agent refuses with `restore_storage_invalid`, once it has the tables of all disks and again right before `qm`, what would make the allocation fail after that point: a storage of the new volumes that `pvesm status` does not show active, a storage with less room than the new volumes need, and a volume `vm-{vmid}-cloudinit` that the target keeps outside a replaced slot, because PVE gives the new cloud-init disk that fixed name. The room depends on the section of the storage in `storage.cfg`, read again for each check; a `storage.cfg` that cannot be read, or lacks the storage, is refused. A thin storage needs the data of the new volumes (the chunks of the tables that are not holes) with nothing counted for the replaced slots, because the size of a thin volume says nothing about the room it frees: `lvmthin`, `rbd`, `zfspool` or `zfs` with `sparse`, and `dir`, `nfs`, `cifs`, `btrfs` or `glusterfs` without `preallocation full` or `falloc` (the filter writes raw or qcow2, where `metadata` allocates no data). Every other storage is thick, a ZFS storage without `sparse` (its volumes reserve their whole size) and a file storage with `preallocation full` or `falloc` included, and needs the full size of the new volumes less the volumes of the replaced slots. A replace also attaches every disk once, checks its size and detaches it before `qm`, so a node that cannot attach a device refuses before PVE frees anything. It cannot see an `lvm` storage with `saferemove`, which returns the room late, a thin pool that fills during the copy, a thick storage whose replaced volume was made sparse before `sparse` or `preallocation` changed, or an orphan `vm-{vmid}-cloudinit` that the configuration does not name; the threat model records these.

**Read deadline.** A read of a chunk that stalls is answered with an I/O error after 25 seconds for a new VM (`IMAGE_READ_DEADLINE`) and after 10 minutes for a replace (`REPLACE_READ_DEADLINE`): a failed new VM is removed by PVE and costs a retry, a failed replace has already lost its replaced slots. The nested lab paused the bucket for 50 seconds during both: the replace waited and finished with the right data, and for the new VM the kernel read the page again after the error and the copy finished with the right data too ([ADR 0008](/docs/adr/0008-proxmox-integration/)).

**Exposure of the device.** While a disk is attached, the host sees the decrypted disk of the guest as `/dev/nbdN`, readable by root and the group `disk`. The agent installs `/run/udev/rules.d/59-lodestore-nbd.rules` (`UDEV_DISABLE_PERSISTENT_STORAGE_RULES_FLAG`, `SYSTEMD_READY=0` and `UDISKS_IGNORE` for `nbd*`), which keeps the device from blkid, the `/dev/disk/by-*` links, LVM and md autoactivation and udisks, and removes it under the device lock only when no restore of the node has a device on record, so two restores on one node do not remove it from each other. `lodestore-agent pve install` loads `nbd` with `max_part=0` and writes `/etc/modprobe.d/lodestore-nbd.conf` and `/etc/modules-load.d/lodestore-nbd.conf`, so no partition of a guest disk appears; the agent cannot load a module under `ProtectKernelModules`, and refuses with `restore_nbd_unavailable` when `nbd` is not loaded or `/sys/module/nbd/parameters/max_part` is not 0. The agent's unit keeps `ProtectKernelTunables=yes` on every host; `lodestore-agent pve install` lifts it on a node of PVE only, with the drop-in `/etc/systemd/system/lodestore-agent.service.d/pve.conf`, because QEMU of a backup of a stopped VM runs as a child of the agent and `pve-bridge` writes to `/proc/sys`. The rule does not hide the device from a tool that scans `/dev` itself, such as the LVM commands of the host; the [threat model](/docs/security/threat-model/#virtual-machine-restore) records this and what the lab saw.

**Without the server (D-22).** There is no new command. `lode restore` writes the disk files and the configuration, and the guide gives the recipe.

### File system freeze

The result is taken from the lines of the vzdump log: `issuing guest-agent 'fs-freeze' command`, `unable to freeze guest fs`, `skipping guest filesystem freeze - disabled in VM options`, `... agent configured but not running?` and `... already frozen`. An unknown line with an agent configured is `failed`. `failed` gives a warning of the job and the backup goes on. The applied mode and the result are written to the metadata (`vm_mode`, `vm_fs_freeze`).

### Failure matrix

The table of "Commit point" plus:

| Failure | Result |
|---------|--------|
| The server is unreachable | the parent is not confirmed: `parent_unverified`, a full read |
| The server lied about a table | the digest differs from the record: `parent_unverified` |
| The record was rolled back (a restore of `/etc/pve`) | the consumer does not match the bitmap marker: `vm_state_loaded` or a digest mismatch, a full read |
| pmxcfs without quorum | the record cannot be written, the provider answers with an error, teardown with `success=0`, the bitmap is a superset |
| The marker could not be set | the record gets `restart = state_unreadable`, the job succeeds |
| The record changed under the lock | the comparison before the rename fails and the answer is an error; with the lock held this does not happen |
| A rollback to a snapshot with RAM, a hibernation | the marker is missing or does not match: `vm_state_loaded` |
| `unlock_vm` before teardown (R17) | teardown runs only when `vm_running_locally`; a stop in this window ends QEMU and merges the bitmap (a superset) |
| A live migration in that window | not established by the sources; the agent requires the main bitmap to be recording, not busy and not reported `inconsistent` or `readonly` in `pve_vm_open`, else a full read `state_unreadable` |
| vzdump killed before `backup_vm`, a refusal of the data call, a failure of both the removal of the markers and the record | no `restart` is written; the bitmap Proxmox VE started anew is dirty in full (`0042:491`), a superset, so the next increment reads the whole disk |
| A timeout of `backup-access-teardown` (60 s) | PVE only writes the log; the next setup of the same target fails with "previous backup for target not finished" and the job is an error; the test is a todo |

## Names

These names are public and fixed by this ADR:

| What | Name |
|------|------|
| Codes of `full_reason` | `bitmap_recreated`, `bitmap_other_consumer`, `vm_stopped`, `verification`, `tpm_state`, `parent_unverified`, `parent_unreliable`, `unaligned_dirty`, `vm_state_loaded`, `record_changed`, `disk_shared` |
| Snapshot metadata | `vm_layout` (`1`), `chunk_size`, `vm_mode` (`snapshot`, `stop`), `vm_fs_freeze` (`frozen`, `failed`, `disabled`, `no_agent`, `stopped`), `vm_uuid`, `vmgenid` |
| Layout | `/disks/{device}`, `/config/qemu-server.conf`, `/config/qemu-server.fw`, `/config/disks`, `Snapshot.paths = ["/disks"]` |
| Fields of `/config/disks` for the verification | `verification` (`matched`, `partial`, `mismatch`, `inconclusive`), `verification_snapshot`, `checked`, `total` |
| Marker of the consumer | `lodestore-consumer-{snapshot hex}` |
| Marker of the verification read | `lodestore-pending-{snapshot hex}` |
| Consumer record | `/etc/pve/priv/lodestore/vm/{vmid}.json` with the fields `v`, `key`, `repository`, `policy`, `storage`, `snapshot`, `disks[{name,size,table}]`, `pending{snapshot,disks}`, `restart` |
| Policy field | `verify_every` (1 to 100, default 7) |
| `agent.yaml`: the fleecing storage | `pve.fleecing_storage` |
| Installer flag that sets it | `lodestore-agent pve install --fleecing-storage <storage>` |
| PVE storage of the verification read | `lodestore-verify` |
| Alert: a verification found that an increment differs from a full read | `incremental_mismatch` (critical, per instance) |
| Socket operations | `pve_vm_open`, `pve_vm_data`, `pve_vm_finish` |
| gRPC call | `ParentTable` |
| Error code: no storage for fleecing | `vm_fleecing_storage` |
| Error code: not enough space for fleecing | `vm_fleecing_no_space` |
| gRPC call of a VM restore | `RestoreImagePlan` (request: `job_id`, `disk`, `first_chunk`, `max_chunks`) |
| Agent capability | `guest_restore_vm_v1` |
| Provider protocol that restores VMs | 3 (`PROVIDER_PROTOCOL`; backup still works from 2) |
| Socket operations of a VM restore | `pve_restore_kind`, `pve_restore_vm_init`, `pve_restore_vm_volume_init`, `pve_restore_vm_volume_cleanup`, `pve_restore_vm_cleanup` |
| Field of the restore target | `GuestTarget.fallback_storage` |
| Error codes of a VM restore | `restore_plan_invalid`, `restore_no_space`, `restore_nbd_unavailable`, `restore_volume_busy`, `qm_restore_failed`, `restore_snapshot_not_vm`, `guest_target_template`, `guest_target_locked` |
| Placeholder volume of a restored disk | `{storage}:lodestore-unmapped-{i}` |
| udev rule while a disk is attached | `/run/udev/rules.d/59-lodestore-nbd.rules` |
| Files that load `nbd` at boot | `/etc/modprobe.d/lodestore-nbd.conf` (`options nbd max_part=0`), `/etc/modules-load.d/lodestore-nbd.conf` |
| Drop-in that lifts `ProtectKernelTunables` on a node of PVE | `/etc/systemd/system/lodestore-agent.service.d/pve.conf` |
| Reasons for dropping a configuration key | `hostpci`, `usb`, `snippet`, `iso_missing`, `not_in_snapshot`, `root_only` |
| Record of a disk table | `{tag u8, pack u32 LE, offset u32 LE, enc_len u32 LE, ulen u32 LE, id [u8; 32]}`, 49 bytes; a temporary file of the agent, not part of the repository format |

## Consequences

- The format gains a VM layout, six metadata keys, eleven codes of `full_reason` and a chunk table digest; `vm-binding-vectors.json` is a new file and the existing vectors do not change. `format_version` stays 1.
- A VM snapshot is an ordinary tree: a `lode` from before this ADR lists it and restores its disks as files by id; `/disks` and `/config` are its top directories.
- A first backup, a restart of the VM, a rollback to a snapshot with RAM, a resize, a second policy and an unconfirmed parent each cost one full read; the disk is read in full and only what is new is stored.
- One read in `verify_every` backups per instance is a full read of every disk, plus a following ordinary run.
- The consumer record lives in the cluster file system; restoring `/etc/pve` from an old copy is safe (it costs a full read).
- ADR 0007 is not amended: migration continues the chain of increments, and retention, `latest` and the alerts as it defines them.
- A PVE node without the provider API (before PVE 9) is not supported for VMs.
- Restoring a VM needs the plugin at protocol 3 and an agent with `guest_restore_vm_v1`; an older plugin or agent refuses the restore before it touches the target. Restoring a disk is a streamed plan, so the size of the disk does not limit it, and the agent's memory does not grow with it.
- The names in "Names" change only with a new ADR.

## Alternatives considered

- **VMA through `--stdout`.** A new parser of untrusted input, and no increments; rejected.
- **`ParentChunks` through `ReadPackRange`.** The agent would receive the keys of the packs; rejected: the server hands out the table, the agent checks its digest.
- **The consumer record in the database of the server.** A synchronous round trip is needed before teardown, and it does not protect against a server that is down; rejected.
- **A persistent bitmap and a storage per repository.** Deferred; a persistent bitmap would change what vzdump does for other backups of the VM.
- **Identifying the QEMU process instead of a marker bitmap (R1, route b).** A rollback, the deletion of a snapshot and a migration give a chain the agent cannot see; rejected.
- **Trusting `reuse` without comparing the size.** PVE reports `reuse` after an online resize with the grown area clean; rejected (D-05).
