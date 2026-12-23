---
title: PostgreSQL
description: Back up PostgreSQL databases with the Lodestore agent, restore one into a new database or replace a live one, and recover a database from the bucket alone.
---

The agent on a host with PostgreSQL dumps each database with `pg_dump` straight into the repository of the host. One database is one snapshot, so each database has its own history and retention, and you can restore it as a new database on any server of the same or a newer major version, replace the live database it came from, or recover it with `lode` and `pg_restore` when the server is gone. The decisions behind this page are in [ADR 0010](/docs/adr/0010-database-dumps/). MySQL and MariaDB have a page of their own: [MySQL and MariaDB](/docs/guides/mysql/).

## Requirements

- The Lodestore agent on the host that runs PostgreSQL ([Add a host](/docs/quickstart/#add-a-host)), a running cluster, and PostgreSQL 15 to 18.
- The client tools `pg_dump`, `pg_dumpall`, `pg_restore` and `psql` of one PostgreSQL package, in a directory owned by root that nobody else can write: `/usr/lib/postgresql/N/bin`, `/usr/pgsql-N/bin`, `/usr/lib/postgresqlN/bin` or `/usr/bin`. The agent takes the clients of the major version of the server when they are installed, and otherwise the newest ones that are not older than the server. A restore needs clients at least as new as the tool that wrote the dump. A host without suitable clients fails the job with `db_client_missing`, and one whose clients are older than the server with `db_client_too_old`.
- A [backup policy](/docs/guides/policies/#source-what-a-policy-backs-up) of type `postgres`.

Disk space is needed on the server only for a restore, see [Restore into a new database](#restore-into-a-new-database). A backup writes no dump file on the host: `pg_dump` streams into the repository.

## How the agent signs in

By default the agent signs in the way the discovery of sources does: over the local socket, without a password. It looks for a socket `.s.PGSQL.<port>` in `/run/postgresql`, `/var/run/postgresql` or `/tmp` that belongs to the operating system user `postgres`, and runs `psql`, `pg_dump`, `pg_dumpall` and `pg_restore` with the uid and gid of that user, as a database superuser through peer authentication. The environment of the clients is cleared, and no password is ever in a command line, an environment variable, a log or a job message.

Every client connects with `requirepeer` set to the operating system account of the cluster (`postgres`), so the socket must belong to that account, and a socket that another local user planted is refused. A host with several clusters has one socket for each; the agent backs up all of them. A cluster is told apart by its system identifier and its data directory, the port being only a hint: a copy of a cluster, such as a clone or a standby with the same identifier on another port, is not backed up or restored into by mistake and is not listed as a separate server. A host where that sign-in is not possible, because there is no `postgres` account or `pg_hba.conf` does not let it in, needs a credentials file for the cluster.

## Credentials

A credentials file is a `.pgpass` file that you name for a cluster in the host's own `/etc/lodestore/agent.yaml`. The policy and the API have no such field, so the server cannot make the agent read a file.

```yaml
databases:
  postgres:
    - port: 5432
      user: backup
      password_file: /etc/lodestore/pg-5432.pass
```

`port` is the port of the cluster, the key that matches the file to a cluster. `user` is the role the agent signs in as and defaults to `postgres`. At most 16 clusters can be listed, each port once. The file is in the `.pgpass` format, one line, and its host field can be `*` because the agent connects over the socket:

```sh
umask 077
printf '%s\n' '*:5432:*:backup:CHANGE-THIS-PASSWORD' | sudo tee /etc/lodestore/pg-5432.pass >/dev/null
sudo chown root:root /etc/lodestore/pg-5432.pass
```

Create the role with a password and let it in over the socket in `pg_hba.conf`:

```sql
CREATE ROLE backup LOGIN SUPERUSER PASSWORD 'CHANGE-THIS-PASSWORD';
```

```
local   all   backup   scram-sha-256
```

The agent hands the file to the clients by path through `PGPASSFILE`; it never reads the password itself. Before it uses the file it checks all of this, and it refuses the cluster when anything fails:

- the path is absolute, without `..`, and has no symlink on the way;
- the file is a regular file owned by root with mode `0600` or stricter;
- every directory above the file is owned by root and is not writable by group or others.

A file that fails the check ends the backup of that cluster with `db_credentials_unsafe`, and the message says which rule. A cluster that has no file and that the agent cannot sign in to fails with `db_access_denied`; the message points to this section. Discovery uses the same file, so the host page shows the cluster as readable once the backup can read it. The agent reads `agent.yaml` again for every job. A file that does not parse, or a `databases` entry that breaks the rules above, makes the agent ignore `agent.yaml` as a whole and use the defaults, with a warning in its log.

A backup needs a login that can read the whole database and the roles of the cluster. A superuser does; a login that cannot read `pg_authid` gets the roles of the cluster without their password hashes, and the snapshot says so. A restore creates databases and roles and runs the SQL of the dump, and needs a superuser: a new database is closed with `CONNECTION LIMIT 0` until it is loaded, and that limit holds for its owner too, so a login without `SUPERUSER` cannot load it.

**A run that could not see everything.** The server makes one job per database it finds. When the agent could not list the databases of a server (no credentials for it), or the list was cut short, a run of a policy with "all databases" fails with `source_unknown`, and a run of a policy that names `databases` fails with `source_not_found` when no listed server has one of the names, or with `source_unknown` when the list is incomplete. The message names the ports and the names. The databases that were found are still backed up, so a run never reports success for databases it could not see. A server without credentials, with "all databases", fails every run until you give the agent a credentials file for it in `agent.yaml`, as above, or name the databases in the policy. With named `databases`, a server the agent cannot list is not checked: a database of the same name on that server is not backed up when the name is found on another server of the host, and the run succeeds, because the policy has no way to name a server. The way out is a credentials file for that server.

## What a snapshot holds

The snapshot of one database has two files at its root:

| File | What it is |
|------|------------|
| `database.dump` | `pg_dump --format=custom --compress=0`. Lodestore compresses and deduplicates it, so the dump is written without its own compression |
| `globals.sql` | `pg_dumpall --globals-only` of the cluster: its roles and tablespaces. It holds password hashes of roles, unless the agent could not read them |

The snapshot also records, as metadata, the version of the server and of the dump tool, the size of the database, its encoding and locale, its owner, the rights of PUBLIC on it, which of its other properties exist (rights of named roles, settings, comment, connection limit) and whether `globals.sql` has password hashes. The snapshot page of the web interface shows them, with the two files and their sizes.

The snapshot is written only after `pg_dump` has ended with exit code 0, and after the agent has checked once more that the database with the same identity still has the same name. A database that was renamed or dropped during the dump ends the job with `db_changed_during_dump` and writes nothing.

Every snapshot holds its own `globals.sql`; there is no separate snapshot of the roles. Lodestore keeps one history per database, identified by the system identifier of the cluster and the oid of the database.

**Size.** A dump is one file and must fit in one entry of the snapshot tree. A dump of up to 105 GiB always fits, and a larger one fits when it is cut into larger chunks, on average at about 420 GiB. A database whose size on disk is over 105 GiB gets the warning `db_dump_may_exceed_limit` with each backup. A dump that does not fit ends the job with `db_dump_too_large` and writes no snapshot; back such a database up another way, for example with [a hook](/docs/recipes/database-backup-hook/).

## Policies

```yaml
apiVersion: lodestore.io/v1alpha2
kind: BackupPolicy
metadata:
  name: postgres-nightly
spec:
  repository: main
  selector:
    matchLabels:
      role: db
  schedule:
    cron: "30 2 * * *"
  source:
    type: postgres
    excludeDatabases: [scratch]
  retention:
    keepDaily: 7
    keepWeekly: 4
```

The agent backs up every cluster it finds on the host. `databases` and `excludeDatabases` apply to each cluster; with neither, every database that accepts connections is backed up, `postgres` included, template databases are not, and a database created later is picked up at the next run. The server makes one job per database. Fields, retention and the jobs that do not start are in [Backup policies](/docs/guides/policies/). A policy with `mode: physical` backs up whole clusters instead of databases, see [PostgreSQL physical backups and WAL archiving](/docs/guides/postgresql-pitr/).

## Restore into a new database

Open the snapshot in **Restore** and choose **Restore database**. The default is a new database on the server the snapshot came from; the dialog lists the other PostgreSQL servers of your hosts too, with the reason when one cannot take the dump. The name defaults to `{db}_restored_{date}`, with the date of the snapshot, and is 1 to 63 bytes. A database of that name that already exists ends the job with `db_exists`; nothing is overwritten. The token scope is `restore:db`.

What the agent does, in this order:

1. It checks the free space of the file system that holds `data_directory`: the size of the dump and a tenth more, and a gibibyte to spare. When it cannot tell where that is, it says so (`db_space_unknown`) and goes on. A server that is short of space refuses with `db_no_space`, because a full disk stops the whole cluster. Tablespaces on other file systems are not checked.
2. It creates the roles that `globals.sql` names and the server lacks, without login, without a password and without attributes, and names them in the event `db_roles_created`. A role that exists is not changed. The roles are there so that the owners and grants of the dump can be restored; give a role a login and a password yourself when you want to use it.
3. It creates the database from `template0` with the encoding, locale and locale provider of the snapshot. The database is born closed: `CONNECTION LIMIT 0`, no rights for PUBLIC, and the account of the agent as its owner. A server that cannot use the locale provider of the snapshot refuses.
4. It writes a record of the job on the host, see [If the agent stops during a restore](#if-the-agent-stops-during-a-restore).
5. It streams the dump into `pg_restore --single-transaction --exit-on-error`, with no file on disk in between.
6. After `pg_restore` ended with exit code 0, one script gives the database the owner of the source database when that role exists on the server (otherwise it stays with the account of the agent, `db_owner_missing`), the same rights for PUBLIC as the source had, and `CONNECTION LIMIT -1` last. Only then is the database open to anyone but the agent.

If the restore fails before the database is complete, the agent drops the one database it created. The drop is one script of `psql` that looks the database up by its name and its oid together and runs `DROP DATABASE` only when both match and the database is still closed, so a database that someone created under that name in the meantime, or one that takes connections, is not touched. A restore never drops any other database. Nothing that is not new is changed in the cluster except the roles of step 2.

If the dump is loaded but the script of step 6 fails, the job fails with `db_restore_failed`, and the database stays complete and closed. The agent opens it itself, every minute and before each database job. A restore that was loaded stays: if the agent stops after `pg_restore` ended, the database is not dropped, and the report shows the restore as complete. If the agent cannot write the mark of the end to its state folder but the database opened, the job succeeds with the warning `db_restore_unmarked`, which names the record; delete that file by hand, before the agent restarts, if the state folder cannot be written. A repair never drops a database that takes connections, even with no record on disk.

The dump is a script that the server runs with the rights of the agent's login, which is a superuser: it can run any SQL that the source database's owners put into their objects. That is the case for a snapshot of another host too. Restore only dumps from hosts you trust, see [Database dumps and restores](/docs/security/threat-model/#database-dumps-and-restores).

A snapshot that nothing signed can be restored into a new database only after you confirm it, and never over a live database.

### What a new database does not get

The database gets the owner and the PUBLIC rights of the source, and what the dump holds: schemas, objects, data, large objects, sequences, rights inside the database. These properties of the source database are not carried into a database with another name:

- the rights of named roles on the database (`GRANT … ON DATABASE … TO role`);
- the settings `ALTER DATABASE … SET` and `ALTER ROLE … IN DATABASE … SET`;
- the comment (`COMMENT ON DATABASE`);
- `CONNECTION LIMIT`.

The job names the ones the source has (`db_props_not_applied`: `acl`, `settings`, `comment`, `connlimit`). They are applied only when a database is [replaced](#replace-a-live-database), from the live database, not from the snapshot. To read them from the snapshot and apply them yourself:

```sh
lode dump SNAPSHOT_ID /database.dump | pg_restore --create --schema-only --file=-
```

prints the `CREATE DATABASE` and `ALTER DATABASE` statements with the schema. Restoring files from the snapshot is described under [Recovery by hand](#recovery-by-hand).

## Replace a live database

A replace restores the snapshot over the database it was taken from, and keeps the old database under another name. It is for the case where the live database is damaged and you want the snapshot back under the same name. It needs all of this, and the dialog says which is missing:

- the scope `restore:db-in-place` for an API token, or your password entered in the last 15 minutes in the web interface;
- `restore.allow_db_in_place: true` in the `agent.yaml` of the host, see [Restoring on the host](/docs/install/binary/#restoring-on-the-host). The server cannot set it. Without it the job is refused with `db_in_place_disabled`;
- a snapshot that the server signed;
- the server the snapshot was taken from, with a database of that name on it. The dialog asks you to confirm that database by its oid, and the request carries it as `expected_oid` (see [Database restore](/docs/reference/api/#database-restore)). If the database was dropped and created again, the oid differs: the server answers `409 db_target_changed` when its list is current, and the agent checks the oid once more before it starts and refuses with `db_target_changed` too.

The steps are the ones the dialog shows:

1. Restores the snapshot into a temporary database on the host. Needs free space for the whole dump.
2. If anything fails, stops here. `{db}` is not touched.
3. Closes sessions to `{db}` and renames it to `{db}_before_restore_{date}`. It stays closed to connections.
4. Renames the temporary database to `{db}`. Nothing is deleted.

The temporary database is named `{db}_restoring_{date}_{hex4}`, with four random hexadecimal characters at the end, so nobody can guess the name before it is created; it is born closed like a new database. When a replace has already happened that day, the names get the suffix `_2` to `_9` before the random part. The date is `YYYY_MM_DD` in UTC. The names must fit in 63 bytes, so the server accepts a replace only for a database whose name is at most 35 bytes (`db_name_too_long` otherwise); a longer name can be restored into a new database.

Steps 3 and 4 are the point of no return. The agent writes down what it is about to do, ends the sessions to `{db}` and closes the database to connections. Then, in one transaction, it renames the live database out of the way, renames the restored one to `{db}` and copies the properties of the live database to it: the owner, all rights (those of PUBLIC and of named roles, with grant option), the connection limit, the comment, the settings of the database and of roles in the database, and whether it accepts connections. A live database without explicit rights keeps the default rights of PUBLIC (`CONNECT` and `TEMPORARY`). The renames and the copy commit together or not at all. From the moment the sessions end, the job does not stop for a cancel or for the time limit, and the whole step has 10 minutes. Clients lose their connections and connect again to the restored database; prepared transactions, or sessions that the agent cannot end, keep the database busy. After five tries the job fails with `db_target_busy`, nothing is renamed, `{db}` accepts connections again and the temporary database is dropped. Roll back the prepared transactions (`ROLLBACK PREPARED`) and run the replace again.

Not copied from the live database: its default tablespace, the template flag and security labels. Rights that a role other than the owner granted are recreated as granted by the owner.

`{db}_before_restore_{date}` is the old database, intact and closed to connections (`ALLOW_CONNECTIONS false`). Discovery and "all databases" do not see it. To roll back, end its sessions if there are any, then connect to the `postgres` database as a superuser:

```sql
ALTER DATABASE shop RENAME TO shop_replaced;
ALTER DATABASE shop_before_restore_2026_12_02 RENAME TO shop;
ALTER DATABASE shop WITH ALLOW_CONNECTIONS true;
```

Drop what you no longer need yourself; Lodestore never deletes a database. A replace needs room for the restored copy next to the live database and keeps the old one, so plan for two copies.

A second replace right after the first can be refused with `db_target_changed`: the new database has a new oid, and the server knows it only when the agent has listed its databases again, which it does every five minutes. Wait for the list and open the dialog again.

After a replace, `{db}` is a new instance: a new database has a new oid, and Lodestore tells databases apart by it. Its history of snapshots starts again with the next backup, the snapshots made before stay with the old instance, which counts as gone ([Source no longer selected](/docs/guides/alerts/#source-no-longer-selected)), and keeps its two newest snapshots under the retention rules. A second replace from the same snapshot is possible: the dialog then warns that `{db}` was replaced after the snapshot, and the confirmation names the current database.

## If the agent stops during a restore

After it has created the missing roles and the empty database, closed to connections (a temporary one for a replace), and before it loads the dump or closes or renames a live database, the agent writes a record of the job to `{state_dir}/db-restore/{job_id}.json` (`/var/lib/lodestore/db-restore/` by default, mode `0600` in a folder of mode `0700`). The record names the database that the job created and the one it renamed, each with its oid. If the record cannot be written, the agent drops the empty database it created, by its name and its oid, and does not start the restore; the roles stay. If the agent is stopped after it created that empty, closed database and before the record is written, nothing names it: it stays, and a new restore under that name is refused with `db_exists` until a person drops it. If the agent is killed, the host reboots or the service stops, the record stays and the agent finishes the job itself:

- at start, again every minute, and before every database job;
- it repairs only what the record names and what the catalog of the server confirms, never by the result of a command, and it opens a database that it closed itself, never one that a DBA closed;
- while the cluster is not reachable or does not let the agent in, the record stays and the agent tries again.

The report of the interrupted job says what was found:

| Code | What happened |
|------|---------------|
| `db_restore_interrupted` | A restore into a new database was cut before `pg_restore` ended. The unfinished database was dropped. If the cluster cannot be reached yet, the report says that the agent will drop it as soon as it can. A database that was loaded is never dropped: the agent opens it, and the job counts as a success |
| `db_replace_interrupted` | A replace stopped before the swap. `{db}` accepts connections again and the temporary database was dropped |
| `agent_restarted` | A replace stopped after the swap. `{db}` is the restored database and the previous one is `{db}_before_restore_{date}`, closed. Nothing was deleted |
| `db_replace_incomplete` | The names in the catalog do not say what happened, or the cluster could not be reached yet. The report names the record. The agent changed nothing it was not sure of |

While the cluster has not been reached, `{db}` may be closed to connections (`datallowconn = false`). The report of `db_replace_incomplete` then has `pending` set and the command to open it. By hand, as a superuser:

```sql
ALTER DATABASE shop WITH ALLOW_CONNECTIONS true;
```

then drop the temporary database `shop_restoring_{date}` if it is still there. A cut between the creation of the database and the writing of its record leaves an empty database that is closed to connections and has no record; the agent does not know it, so drop it by hand. A new restore or replace of a database that a record of an earlier restore still names is refused with `db_restore_pending`, with the path of the record. So is a replace of a database that is closed to connections. Finish or roll back the earlier one first; the agent removes the record when it has finished the repair.

Stopping the service waits for a replace that is past the point of no return. The unit of the agent has `KillMode=mixed` and `TimeoutStopSec=12min`, so `systemctl stop`, `systemctl restart` and a shutdown wait up to 11 minutes for the step to end instead of killing it, and clients of the step end with it. A host that was installed before this version has a unit without these lines: run the install command of [Add a host](/docs/quickstart/#add-a-host) again, without `--force`. On a host that is already registered it keeps the identity, updates the binary and rewrites the unit; check the result with `systemctl cat lodestore-agent`.

## Recovery by hand

The bucket and the repository password or recovery key are enough to get a database back, with `lode` and the PostgreSQL clients and without the server. Set up `lode` as in [Restore without the server](/docs/recipes/restore-without-server/), then find the snapshot:

```sh
lode snapshots --source-type postgres
```

Each line ends with the source key and the label of the snapshot: the label (`shop · PostgreSQL 18`) tells the databases apart, and the key before it is what `latest@` takes. Take the id from the first column. A snapshot of a database is not `latest`: name it by its id, or take the newest of one database with `latest@postgres/{system identifier}/{oid}`, the key from that line:

```sh
lode ls latest@postgres/7123456789012345678/16384
```

Create the roles and tablespaces, if the cluster lacks them. `globals.sql` is made by `pg_dumpall`, and a `pg_dumpall` of the minor releases of August 2025 and later writes `\restrict` lines that an older `psql` cannot read (CVE-2025-8714), so use a `psql` of the same or a newer version than the dump tool of the snapshot, the `client_version` of its `source_meta` in `lode snapshots --source-type postgres --json`. The file holds password hashes of roles, so read it as a stream, not into a folder that others can read:

```sh
lode dump SNAPSHOT_ID /globals.sql | sudo -u postgres psql -X -d postgres
```

Run only the parts you want; the file creates every role of the cluster the dump came from and fails on one that exists, and errors on those do not stop `psql` unless you add `-v ON_ERROR_STOP=1`.

Then restore the database, under the name you choose. The dump streams into `pg_restore` the way the agent does it:

```sh
set -o pipefail
sudo -u postgres createdb --template=template0 --encoding=UTF8 shop_restored
lode dump SNAPSHOT_ID /database.dump | sudo -u postgres pg_restore --exit-on-error --single-transaction --dbname=shop_restored
```

Take the encoding and the locale for `createdb` from `source_meta` of the snapshot in `lode snapshots --source-type postgres --json` (`encoding`, `lc_collate`, `lc_ctype`, `locale_provider` and `locale`, for `--lc-collate`, `--lc-ctype` and, for ICU, `--locale-provider` and `--icu-locale`), because `createdb` would otherwise take them from the cluster. `pg_restore --create`, below, needs none of this. The dump contains the owners and rights of its objects, so create the roles first or restore with `--no-owner --no-privileges`.

To get the database back with its own name and properties (owner, rights, settings, comment), let `pg_restore` create it from the dump. The database must not exist yet:

```sh
lode dump SNAPSHOT_ID /database.dump | sudo -u postgres pg_restore --create --exit-on-error --dbname=postgres
```

`pg_restore` reads the dump from standard input, and then it cannot restore in parallel. For a parallel restore, which `--single-transaction` does not allow, write the files to a folder that only you can read and restore from the file with `--jobs`:

```sh
install -d -m 0700 ./restore
lode restore SNAPSHOT_ID --target ./restore
sudo -u postgres pg_restore --create --jobs=4 --dbname=postgres ./restore/database.dump
```

`pg_dump` wrote the dump into a pipe, so the archive has no offsets of its table data, and `pg_restore --jobs` has to read through the file to find each table: it is slower than for a dump that was written to a file. The user `postgres` must be able to read the folder.

## Limits

- **One dump, one entry.** At most 105 GiB are guaranteed, as above.
- **No selection of schemas or tables.** A snapshot is a whole database. Use `pg_restore --list` on the dump to take a part by hand.
- **Properties of a database with another name.** Rights of named roles, `ALTER DATABASE … SET`, `ALTER ROLE … IN DATABASE … SET`, the comment and `CONNECTION LIMIT` are not carried into a new database; they are carried by a replace only, from the live database and in the same transaction as the swap, together with the owner, the rights of PUBLIC and `ALLOW_CONNECTIONS`.
- **Roles.** Roles that `globals.sql` names and the cluster lacks are created without login. Roles that exist are not changed. Attributes, memberships and passwords of the roles of the source are in `globals.sql` for you to apply.
- **Tablespaces.** A database whose objects live in a tablespace that the target server does not have fails to restore with `db_restore_failed`, and the new database is dropped. Create the tablespace first, or restore by hand.
- **Space.** The check looks only at the file system of `data_directory`; tablespaces elsewhere are not checked.
- **One transaction.** `--single-transaction` takes locks on all objects of the dump at once, so a database with very many tables or partitions can need a higher `max_locks_per_transaction` on the target server. The restore then fails with an error about shared memory and the new database is dropped.
- **No parallel restore by the agent.** The agent restores from a stream, with one `pg_restore` and no `--jobs`. For a large database restore by hand.
- **Same or newer server.** A snapshot restores on a server of the same or a newer major version, never an older one.
- **Another host.** A snapshot can be restored on another host that has an agent. The dump is executable SQL of the source and runs there with superuser rights; see the [threat model](/docs/security/threat-model/#database-dumps-and-restores). A replace works only on the server the snapshot was taken from.
- **Not covered.** Logical replication objects and remote or managed servers (such as RDS) are not part of this source. A physical backup of the whole cluster with a continuous WAL archive is a source of its own, which also restores to a moment in time, see [PostgreSQL physical backups and WAL archiving](/docs/guides/postgresql-pitr/).
