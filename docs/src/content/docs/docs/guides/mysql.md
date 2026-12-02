---
title: MySQL and MariaDB
description: Back up MySQL and MariaDB schemas with the Lodestore agent, restore one into a new schema or replace a live one, and recover a schema from the bucket alone.
---

The agent on a host with MySQL or MariaDB dumps each schema with `mysqldump` or `mariadb-dump` straight into the repository of the host. One schema is one snapshot, so each schema has its own history and retention, and you can restore it as a new schema, replace the live schema it came from, or recover it with `lode` and `mysql` when the server is gone. The decisions behind this page are in [ADR 0010](/docs/adr/0010-database-dumps/). PostgreSQL has a page of its own: [PostgreSQL](/docs/guides/postgresql/). MySQL calls a database a schema; this page says schema where it means the MySQL object and database where it means what the web interface calls it.

## Requirements

- The Lodestore agent on the host that runs the server ([Add a host](/docs/quickstart/#add-a-host)), a running `mysqld` or `mariadbd`, and MySQL 8.4 or MariaDB 10.11, 11.4 or 11.8.
- The clients of the same product in `/usr/bin`, owned by root and not writable by others: `mysqldump` and `mysql` for MySQL, `mariadb-dump` and `mariadb` (or `mysqldump` and `mysql` of MariaDB) for MariaDB. Their version must not be older than the server (major and minor). A host without suitable clients fails the job with `db_client_missing`, and one whose clients are older than the server with `db_client_too_old`.
- A [backup policy](/docs/guides/policies/#source-what-a-policy-backs-up) of type `mysql`. It covers MariaDB too.

A restore goes only into a server of the same product that is not older than the one that made the dump: a MySQL dump does not go into MariaDB or the other way round (`db_engine_mismatch`).

## How the agent signs in

By default the agent signs in over the local socket as `root`, as the discovery of sources does: it looks for a socket in `/run/mysqld`, `/var/run/mysqld` or `/var/lib/mysql` that belongs to the user `mysql` and runs the clients as `root` with `--no-defaults`, `--protocol=socket` and `--user=root`, so `root` needs `auth_socket` (MySQL) or `unix_socket` (MariaDB, the default for `root@localhost`). The environment is cleared, and no password is ever in a command line, an environment variable, a log or a job message. A host with several servers has one socket for each; the agent backs up all of them.

A server where `root` cannot sign in through the socket needs an option file for it.

## Credentials

An option file is a `my.cnf`-style file that you name for a socket in the host's own `/etc/lodestore/agent.yaml`. The policy and the API have no such field, so the server cannot make the agent read a file.

```yaml
databases:
  mysql:
    - socket: /run/mysqld/mysqld.sock
      options_file: /etc/lodestore/mysql.cnf
```

`socket` is the socket of the server, the key that matches the file to a server. At most 16 servers can be listed, each socket once. The file holds the login:

```
[client]
user=lodestore
password=CHANGE-THIS-PASSWORD
```

```sh
sudo install -m 0600 -o root -g root /dev/null /etc/lodestore/mysql.cnf
sudoedit /etc/lodestore/mysql.cnf
```

The agent hands the file to the clients as `--defaults-extra-file`, first on the command line, and never reads the password itself. Before it uses the file it checks all of this, and it refuses the server when anything fails:

- the path is absolute, without `..`, and has no symlink on the way;
- the file is a regular file owned by root with mode `0600` or stricter;
- every directory above the file is owned by root and is not writable by group or others.

A file that fails the check ends the backup of that server with `db_credentials_unsafe`, and the message says which rule. A server that has no file and that the agent cannot sign in to fails with `db_access_denied`; the message points to this section. Discovery uses the same file. The agent reads `agent.yaml` again for every job. A file that does not parse, or a `databases` entry that breaks the rules above, makes the agent ignore `agent.yaml` as a whole and use the defaults, with a warning in its log.

With an option file the clients also read the default files of the host, `/etc/my.cnf` and `/etc/mysql/my.cnf` among them, and their groups `[client]`, `[mysql]` and `[mysqldump]` apply together with your file. Without a file the agent starts them with `--no-defaults`. After the login the agent sets the options that those groups could otherwise change for a dump (`--opt`, `--skip-force`, `--skip-no-data`, `--skip-no-create-info`, `--skip-databases`, `--skip-add-drop-database`, `--skip-replace`, `--skip-insert-ignore`, `--tz-utc`, `--where=1`) and for a client (`--skip-force`, `--skip-reconnect`, `--local-infile=0`), so those settings cannot change what a dump holds. It cannot undo every option: keep `ignore-table`, `init-command` and the like out of the groups that apply to the agent's clients.

If a client fails while an option file is in use, the job log shows only the number of the error, its SQLSTATE, the line number and a fixed text for the code, in the form `mysql: error 1045 (28000)`. A line of another form is replaced by `[client error hidden; check the credentials file]`, because the client can repeat a line of the file in its message.

The login of an option file is not `root@localhost` through the socket, so it needs the privileges that root has. A backup reads the definitions of the objects of the schema (`SHOW CREATE` must not answer `NULL`), and a replace also needs `EVENT`, `TRIGGER`, `CREATE ROUTINE`, `SET USER` or `SUPER` (to recreate objects with their original definer) and, on MySQL, `LOCK TABLES`. The checks ran with `root` and with an account that has all privileges.

## What a snapshot holds

The snapshot of one schema has two files at its root:

| File | What it is |
|------|------------|
| `database.sql` | The dump of `mysqldump` or `mariadb-dump`: the tables and their data, views, triggers, routines and events of the schema. It has no `CREATE DATABASE` and no `USE` line |
| `grants.sql` | `SHOW CREATE USER` and `SHOW GRANTS` of the users that have privileges on exactly this schema, for recovery by hand. It holds password hashes. It is never applied by a restore |

The agent runs the dump with `--single-transaction --quick --routines --events --triggers --hex-blob --no-tablespaces --skip-dump-date --default-character-set=utf8mb4`, and on MySQL with `--set-gtid-purged=COMMENTED`, so a restore never sets the GTID state of the target. The snapshot is written only after the client has ended with exit code 0 and the dump ends with its closing line `-- Dump completed`; a dump that is cut off writes nothing. The schema `mysql` and the system schemas are never dumped.

`grants.sql` lists the users that hold a privilege on the schema itself, on a table or on a column of it. A grant made through a pattern (`GRANT … ON \`shop\_%\`.*`) and the global privileges of a user are not in it. A user whose name the agent cannot take apart without doubt, or whom the server refuses to show, is left out and the job warns with `db_grants_incomplete`.

The snapshot also records the version of the server and of the dump tool, the size of the schema, its character set and collation, the position of the binary log and the tables without transactions. Lodestore keeps one history per schema. A MySQL server is identified by its `server_uuid`. MariaDB has none, so the agent makes a UUID for each server and keeps it in `mariadb-ids.json` in its state folder (`/var/lib/lodestore` by default), together with the data directory of the server and its device and inode: a server whose data directory is created again is a new server with new histories.

**Size.** A dump is one file and must fit in one entry of the snapshot tree. A dump of up to 105 GiB always fits, and a larger one fits when it is cut into larger chunks, on average at about 420 GiB. A schema whose size is over 105 GiB gets the warning `db_dump_may_exceed_limit` with each backup. A dump that does not fit ends the job with `db_dump_too_large` and writes no snapshot; back such a schema up another way, for example with [a hook](/docs/recipes/database-backup-hook/).

## Policies

```yaml
apiVersion: lodestore.io/v1alpha2
kind: BackupPolicy
metadata:
  name: mysql-nightly
spec:
  repository: main
  selector:
    matchLabels:
      role: db
  schedule:
    cron: "0 3 * * *"
  source:
    type: mysql
    excludeDatabases: [scratch]
    nonTransactional: lock
  retention:
    keepDaily: 7
```

The agent backs up every server it finds on the host. `databases` and `excludeDatabases` name schemas and apply to each server; with neither, every schema is backed up, and one created later is picked up at the next run. The server makes one job per schema. Fields, retention and the jobs that do not start are in [Backup policies](/docs/guides/policies/).

### Non-transactional tables

A dump with `--single-transaction` is consistent only for tables of an engine with transactions, such as InnoDB. A table in MyISAM, Aria, MEMORY or another engine without them is read at the moment the dump reaches it. `nonTransactional` says what to do about a schema that has such tables:

| Value | What the backup does |
|-------|----------------------|
| `warn` (default) | Backs up as usual and warns with `db_nontx_tables`; the warning lists the tables (a limited number of them) with their engine, and the snapshot page shows them |
| `lock` | Locks the tables of the schema for reading for the whole dump (`--lock-tables`), so writers wait and the dump is consistent. It is used only when the schema has such a table. The position of the binary log is not recorded then |
| `fail` | Refuses the job with `db_nontx_tables`; nothing is backed up |

The field applies to the `mysql` source only. Changing it does not change which instances the policy selects, so it needs no `snapshots:delete` on a policy with retention.

### Binlog position

When the server writes a binary log and the login may read its status and has `RELOAD`, the dump is run with `--source-data=2` (`--master-data=2` on MariaDB) and the snapshot records the file and the position, and on MySQL the GTID set that the dump header names. MariaDB snapshots record the file and the position, no GTID. The dump then takes a short global read lock at its start. The snapshot page shows one of **Binlog position**, **Binlog off** (the server writes no binary log) or **Position unavailable**; neither of the last two is a warning. With binary logging on, a login without `RELOAD`, a login that cannot read the status of the log, and a schema backed up with `nonTransactional: lock` get **Position unavailable**.

## Restore into a new schema

Open the snapshot in **Restore** and choose **Restore database**. The default is a new schema on the server the snapshot came from; the dialog lists the other servers of the same product too, with the reason when one cannot take the dump. The name defaults to `{db}_restored_{date}`, with the date of the snapshot, and is 1 to 64 characters without a space at the end. A schema of that name that already exists ends the job with `db_exists`; nothing is overwritten. The token scope is `restore:db`.

What the agent does:

1. It creates the schema with the character set and collation of the snapshot.
2. It streams the dump into `mysql --binary-mode`, with no file on disk in between, after a filter that changes four things, described under [What a restore changes](#what-a-restore-changes).
3. It accepts the result only when the whole dump was written, it ended with `-- Dump completed` and the client exited with code 0. Otherwise it drops the one schema it created.

Users and grants are not changed; `grants.sql` is there for you. A snapshot that nothing signed can be restored into a new schema only after you confirm it, and never over a live one.

The dump is a script that the server runs with the rights of the agent's login: it can run any SQL that the owners of the source schema put into their objects. That is the case for a snapshot of another host too. Restore only dumps from hosts you trust, see [Database dumps and restores](/docs/security/threat-model/#database-dumps-and-restores).

### What a restore changes

The stream goes through a filter, line by line, that changes only what would otherwise reach beyond the new schema:

- **The binary log.** `mysqldump` starts a dump with `SET @@SESSION.SQL_LOG_BIN= 0`. The filter removes that line from the header, so the restore is written to the binary log and reaches replicas. Without it a replica would not have the schema.
- **Events.** An event of the dump that is enabled is created disabled, so the restored copy does not run beside the live schema. The job names how many (`db_events_disabled`). Enable one with `ALTER EVENT … ENABLE` when the schema takes over.
- **`ALTER DATABASE` of the source.** The dump brackets routines, triggers and events with `ALTER DATABASE \`source\` CHARACTER SET … COLLATE …`. Restored under another name, these lines would change the character set of the source schema. The filter points them at the new schema.
- **The GTID state.** The dump has it as a comment, so nothing sets `gtid_purged`.

A line the filter does not understand where it must (an event in an unknown form) stops the restore and drops the new schema; the rest of the dump is passed on unchanged. To do the same by hand, see [Recovery by hand](#recovery-by-hand).

## Replace a live schema

A replace restores the snapshot over the schema it was taken from, and keeps the old schema under another name. It is for the case where the live schema is damaged and you want the snapshot back under the same name. It needs all of this, and the dialog says which is missing:

- the scope `restore:db-in-place` for an API token, or your password entered in the last 15 minutes in the web interface;
- `restore.allow_db_in_place: true` in the `agent.yaml` of the host, see [Restoring on the host](/docs/install/binary/#restoring-on-the-host). The server cannot set it. Without it the job is refused with `db_in_place_disabled`;
- a snapshot that the server signed;
- the server the snapshot was taken from, with a schema of that name on it.

MySQL has no `RENAME DATABASE`, and triggers and views do not move with their tables, so a replace is not one transaction. The steps are the ones the dialog shows:

1. Restores the snapshot into a temporary schema on the host. Needs free space for the whole dump.
2. If anything fails, stops here. `{db}` is not touched.
3. Moves the tables of `{db}` to `{db}_before_restore_{date}` and the restored tables into `{db}`.
4. Nothing is deleted.

The temporary schema is `{db}_restoring_{date}`. When a replace has already happened that day, the names get the suffix `_2` to `_9`. The date is `YYYY_MM_DD` in UTC. The names must fit in 64 characters, so the server accepts a replace only for a schema whose name is at most 36 characters (`db_name_too_long` otherwise); a longer name can be restored into a new schema.

Step 3 is the point of no return, and the part that is not atomic. Before it the agent loads the temporary schema completely, reads the definitions of every view, trigger, routine and event of both schemas and writes them to a journal (`{state_dir}/db-restore/{job_id}.sql`, mode `0600`, in a folder of mode `0700`); two schemas with more than 10,000 objects together (tables, views, triggers, routines and events), or a journal over 16 MiB, ends the job with `db_restore_failed` and `{db}` is not touched. From the point of no return the job does not stop for a cancel or for the time limit, and the steps have 10 minutes together. In order:

1. In one client session, the triggers of both schemas are dropped, the tables of `{db}` move to `{db}_before_restore_{date}` and those of the temporary schema into `{db}` with one `RENAME TABLE`, and the triggers are created again, each on its table.
2. The views, then the procedures and functions, are created one by one in their new schema and dropped from the old one.
3. The events move one by one. The events of `{db}_before_restore_{date}` are turned off; those of the restored schema are enabled as the snapshot had them. Definers and `sql_mode` of the objects are kept, and so are the grants on the schema and its tables, which belong to the name `{db}`.
4. The temporary schema, which is empty by now, is dropped.

The default character set and collation of `{db}` become those of the snapshot.

**Stop writers first.** On MySQL 8.4 the tables of both schemas are locked with `LOCK TABLES … WRITE` while they move, and writers wait. MariaDB does not allow `RENAME TABLE` under `LOCK TABLES` (error 1192), so a replace on MariaDB runs without a lock, and the job warns with `db_replace_unlocked`: a writer that runs at the moment of the swap can write to a table that has no triggers yet. Stop the applications that write to the schema before you start a replace, on either product. For a few seconds clients can see some tables from the snapshot and some from before; views, triggers, routines and events follow after the tables.

`{db}_before_restore_{date}` is the old schema, intact. It is not hidden: the next backup of "all schemas" backs it up as a schema of its own. Put it in `excludeDatabases` or drop it when you have checked the result. Lodestore never deletes a schema.

After a replace the key of the schema does not change, so the history continues.

### Finish a replace by hand

If the agent stops after the point of no return (a crash, a reboot, `kill -9`), the record `{state_dir}/db-restore/{job_id}.json` and the journal stay, and the agent finishes what it can on its own, at start, every minute, and before every database job, until the record has an outcome:

- It puts back **the triggers** on their tables, wherever the tables are now. Nothing else is repaired automatically.
- It ends a client session of the job that outlived the agent, found by the lock `lodestore-replace-{job_id}`.

The report of the job is `db_replace_incomplete`, with the step that was reached, the path of the journal and the number of triggers put back. Finish the **views, procedures, functions and events**, and the dropping of the temporary schema, by hand, from the journal. It is a commented SQL script in the order of the steps, with the definitions of the objects. Look at what is on the server first (which tables, views, routines and events are in `{db}` and in `{db}_before_restore_{date}`), then run only the parts that have not happened:

```sh
sudo mysql --binary-mode < part-of-the-journal.sql
```

When the schema is as you want it, delete the record `{job_id}.json`, and the journal and the `.objects` file next to it if you no longer need them. Until the record is deleted, the agent refuses a new restore or replace of this schema with `db_restore_pending`, with the path of the record. If the server was not reachable when the agent stopped, the report says that the agent puts the triggers back as soon as it can reach it.

A replace that stops before the point of no return leaves nothing to finish: `{db}` was not touched, and the agent drops the temporary schema. A restore into a new schema that is cut leaves the unfinished schema on the server; the agent only reports it (`db_restore_interrupted`), so drop the schema by hand.

Stopping the service waits for a replace that is past the point of no return. The unit of the agent has `KillMode=mixed` and `TimeoutStopSec=12min`, so `systemctl stop`, `systemctl restart` and a shutdown wait up to 11 minutes for the steps to end instead of killing them. A host that was installed before this version has a unit without these lines: run the install command of [Add a host](/docs/quickstart/#add-a-host) again, without `--force`. On a host that is already registered it keeps the identity, updates the binary and rewrites the unit.

## Recovery by hand

The bucket and the repository password or recovery key are enough to get a schema back, with `lode` and the `mysql` client and without the server. Set up `lode` as in [Restore without the server](/docs/recipes/restore-without-server/), then find the snapshot:

```sh
lode snapshots --source-type mysql
```

Take the id of the snapshot. A snapshot of a schema is not `latest`: name it by its id, or take the newest of one schema with `latest@mysql/{server uuid}/{schema}`.

Create the schema, with the character set and collation that the snapshot page shows, and load the dump. The dump has no `CREATE DATABASE`, so the schema must exist:

```sh
set -o pipefail
sudo mysql -e 'CREATE DATABASE shop_restored CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci'
lode dump SNAPSHOT_ID /database.sql | sudo mysql --binary-mode --default-character-set=utf8mb4 --database=shop_restored
```

That is what a restore into the schema of the same name does. For another name, three things in the dump need your attention, and the agent's filter does them:

- the line `SET @@SESSION.SQL_LOG_BIN= 0;` at the top of a MySQL dump keeps the load out of the binary log; remove it, as the agent does, if replicas should get the schema;
- the lines `ALTER DATABASE \`shop\` CHARACTER SET … COLLATE …` around routines, triggers and events name the source schema, so loaded as they are they change the character set of the schema `shop`: change the name in them to the new schema, or drop them;
- every event that is `ENABLE` should be created `DISABLE` while the schema is a copy.

`sed` can do the first two for a dump of reasonable size:

```sh
lode dump SNAPSHOT_ID /database.sql \
  | sed -e '/^SET @@SESSION.SQL_LOG_BIN= 0;$/d' -e 's/^ALTER DATABASE `shop` /ALTER DATABASE `shop_restored` /' \
  | sudo mysql --binary-mode --default-character-set=utf8mb4 --database=shop_restored
```

A dump of MariaDB has no `SQL_LOG_BIN` line. The users and grants are in `grants.sql`; read it, change what you need and run it yourself:

```sh
lode dump SNAPSHOT_ID /grants.sql
```

## Limits

- **One dump, one entry.** At most 105 GiB are guaranteed, as above.
- **Not one transaction.** A replace moves objects one at a time, see [Replace a live schema](#replace-a-live-schema). A restore into a new schema is not atomic either; on failure the new schema is dropped.
- **Non-transactional tables.** The dump of such a table is consistent only with `nonTransactional: lock`.
- **Grants.** They are not applied. `grants.sql` has the users that hold a privilege on the schema and not those that hold a pattern grant or a global one.
- **MySQL only by e2e.** MySQL 8.4 is covered by the end-to-end checks, not by the tests of the agent that run against a real server; MariaDB is covered by both.
- **Same product, same or newer server.** A snapshot restores into a server of the same product and the same or a newer version, never an older one.
- **Another host.** A snapshot can be restored on another host that has an agent. The dump is executable SQL of the source and runs there with the agent's login; see the [threat model](/docs/security/threat-model/#database-dumps-and-restores). A replace works only on the server the snapshot was taken from.
- **Not covered.** Physical backups (`mysqlbackup`, `mariabackup`), point-in-time recovery from the binary log, replication objects and remote or managed servers (such as RDS) are not part of this source. The binlog position in the snapshot is there for you to use.
