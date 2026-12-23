---
title: "ADR 0010: Database dumps"
description: "How Lodestore backs up PostgreSQL, MySQL and MariaDB with native dumps: the snapshot layout and its metadata, the identity of a MariaDB server, the credentials files of the agent, the two-phase commit of a snapshot, the restore into a new database, the replacement of a live one, the record that makes a restore repairable, and the names that end up in buckets and configuration."
---
Status: Accepted
Date: 2026-12-02

## Context

[ADR 0007](/docs/adr/0007-source-model/) gave a database a place in the source model: one database is one source instance with its own history and retention. The agent already found the servers of a host and listed their databases (`source:postgres` and `source:mysql` in the sources of a host); this ADR is the decision to back them up and restore them.

Three things shape the decision.

- A restore is the dangerous half. A dump is a script that a database superuser runs, and a database on the same server is live data. A restore must never destroy data before the replacement is whole, a crash in the middle must leave a record that tells what is left, and the server must not be able to make the agent run anything the host did not allow.
- The agent is root on the host and has no key that can delete from the repository. A database password must not reach the server, a policy, a log or a command line.
- The layout of a dump in a snapshot, its metadata and the names below end up in users' buckets and configuration. They are fixed here before any code writes them and are changed only by a new ADR; a change of a layout is a new `db_layout` next to this one.

## Decision

### Snapshot layout

One database, or one MySQL or MariaDB schema, is one snapshot of one source instance. The snapshot has two files at the root of its tree, with fixed names, and no other entry:

| Engine | Dump | Next to it |
|--------|------|------------|
| PostgreSQL | `/database.dump`: `pg_dump --format=custom --compress=0` | `/globals.sql`: `pg_dumpall --globals-only` of the cluster |
| MySQL, MariaDB | `/database.sql`: `mysqldump` or `mariadb-dump` | `/grants.sql`: `SHOW CREATE USER` and `SHOW GRANTS` of the users that hold a privilege on exactly this schema |

The dump is an ordinary file, so a file restore, a download and `lode restore` work on it without a change. It is stored uncompressed by the client because Lodestore compresses and deduplicates it. Every snapshot holds its own `globals.sql` or `grants.sql`: there is no separate instance for the roles of a cluster, and each snapshot is enough for a recovery.

A dump is one tree entry, and one entry lists at most about 430,000 chunks. A dump of up to 105 GiB is guaranteed to fit (the minimum chunk size times that number), one of about 420 GiB on average. A larger dump ends the job with `db_dump_too_large` and writes no snapshot; a database over the guaranteed size gets `db_dump_may_exceed_limit` before. `globals.sql` and `grants.sql` are at most 16 MiB.

The metadata of the snapshot are the keys of the source record (ADR 0007), all of them claims of the agent that decide no right:

| Key | Meaning |
|-----|---------|
| `db_layout` | `1`. A reader that does not know the value refuses the snapshot |
| `engine` | `postgres`, `mysql` or `mariadb` |
| `database` | The name of the database or schema |
| `server_version`, `port` | Of the server that was dumped |
| `client_tool`, `client_version` | `pg_dump`, `mysqldump` or `mariadb-dump`, and its version |
| `db_size` | The size on disk, in bytes |
| `encoding`, `lc_collate`, `lc_ctype`, `locale_provider` (`libc`, `icu`, `builtin`), `locale` | PostgreSQL creation properties |
| `charset`, `collation` | MySQL and MariaDB creation properties |
| `globals` | `full` or `no_passwords` (PostgreSQL) |
| `owner`, `public_privs` | The owner, and the rights of PUBLIC as `none` or a subset of `C`, `T`, `c` (PostgreSQL) |
| `db_extra` | Which properties the database has beyond those: `acl`, `settings`, `comment`, `connlimit` (PostgreSQL) |
| `binlog` | `on`, `off` or `unavailable` (MySQL, MariaDB) |
| `binlog_file`, `binlog_pos`, `binlog_gtid`, `binlog_gtid_in_dump` | The position the dump is consistent with; only with `binlog` `on` |
| `nontx`, `nontx_total`, `nontx_tables` | What `nonTransactional` was, how many tables have no transactions, and `name(ENGINE)` of as many as fit |

Everything read back from a snapshot is untrusted: a reader checks the manifest, the metadata (canonical form, allowed characters, lengths), the two file names and the sizes of the side file, and the fuzz target `db_layout` feeds hostile input to all of it. A value that reaches a statement (a locale, a character set, an owner) passes an allow list of characters first.

### Identity

The key of a PostgreSQL database is `postgres/{system_identifier}/{oid}`, and the key of a MySQL or MariaDB schema is `mysql/{server id}/{schema}` ([ADR 0007](/docs/adr/0007-source-model/)). A database that is dropped and created again has a new oid and is a new instance.

MySQL has `server_uuid`. MariaDB has none, so the agent generates a UUID per server and keeps it in `mariadb-ids.json` in its state folder, together with the data directory of the server and the device and inode of that directory. A directory that is created again is a new server. The file is written atomically with mode `0600`, holds at most 64 servers, and a damaged one is moved aside and ids are made again.

### Credentials

The agent signs in over the local socket without a password, as discovery does: PostgreSQL through peer authentication as the operating system user that owns the socket, MySQL and MariaDB as `root` through `auth_socket` or `unix_socket`. A server where that is not possible needs a credentials file, named in the host's own `agent.yaml` and nowhere else:

```yaml
databases:
  postgres:
    - {port: 5432, user: backup, password_file: /etc/lodestore/pg-5432.pass}
  mysql:
    - {socket: /run/mysqld/mysqld.sock, options_file: /etc/lodestore/mysql.cnf}
```

A policy and the API have no such field, so a server that is taken over cannot make the agent read a file. The agent hands the file to the client by path, through `PGPASSFILE` or `--defaults-extra-file`, and never reads it. The path must be absolute and clean, name a regular file owned by root with mode `0600` or stricter, and every directory above it must be owned by root and not writable by group or others, with no symlink on the way. A file that fails ends the job with `db_credentials_unsafe` before a client starts; no file and no peer account is `db_access_denied`. Discovery and backup use the same file, so the host page and the backup agree.

The clients start with a cleared environment, in their own process group, with names that reach SQL or a connection string only through a quoting function that is tested against reference parsers. What a client prints is clipped to 256 bytes before it reaches a log or a job message. With an option file of MySQL it is reduced to the error code, the SQLSTATE and a fixed text, because the client can echo a line of the file; otherwise it is scrubbed of option-parsing errors and `name=value` pairs.

### Clients

The agent starts clients from fixed system directories only, owned by root and not writable by others. PostgreSQL clients are taken from the directory of the major version of the server if installed, otherwise the newest one that is not older than the server; a restore needs clients at least as new as the tool that wrote the dump. The MySQL and MariaDB clients are those of `/usr/bin` of the same product, not older than the server in major and minor version. The versions of server and client are recorded in the snapshot.

### Backup and the two-phase commit

A backup is one stream: the client writes the dump to its standard output, the agent chunks, compresses, encrypts and uploads it, and nothing is on disk. The snapshot is written in two phases. The first uploads the dump and the side file and returns a pending snapshot; the second writes the snapshot object. The second happens only after

- the client ended with exit code 0 (for MySQL also: the stream ends with the line `-- Dump completed`, because a client that is cut can exit 0), and
- the agent has asked the server once more and the database with the oid the job names still has the name the job names (`db_changed_during_dump` otherwise).

Until then the uploaded data are unreferenced and cleanup removes them. A cancel, a time limit or a failed check leaves no snapshot.

PostgreSQL globals are read with `pg_dumpall --globals-only`; a login that cannot read `pg_authid` gets `--no-role-passwords`, and the snapshot records `globals: no_passwords`. MySQL and MariaDB are dumped with `--single-transaction --quick --routines --events --triggers --hex-blob --no-tablespaces --skip-dump-date`, `--set-gtid-purged=COMMENTED` on MySQL, and `--source-data=2` (`--master-data=2` on MariaDB) when the binary log is on and its status can be read. The field `nonTransactional` of the policy (`warn`, the default, `lock` or `fail`) says what to do about tables without transactions; `lock` replaces `--single-transaction` with `--lock-tables` and records no position. Options that a group of `/etc/mysql/my.cnf` could change for a dump are set again after the login.

### Restore into a new database

A restore is a job with a database target in its restore spec: the name, the server (system identifier or server id and port), whether it replaces, the oid the user confirmed, the snapshot manifest, the engine and the version of the dump tool. The server builds the target from the facts the agents last reported; the agent checks the flag, the oid and the name again, because nothing the agent claims grants a right.

A new database is created without `IF NOT EXISTS`, so an existing one is refused (`db_exists`). PostgreSQL: `CREATE DATABASE` from `template0` with the encoding, locale and provider of the snapshot, closed at once (`CONNECTION LIMIT 0`, no rights for PUBLIC, owned by the account of the agent), then the roles that `globals.sql` names and the server lacks are created without login and without a password, and the dump streams into `pg_restore --single-transaction --exit-on-error`. Only after `pg_restore` ended with code 0 does one script give the database the owner of the source (when that role exists), the rights of PUBLIC of the source and `CONNECTION LIMIT -1`. Existing roles are not changed. The rights of named roles, `ALTER DATABASE … SET`, `ALTER ROLE … IN DATABASE … SET`, the comment and the connection limit are not applied to a database with another name; the job says which (`db_props_not_applied`). The free space of the file system of `data_directory` is checked first. MySQL and MariaDB: `CREATE DATABASE` with the character set and collation of the snapshot, then an account `lodestore_r_<20 hex>`@`localhost` with a random password and the privileges `SELECT`, `INSERT`, `UPDATE`, `DELETE`, `CREATE`, `DROP`, `ALTER`, `INDEX`, `REFERENCES`, `CREATE VIEW`, `SHOW VIEW`, `TRIGGER`, `CREATE ROUTINE`, `ALTER ROUTINE`, `EXECUTE`, `EVENT` and `LOCK TABLES` on that schema only, one session (`MAX_USER_CONNECTIONS 1`), and the dump streams through a filter into a client that signs in as that account with its own option file (`--defaults-file`). The login of the agent makes the account with `sql_log_bin = 0` (and `sql_log_off` on MariaDB) and does not load the dump. `grants.sql` is never applied.

The filter reads the stream the way the dump client does, over every byte, and passes only the statement forms that `mysqldump` and `mariadb-dump` print, refusing the rest. It changes only what would reach beyond the new schema: it removes the `SQL_LOG_BIN` line of the header, so the restore is written to the binary log; it creates enabled events disabled; it points the `ALTER DATABASE` lines of the source name at the target; and it points the schema qualifiers in the header of a trigger at the target. The client starts with an explicit `sql_mode` and `SET NAMES utf8mb4`, and the filter refuses a dump that sets a session character set in which a byte of a character can be read as a backslash or a quote (`gbk`, `sjis`, `big5`, `cp932`, `gb18030`) or one it does not know. The filter is the second layer; the rights of the account are the boundary (decision D-09 of phase 27.1): during the restore the dump cannot change other schemas, accounts or global settings, and a statement that needs rights on another schema fails the job with `db_cross_schema_reference`. PostgreSQL has no such boundary: `pg_restore` runs as a superuser, and this ADR does not promise one. The filter also sends every `DEFINER` as `CURRENT_USER`, keeps a SHA-256 of each statement that creates an object, refuses an object defined twice, `DATA DIRECTORY` and `INDEX DIRECTORY`, a `DEFINER =` away from the head of a statement and `*/` inside a literal of an executable comment, and drops the `SQL_LOG_BIN` line at the end of a dump with GTIDs. The bodies of objects are not rewritten, and the restore names those that mention the source schema (`db_source_referenced`). The stream is accepted only when it ended with `-- Dump completed`.

After the load the agent locks the account and, with its own login, gives each object its original definer. It reads the object with `SHOW CREATE` and accepts it only when the text equals the statement that passed the filter; a view whose text the server prints differently is made again from that statement under the account in one prepared statement and accepted only when `SHOW CREATE VIEW` is the same before and after; events stay disabled in a new schema. The statements run through the `mysql` client, so an object whose text holds client commands is refused. Any mismatch fails the job with `db_definer_not_restored` and no object gets its definer back. The original definers are an accepted risk: the objects run with them later, as after `mysql < dump`. A missing definer account is made with `ACCOUNT LOCK` and a random password that is not kept (written to the binary log, listed as `roles_created`), unless it would take over the sign-in of an existing account (M2), and the account of the load is dropped only when no object names it, otherwise it stays locked without privileges (`db_load_account_kept`).

With the binary log on and `log_bin_trust_function_creators` at 0, the agent sets the flag to 1 for the load and the re-creation and back to its value after (`db_function_creators_trusted`), unless `binlog_format` is `STATEMENT`: a dump with a trigger or a function is then refused before anything changes (`db_binlog_statement`). Before the first change the agent refuses when the server gives every account more than one schema: `mandatory_roles`, `PUBLIC` on MariaDB, anonymous rows with rights (`db_restore_isolation`). On Galera the restore goes on with a warning (`db_galera_accounts`). A server restores a dump of its own product and of its own version or an older one (the major version for PostgreSQL, major and minor for MySQL and MariaDB).

If a restore fails before the dump is loaded, the agent drops the one database it created, found by its name and oid together in one script of `psql` and only while it is closed (MySQL: by its name, which the record holds). A database that was loaded is never dropped by a repair, and the job counts as a success.

### Replacing a live database

Replacing writes over the database the snapshot was taken from, on that server only. It needs the scope `restore:db-in-place`, a recent password for a session, a signed snapshot, and `restore.allow_db_in_place: true` in the `agent.yaml` of the host, which the server cannot set. It never deletes the live database: the snapshot is restored into a temporary database first, and only when that succeeded, and the agent has written down what it is about to do, is the live one renamed out of the way.

**PostgreSQL.** The temporary database `{db}_restoring_{date}_{hex4}`, with a random suffix, is created closed (`CONNECTION LIMIT 0`) and filled. Then the sessions of `{db}` are ended and the database is closed (`ALLOW_CONNECTIONS false`), and in one transaction `{db}` is renamed to `{db}_before_restore_{date}`, the temporary database to `{db}`, and the database-level properties of the live database are copied to it: the owner, the access list with grant options, the connection limit, the comment, the settings of the database and of roles in the database, and whether it accepts connections. The old database stays closed. The transaction commits as a whole or not at all, and what the catalog says afterwards, never how a session ended, decides what happened. The default tablespace, `datistemplate` and security labels are not copied, and rights granted by a role other than the owner come out as granted by the owner.

**MySQL and MariaDB.** There is no `RENAME DATABASE`, and triggers and views do not move with their tables, so the order is fixed and is not one transaction. The temporary schema `{db}_restoring_{date}` is filled; the definitions of all objects of both schemas are written to a journal before the live schema is touched. The temporary schema is filled under the load account in the same way as a new schema, with the same checks and definers, before the live schema is touched; the replace does not keep the flag at 1 through its steps, so with the binary log on it refuses before the point of no return when the login lacks `SUPER` for the functions and triggers or a function is not deterministic. Then, in one session, the agent takes a lock, tries the table locks and prepares the schemas, and everything that can fail goes wrong there, before anything of the live schema has changed; the point of no return is the written note that the first trigger is dropped. After it the triggers of both schemas are dropped, the tables of `{db}` move to `{db}_before_restore_{date}` and those of the temporary schema into `{db}` with one `RENAME TABLE`, and the triggers are created again; views, procedures, functions and events follow one by one; the temporary schema is dropped. On MySQL 8.4 the tables are under `LOCK TABLES … WRITE`. MariaDB refuses `RENAME TABLE` under `LOCK TABLES`, so a replace there is unlocked and says so (`db_replace_unlocked`). A schema with more than 10,000 objects or a journal over 16 MiB is not replaced. The dialog and the guide say that the move is not atomic and that writers should be stopped first.

Both names, `…_restoring_{date}` and `…_before_restore_{date}`, carry the UTC date `YYYY_MM_DD`, and `_2` to `_9` when taken; on PostgreSQL the temporary name also ends in four random hexadecimal characters. The server refuses a replace when the name plus 28 bytes does not fit the limit of the engine.

Past the point of no return a replace does not stop for a cancel or the time limit, and has 10 minutes. A stopping agent waits for it (`KillMode=mixed` and `TimeoutStopSec=12min` in its unit, and a wait of up to 11 minutes).

### The record and the repair

After it has created what it restores into (on PostgreSQL the missing roles and an empty database closed to connections, a temporary one for a replace; on MySQL and MariaDB an empty schema, a temporary one for a replace), and before it loads the dump or closes or renames anything live, the agent writes a record of the job to `{state_dir}/db-restore/{job_id}.json` (folder `0700`, file `0600`, read with `O_NOFOLLOW`, at most 64 records of 64 KiB). It holds the names and the oids of what the job created and renamed and the step it reached. When it cannot be written, the job drops the empty database or schema it created (a PostgreSQL database by name and oid) and does not start; the roles stay. A job that ends cleanly removes it. If the agent is stopped after it created that empty database or schema and before the record is written, nothing names it: it stays, empty, and a new restore under that name is refused with `db_exists` until a person drops it. A record that is left, because the agent was killed, the host rebooted or the server could not be reached, is repaired by the agent at start, every minute and before every database job, with the credentials of `agent.yaml` read again each time, and never by the exit code of a command:

- a new PostgreSQL database that the job created is dropped only if the name still has the oid of the record, the database is closed and the step is before the end of the load; a loaded database is opened instead;
- a PostgreSQL replace is decided by the catalog: swapped (the restored database is `{db}`, nothing is deleted), not swapped (`{db}` is opened again, the temporary database dropped), or names that say neither (reported, nothing changed);
- a MySQL replace that stopped before the point of no return is undone (the default of `{db}` is back and the empty schema for the old tables is dropped), with the temporary schema named for a person to drop; one that stopped after it gets its triggers back, wherever its tables are; the rest is finished by a person from the journal `{state_dir}/db-restore/{job_id}.sql`, and the record stays (`keep`) until the person deletes it;
- the load account and the flag of a MySQL restore: the record names the account (`account`) before it is created and the value the flag had (`trust_orig`) before it is changed, and the repair seals, ends the sessions of and drops the account and puts the flag back, before the branch of the mode, with the same name check (`lodestore_r_` and a fixed form) that stops it from touching another account. An open record that holds either blocks every new restore on that server with `db_restore_pending`; a record of a succeeded job is repaired and then ends as a success;
- a new MySQL schema that was cut while it loaded is reported and left to be dropped by hand; one whose load ended is complete and left alone.

The two new fields are optional (`serde` default) and the record version stays 1, so a record of an earlier agent is read. The other way round it does not work: an agent from before phase 27.1 releases a record without knowing `account` and `trust_orig` and leaves the account, its option file and the raised flag, so the guide asks to wait for an empty `db-restore/` before a rollback and to check `lodestore_r_%` and the flag after it. The report of an interrupted job carries the record path, the step, and, while the repair has not run, `pending` and the command that opens a PostgreSQL database. A new restore or replace of a database that an open record names is refused with `db_restore_pending`.

### Restore by hand

No new command exists. `lode restore` and `lode dump` put the dump and the side file out of the bucket without the server, and `pg_restore` or `mysql` loads them; the guides give the commands. The end-to-end tests run exactly those commands.

## Consequences

- The format gains a layout of a database snapshot with fixed file names, the metadata above and the claim `db_layout` `1`. `format_version` stays 1, and the existing fixtures do not change; a new fixture holds the vectors of the layout.
- A database snapshot is an ordinary tree: a `lode` from before this ADR lists it, restores its two files by id and dumps them to a file.
- A restore into a new database is the default and the safe action. A replace needs a scope, a recent password and a flag on the host, and does not lose the old database.
- The agent keeps a small state of its own, `mariadb-ids.json` and `db-restore/`, outside the repository.
- Every snapshot repeats the roles or grants of its server. They are small, and each snapshot recovers on its own.
- A database over about 105 GiB is not guaranteed to fit. Such a database is backed up through a hook until a layout with more than one entry exists, which is a new `db_layout`.
- A server that is taken over can queue a restore, but not one that the host did not allow: the agent checks the flag of the host, the oid and the name itself, a replace is limited to the server of the snapshot, and what the agent claims never widens what the server does.
- The dump of a PostgreSQL snapshot is SQL that the target server runs as a superuser. A MySQL or MariaDB dump runs under an account with rights on one schema, but its objects keep their original definers. A snapshot from a host that is not trusted must not be restored; the threat model states it.

## Names

These names are public and fixed by this ADR:

| What | Name |
|------|------|
| Layout version | `db_layout` = `1` |
| Files of PostgreSQL | `/database.dump`, `/globals.sql` |
| Files of MySQL and MariaDB | `/database.sql`, `/grants.sql` |
| Metadata keys | `db_layout`, `engine` (`postgres`, `mysql`, `mariadb`), `database`, `server_version`, `port`, `client_tool`, `client_version`, `db_size`, `encoding`, `lc_collate`, `lc_ctype`, `locale_provider`, `locale`, `charset`, `collation`, `globals` (`full`, `no_passwords`), `owner`, `public_privs`, `db_extra` (`acl`, `settings`, `comment`, `connlimit`), `binlog` (`on`, `off`, `unavailable`), `binlog_file`, `binlog_pos`, `binlog_gtid`, `binlog_gtid_in_dump`, `nontx` (`warn`, `lock`, `fail`), `nontx_total`, `nontx_tables` |
| Keys of instances | `postgres/{system_identifier}/{oid}`, `mysql/{server uuid}/{schema}` |
| Agent capabilities | `source:postgres`, `source:mysql`, `db_restore_v1` |
| Policy field | `nonTransactional` (`warn`, `lock`, `fail`) of a `mysql` source |
| `agent.yaml` | `databases.postgres[]` (`port`, `user`, `password_file`), `databases.mysql[]` (`socket`, `options_file`), `restore.allow_db_in_place` |
| State of the agent | `mariadb-ids.json`, `db-restore/{job_id}.json`, `db-restore/{job_id}.sql`, `db-restore/{job_id}.objects`, `db-restore/{job_id}.cnf` (the option file of the load account of MySQL and MariaDB) |
| Account of a MySQL restore | `lodestore_r_<20 hex>`@`localhost` |
| Lock of a MySQL replace | `lodestore-replace-{job_id}` |
| Names of a replace | PostgreSQL: `{db}_restoring_{YYYY_MM_DD}_{hex4}` and `{db}_before_restore_{YYYY_MM_DD}`; MySQL and MariaDB: `{db}_restoring_{YYYY_MM_DD}` and `{db}_before_restore_{YYYY_MM_DD}`; `_2` to `_9` when taken |
| Default name of a new database | `{db}_restored_{YYYY_MM_DD}` of the snapshot |
| Scopes | `restore:db`, `restore:db-in-place` |
| Routes | `GET /api/v1/restore/snapshots/{id}/database`, `GET /api/v1/restore/snapshots/{id}/database/targets`, `POST /api/v1/restores/database` |
| Errors of a backup | `db_access_denied`, `db_credentials_unsafe`, `db_client_missing`, `db_client_too_old`, `db_dump_failed`, `db_dump_too_large`, `db_changed_during_dump`, `db_nontx_tables` |
| Errors of a restore | `db_server_not_found`, `db_engine_mismatch`, `db_exists`, `db_restore_failed`, `db_restore_isolation`, `db_definer_not_restored`, `db_cross_schema_reference`, `db_binlog_statement`, `db_restore_interrupted`, `db_replace_interrupted`, `db_replace_incomplete`, `db_restore_pending`, `db_target_changed`, `db_target_busy`, `db_no_space`, `db_name_too_long`, `db_in_place_disabled`, `agent_restarted` |
| Errors of the server API | `restore_snapshot_not_db`, `db_snapshot_unreadable`, `db_facts_stale`, `db_server_unreachable`, `db_not_found`, `db_target_incompatible`, `db_replace_other_server`, `restore_agent_outdated`, `restore_unverified_in_place`, `restore_unverified_not_confirmed` |
| Events | `db_dump_may_exceed_limit`, `db_nontx_tables`, `db_grants_incomplete`, `db_create_property_not_recorded`, `db_owner_not_recorded`, `db_roles_created`, `db_owner_missing`, `db_props_not_applied`, `db_space_unknown`, `db_events_disabled`, `db_galera_accounts`, `db_function_creators_trusted`, `db_load_account_kept`, `db_replace_step`, `db_replace_started`, `db_replace_unlocked` |
| Unit of the agent | `KillMode=mixed`, `TimeoutStopSec=12min` |
| Fuzz target | `db_layout` |

## Alternatives considered

- **A password in the policy or the API.** Rejected: the server would hold a database password and could make a root process read any file. The path of a file in the agent's own configuration is the same model as the allow list of hooks.
- **A separate instance for the roles of a cluster.** Rejected: it adds a history to keep, to retain and to find at restore time. A copy in every snapshot costs a few kilobytes and makes each snapshot enough for recovery.
- **A dump in the directory format, or several files per database.** It would allow parallel dump and restore, and it would cost a layout with many entries and a more complex restore through the server. A single file keeps the file restore, the download and the recipe without the server unchanged. The size limit is the price and is a `db_layout` 2 later.
- **Restoring over a live database with `--clean`, or dropping it first.** Rejected: a failure in the middle would lose the database. A restore into a temporary database and a rename loses nothing and rolls back by renaming.
- **Applying `grants.sql` on restore.** Rejected for MySQL: a user is not separable from a host and a password, and a restore of one schema must not change accounts. PostgreSQL roles that the dump needs are created without login, because owners and grants refer to them.
- **A MySQL replace as one transaction.** Not possible: DDL commits, triggers and views stay with their schema, and MariaDB refuses a rename under a table lock. The order of the steps, the journal and the repair of triggers are the answer, and the dialog and the guide say plainly that the move is not atomic.
- **Physical backup and point-in-time recovery.** Out of scope here: a dump is logical and takes the whole database. A physical backup of PostgreSQL is a separate source, `postgres-cluster`, with the WAL archive of the cluster as the stream `postgres-wal` ([ADR 0007](/docs/adr/0007-source-model/), [PostgreSQL physical backups and WAL archiving](/docs/guides/postgresql-pitr/)). A physical backup restores to a moment in time; MySQL and MariaDB have no physical backup.
