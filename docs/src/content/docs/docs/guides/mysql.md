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

The login of an option file is not `root@localhost` through the socket, so it needs the privileges that root has. A backup reads the definitions of the objects of the schema (`SHOW CREATE` must not answer `NULL`), and a replace also needs `EVENT`, `TRIGGER`, `CREATE ROUTINE` and, on MySQL, `LOCK TABLES`, and the privileges to create objects with their original definer. On MySQL 8.2 and later that is `SET_ANY_DEFINER` for an object whose definer is another account and, when that account does not exist on the server, `ALLOW_NONEXISTENT_DEFINER` as well; before 8.2 it is `SET_USER_ID` or `SUPER`. Grant them to the login itself: privileges that come through a role are not seen, and the replace then refuses before it changes anything, naming the objects and the privileges. The checks ran with `root` and with an account that has all privileges.

A restore needs more, because it makes the account that loads the dump ([The account that loads the dump](#the-account-that-loads-the-dump)) and gives the objects their definers back. The login needs:

- `CREATE USER`, and `GRANT OPTION` together with the privileges that the load account gets on the schema (the list is in that section);
- `SESSION_VARIABLES_ADMIN` or `SYSTEM_VARIABLES_ADMIN` on MySQL, `BINLOG ADMIN` on MariaDB, so that making and dropping the account stays out of the binary log, and on MariaDB `SUPER`, which setting `sql_log_off` takes, so that the password of the account stays out of the general log (the slow log of the session is turned off too, which needs no right). A MariaDB login without `SUPER` fails the restore with error 1227 before the account exists. On MySQL with `log_raw` and `general_log` on, the login also sets `sql_log_off`, because the general log would then hold the password as it was sent; a login that may not fails the restore with a message that names `log_raw`, before the account exists;
- `SYSTEM_VARIABLES_ADMIN` for `log_bin_trust_function_creators`, which the restore raises for a while when the binary log is on and the dump has a trigger or a function ([What a restore changes](#what-a-restore-changes));
- `CONNECTION_ADMIN` (`CONNECTION ADMIN` on MariaDB), to end the sessions of the account;
- `SET_ANY_DEFINER` on MySQL 8.2 and later, `SET USER` on MariaDB, to give an object its original definer;
- global `SELECT`, to read the grant tables, and global `TRIGGER` and `EVENT`, so that it sees every trigger and event of the server.

`root` through the socket has all of them. A login that cannot make the account fails the restore with `db_restore_failed` and the number of the error, before the dump is loaded, and leaves no account and no record that would refuse the next restore with `db_restore_pending`. A login without `TRIGGER` and `EVENT` cannot give them to the load account, so it fails this way too (error 1044). A login that holds them, but not globally (on a pattern of schemas, or through a role, which the agent does not see), loads the dump, but the agent cannot prove that no object names the load account as its definer: it does not drop the account but leaves it locked and without privileges, and warns with `db_load_account_kept` and the command that drops it. The same warning comes when the account cannot be dropped.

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

**A run that could not see everything.** When the agent could not list the schemas of a server (no credentials for it), or the list was cut short, a run of a policy with "all schemas" fails with `source_unknown`, and a run of a policy that names `databases` fails with `source_not_found` when no listed server has one of the names, or with `source_unknown` when the list is incomplete. The message names the ports and the names. The schemas that were found are still backed up, so a run never reports success for schemas it could not see. A server without credentials, with "all schemas", fails every run until you give the agent an option file for it in `agent.yaml`, as above, or name the schemas in the policy. With named `databases`, a server the agent cannot list is not checked: a schema of the same name on that server is not backed up when the name is found on another server of the host, and the run succeeds, because the policy has no way to name a server. The way out is an option file for that server. A second server with the same `server_uuid` on the host, such as a replica or a copy of the data directory, is not backed up on its own.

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

1. It checks the server before it changes anything (see [The account that loads the dump](#the-account-that-loads-the-dump)) and creates the schema with the character set and collation of the snapshot.
2. It makes the account that loads the dump, with rights on that one schema, and streams the dump into `mysql --binary-mode` under that account, with no file on disk in between, after a filter that lets through only what the dump clients print, described under [What a restore changes](#what-a-restore-changes).
3. When the client has ended, it reads every view, trigger, procedure, function and event back and compares it with what the filter let through, locks the account, gives each object its original definer, and drops the account.
4. It accepts the result only when the whole dump was written, it ended with `-- Dump completed` and the client exited with code 0. Otherwise it drops the schema it created and the account.

Users and grants are not changed; `grants.sql` is there for you. A snapshot that nothing signed can be restored into a new schema only after you confirm it, and never over a live one.

The dump is a script, and it can hold any SQL that the owners of the source schema put into their objects. That is the case for a snapshot of another host too. During the restore the script runs as an account that can touch one schema only, so it cannot change other schemas, accounts or settings of the server; after the restore, its views, triggers, routines and events run with the definers they had in the source, as if you had loaded the dump by hand. Restore only dumps from hosts you trust, see [Database dumps and restores](/docs/security/threat-model/#database-dumps-and-restores).

## The account that loads the dump

A restore into a new schema and a replace do not run the dump as `root` or as the login of your option file. For each job the agent makes an account `lodestore_r_` followed by 20 random hexadecimal digits, at `localhost`, with a random password of 40 characters, and loads the dump under it. The account:

- has `SELECT`, `INSERT`, `UPDATE`, `DELETE`, `CREATE`, `DROP`, `ALTER`, `INDEX`, `REFERENCES`, `CREATE VIEW`, `SHOW VIEW`, `TRIGGER`, `CREATE ROUTINE`, `ALTER ROUTINE`, `EXECUTE`, `EVENT` and `LOCK TABLES` on the one schema that the job fills (the new schema, or the temporary schema `{db}_restoring_{date}` of a replace), and nothing else: no global privilege, no `GRANT OPTION`, no `CREATE TEMPORARY TABLES`, no `FILE`, no right on any other schema;
- may open one session at a time (`MAX_USER_CONNECTIONS 1`);
- is used by a client that reads only its own option file (`--defaults-file`, mode `0600`, in the `db-restore` folder of the state folder, deleted when the job ends); the password is in no command line, no environment variable, no log and no job message, which a test checks with a canary;
- is locked and has its privileges revoked as soon as the client has ended, and dropped after the agent has checked that no object names it as its definer. A job that fails or is cancelled drops it at once, and if the agent itself stops or is killed, the repair drops it at the next start, every minute and before every database job, from the record of the job, which names the account before it is created. Until then a new restore on that server is refused with `db_restore_pending`.

A dump that tries something beyond its schema does not get it: the server refuses with an access error, the job fails with `db_restore_failed`, and the schema and the account are removed. A statement that needs rights on another schema, for example a foreign key to a table of another schema or a view over it, ends the job with `db_cross_schema_reference`; the message names the object and the line of the dump. Nothing is skipped. Load such a dump by hand, see [Recovery by hand](#recovery-by-hand).

**Checks before the first change.** The restore refuses with `db_restore_isolation` when the server would give the account more than the one schema: a non-empty `mandatory_roles`, rights granted to `PUBLIC` (MariaDB), an anonymous account (an empty `User` in `mysql.user` or `mysql.db`) that has rights the account would get, or a storage engine whose table connects to a server as an account it names, the server itself included: `FEDERATED` (FederatedX on MariaDB), `CONNECT` or `Spider`, when `information_schema.ENGINES` shows it as available. The message names what it found. Empty `mandatory_roles`, revoke the rights of `PUBLIC`, drop the anonymous account or revoke its rights, or uninstall the engine (`UNINSTALL SONAME 'ha_federatedx'`), and run the restore again, or load the dump by hand. A server whose grants of `PUBLIC` cannot be read fails the restore too. After the account is made the agent reads its grants back and refuses if they are anything but the one schema, or if it could give any of them away (`GRANT OPTION`).

**MariaDB: the password in `PROCESSLIST`.** The statement that makes the account holds its password, and on MariaDB a user with the `PROCESS` privilege can see the text of a running statement in `information_schema.PROCESSLIST` for as long as it runs. The agent keeps the statement out of the general and the slow log (`sql_log_off`, `log_slow_query`), and the account takes one session, so someone who read the password can sign in only before the client of the load does; the load then fails with error 1226 and the job is refused. Do not give `PROCESS` to accounts you do not trust on a server that you restore on.

**Galera.** With `wsrep_on = ON`, making and dropping the account replicate to every node, so the account, with its password, exists on all of them until the job ends. The restore goes on and warns with `db_galera_accounts`; it does not turn the binary log off for the account. Galera is not part of the tests.

**Replicas.** Making and dropping the load account are not written to the binary log (`sql_log_bin = 0`). The load itself is, and so are the locked accounts for missing definers, so the replicas get the schema. The objects of the load name the load account as their definer until the agent gives them the original one; a replica that applies events with `PRIVILEGE_CHECKS_USER` can stop at such an object until the event that creates it again arrives.

### What a restore changes

The account is the boundary: during the restore, a dump cannot change other schemas, accounts or global settings of the server, because the server does not allow the account to. The stream also goes through a filter that reads it the way the client does, byte by byte: quotes, comments, executable comments and the current delimiter. It is a second layer. It lets through only the statements that `mysqldump` and `mariadb-dump` print, and changes only what is needed for the copy:

- **The binary log.** `mysqldump` starts a dump with `SET @@SESSION.SQL_LOG_BIN= 0`. The filter removes that line from the header, and the line that puts the value back at the end of a dump with GTIDs, so the restore is written to the binary log and reaches replicas. Without it a replica would not have the schema.
- **Events.** An event of the dump that is enabled is created disabled, so the restored copy does not run beside the live schema. The job names how many (`db_events_disabled`). Enable one with `ALTER EVENT … ENABLE` when the schema takes over.
- **`ALTER DATABASE` of the source.** The dump brackets routines, triggers and events with `ALTER DATABASE \`source\` CHARACTER SET … COLLATE …`. Restored under another name, these lines would change the character set of the source schema. The filter points them at the new schema.
- **Trigger names.** A trigger that was created with the name of its schema (`CREATE TRIGGER \`shop\`.\`t\` … ON \`shop\`.\`orders\``, which MariaDB keeps in the definition) is rewritten to the new schema, so it does not land on a table of the live one. A header that names another schema, or one the agent cannot read, stops the restore.
- **The GTID state.** The dump has it as a comment, so nothing sets `gtid_purged`.
- **Definers.** Every `DEFINER` of a view, trigger, procedure, function and event is sent to the server as `CURRENT_USER`, so the load account creates it. See below for how the original comes back.

The session of the client starts with an explicit `sql_mode`, so what the dump does does not depend on the default of the server. The client runs with `--comments`, so the comments in the bodies of routines, triggers and events reach the server as the dump has them (`mariadb` would strip them otherwise). The character set of the session is held to a list too, because in some of them a byte of a character can be a backslash or a quote, and then the client and the server would cut the dump at different places. A dump may set it only to a one-byte character set (`latin1`, `cp1251`, `koi8r` and the like), `utf8mb4`, `utf8mb3`, `utf8`, `ujis`, `eucjpms`, `euckr` or `gb2312`. A dump that sets `big5`, `cp932`, `gbk`, `sjis`, `gb18030` or a character set the agent does not know (`SET NAMES`, `SET character_set_client`, as `mysqldump` prints it before a routine, trigger, event or view that was created in it) stops the restore before that statement with a message that names it, and the new schema is dropped. The return of `character_set_client` from the variable the dump saved it in is replaced with the saved value, a line that starts with the client command `charset` is refused, and so is a `SET` that holds the word `names` or `character_set_client` in a form the dump clients do not print, or the separate word `charset`, `character` or `char` anywhere in its list (`SET @a = 1, CHARACTER SET x`, `CHARSET x`). A statement that is not in the forms of the dump clients, a `DELIMITER` that is not in the form they print or that follows a comment the two clients read differently, a backslash command, a delimiter inside an executable comment, and a dump that ends inside a quoted string or a comment, stop the restore and drop the new schema.

The filter also refuses, and the new schema is dropped:

- `DATA DIRECTORY` or `INDEX DIRECTORY` anywhere in a statement, partitions and executable comments included, on every product: they put the files of a table outside the data directory of the server, and MariaDB lets the load account do it. Remove the option from the table, or load the dump by hand. A routine body that has those two words one after the other, unquoted, is refused too;
- a `DEFINER =` anywhere but at the head of the statement of an object, where the filter rewrites it. That includes an unquoted column called `definer` compared in a routine body (`WHERE definer = …`); quote it;
- `*/` inside a string or a `-- ` comment within an executable comment `/*!…*/`, because a server older than the version of the comment reads that `*/` as the end of it and the client does not;
- two dashes followed by a control character or a byte past ASCII outside a string or a comment: the server reads them as the start of a comment and the client does not;
- `ENGINE` with `FEDERATED`, `FEDERATEDX`, `CONNECT` or `SPIDER` after it, and an engine name in quotes. An unquoted column called `engine` compared with a string in a routine body (`WHERE engine = 'InnoDB'`) is refused too; quote it;
- an object that the dump defines twice.

After the load, before the login of the agent runs anything, the agent also reads the options of every table of the schema, and `SHOW CREATE TABLE` of the partitioned ones, and refuses with `db_restore_failed` when a table or a partition has its files outside the data directory. That check does not depend on how the filter read the dump.

**How the definers come back.** The filter keeps a SHA-256 of each statement that creates an object. When the client has ended, the login of the agent reads every object back with `SHOW CREATE`, and only an object whose text is the statement that passed the filter gets its original definer, after the account is locked. The dump does not run as `root`: the agent builds the statements itself from `SHOW CREATE` and the original definer, and an event stays disabled. If one object does not match, because something changed it after the filter, or because it is a statement the server prints in another way, the job fails with `db_definer_not_restored`, no object gets its original definer, and the schema and the account are removed. A dump from a server of another version, whose `SHOW CREATE` of a procedure, function, trigger or event is printed in another way, can get the same refusal. So does an object made in a character set outside the list above (its `character_set_client`), which the agent would not run as root.

A view is the exception, because a server prints a view differently from the dump (it writes the schema before the tables). A view whose hash does not match is created again from the exact text that passed the filter, under the load account, in one prepared statement, and the agent compares `SHOW CREATE VIEW` before and after. A view that was made again is accepted only when both are the same; otherwise the job fails with `db_definer_not_restored`. The definer of a view comes back only if the server prints it as it did after the load.

The agent also refuses, with `db_definer_not_restored`, an object whose text a `mysql` client would read as commands: a backslash followed by `d` or `C`, two dashes followed by a control character or a byte past ASCII, or a line that starts with `delimiter`. The statements that give the definers back run through that client, which reads those as commands, and the check cannot tell a string from a comment. The way out is in [Recovery by hand](#recovery-by-hand).

**After the restore.** The objects of the copy run with the definers they had in the source, as they would after `mysql < dump`. A definer that the server does not have is made as an account with `ACCOUNT LOCK` and a random password that nobody keeps, so it cannot sign in and has no privileges. The job lists them (`roles_created`, and the event `db_roles_created`), and they stay on the server also when a later step of the restore fails. An existing account is never changed. A missing definer is not made when it would take over the sign-in of an existing account (`app`@`localhost` is missing, `app`@`%` or an account with an empty user exists); the restore refuses, names the definer, and makes nothing. A dump of another host can name any account as a definer, `root` included, and the objects then run with the rights of that account when they are called. That is the risk of loading a dump by hand, and the dialog warns for a snapshot that is not from the target host.

**The trust flag.** With the binary log on, MySQL and MariaDB refuse a function or a trigger from an account without `SUPER` unless `log_bin_trust_function_creators` is 1. When the binary log is on and the flag is 0, the agent reads the dump through the filter once before the load, and if it makes a trigger or a function, sets the flag to 1 before it makes the account, and back to 0 when it has made the objects again, and warns with `db_function_creators_trusted`. A dump without triggers and functions leaves the flag alone. While it is 1, accounts without `SUPER` can create functions and triggers on the server; it does not switch off the check of definers. The value it found is written to the record of the job (`trust_orig`), and a stopped agent leaves the flag at 1 until it runs again and the repair has put it back. If the flag is already 1, the agent does not touch it. With `binlog_format = STATEMENT` the agent does not raise the flag, because a function that is not deterministic would then run differently on a replica. A dump with a trigger or a function is then refused with `db_binlog_statement` before anything changes. Set `binlog_format` to `ROW` or `MIXED`, or load the dump by hand ([Recovery by hand](#recovery-by-hand)). A dump without triggers and functions loads.

The filter checks how a statement starts, not every name in it, so it is not what holds against a dump that was written to do harm; the account is. The filter is checked against the real clients and the account against real servers, see [How we test data safety](/docs/security/how-we-test/#database-dumps-and-restores). To do the same by hand, see [Recovery by hand](#recovery-by-hand).

**What the filter does not rewrite.** The bodies of triggers, procedures, functions and events are passed as they are. A body that names the source schema (`INSERT INTO shop.log …`) runs against the live source schema, from the copy, when the object fires. The restore into a new schema tells you which objects do that (`db_source_referenced`, with their names); read those bodies before you restore a snapshot beside the live schema, or before you enable the events of the copy.

## Replace a live schema

A replace restores the snapshot over the schema it was taken from, and keeps the old schema under another name. It is for the case where the live schema is damaged and you want the snapshot back under the same name. It needs all of this, and the dialog says which is missing:

- the scope `restore:db-in-place` for an API token, or your password entered in the last 15 minutes in the web interface;
- `restore.allow_db_in_place: true` in the `agent.yaml` of the host, see [Restoring on the host](/docs/install/binary/#restoring-on-the-host). The server cannot set it. Without it the job is refused with `db_in_place_disabled`;
- a snapshot that the server signed;
- the server the snapshot was taken from, with a schema of that name on it. A MySQL or MariaDB schema has no oid, so a replace is bound to the name and the server, and the agent refuses with `db_target_changed` if the schema is gone.

MySQL has no `RENAME DATABASE`, and triggers and views do not move with their tables, so a replace is not one transaction. The steps are the ones the dialog shows:

1. Restores the snapshot into a temporary schema on the host, under the same kind of account as a restore into a new schema ([The account that loads the dump](#the-account-that-loads-the-dump)). Needs free space for the whole dump.
2. If anything fails, stops here. `{db}` is not touched.
3. Takes a lock and, on MySQL, tries to lock all the tables of both schemas. If anything fails, stops here. `{db}` is not touched.
4. Moves the tables of `{db}` to `{db}_before_restore_{date}` and the restored tables into `{db}`.
5. Nothing is deleted.

The objects of the snapshot get their original definers, with the same comparison with the filter as for a new schema ([What a restore changes](#what-a-restore-changes)), and missing definers are made locked and listed in the job (`roles_created`). The events of the snapshot are created disabled and, in the replace, enabled as the snapshot had them. All the refusals of a restore into a new schema apply: `db_restore_isolation`, `db_cross_schema_reference`, `db_definer_not_restored`, and `db_binlog_statement` when `binlog_format` is `STATEMENT` and the snapshot has a trigger or a function, which happens before the temporary schema is made. A replace does not keep `log_bin_trust_function_creators` at 1 through the steps below, so with the binary log on and the flag at 0 the login needs `SUPER` to make the functions and triggers again, and a function that is not declared `DETERMINISTIC`, `NO SQL` or `READS SQL DATA` is refused with `db_restore_failed` (error 1418) before the point of no return, with `{db}` untouched. Declare it, set the flag yourself, or restore into a new schema. If the account cannot be dropped because the agent cannot prove that no object names it, the job succeeds and warns with `db_load_account_kept`.

The temporary schema is `{db}_restoring_{date}`. When a replace has already happened that day, the names get the suffix `_2` to `_9`. The date is `YYYY_MM_DD` in UTC. The names must fit in 64 characters, so the server accepts a replace only for a schema whose name is at most 36 characters (`db_name_too_long` otherwise); a longer name can be restored into a new schema.

Steps 3 and 4 are where the replace stops being safe to undo, and the part that is not atomic. Before them the agent loads the temporary schema completely, reads the definitions of every view, trigger, routine and event of both schemas and writes them to a journal (`{state_dir}/db-restore/{job_id}.sql`, mode `0600`, in a folder of mode `0700`); two schemas with more than 10,000 objects together (tables, views, triggers, routines and events), or a journal over 16 MiB, ends the job with `db_restore_failed` and `{db}` is not touched. It also checks, before any change, that it may create every object as it was:

- on MySQL, that the triggers of one schema were not created under different default collations of the schema (see below);
- the character set the objects were created in: a view, trigger, routine or event of either schema whose `character_set_client` is `big5`, `cp932`, `gbk`, `sjis`, `gb18030` or any other outside the list under [What a restore changes](#what-a-restore-changes) stops the replace with `db_restore_failed`; the message names up to 16 objects and ends with "`{db}` is not touched". A snapshot whose dump sets such a character set is refused earlier, in step 1, by the filter;
- the text of the objects: the agent creates the objects again by a script that it runs as root through the `mysql` client, and that client obeys a few commands and reads two dashes and a control character, or a byte past ASCII, differently from the server. A view, trigger or routine of either schema whose text has client commands, that is a backslash followed by `d` or `C`, two dashes followed by a control character other than a tab, newline, vertical tab, form feed or carriage return or by a byte past ASCII, or a line that starts with the word `delimiter` in any case, stops the replace with `db_restore_failed`; the message names up to 16 objects and ends with "`{db}` is not touched". The check does not look at quotes or comments, so it also refuses a body that only has such text in a string; recreate that object without it, or restore into a new schema (the dump is read by the filter, not by this check). Events are not checked: they move by `ALTER EVENT ... RENAME` and their text is never run by the client, the journal holds it only as comment lines;
- the definers of the objects: an event whose definer the agent cannot read is refused, and on MySQL the login needs the privileges named under [Credentials](#credentials) for every definer that is not the login itself, otherwise the job fails with `db_restore_failed` and the message names up to five objects.

Then, in one client session, it prepares: it takes a lock named `lodestore-replace-{job_id}` and sets `lock_wait_timeout`, so that a lock held by an application cannot stall the replace for long; on MySQL it locks every table of both schemas with `LOCK TABLES … WRITE` once as a trial and releases them; it creates the empty `{db}_before_restore_{date}` and sets the default character set and collation of the schemas so that the triggers can be created back. A failure in this part, such as a table that another session holds past the wait (`db_target_busy`), a server that refuses a lock, or a record the agent cannot write, ends the job with `db_target_busy` or `db_restore_failed`. The message says that `{db}` is not touched, the default of `{db}` is back, the empty schema for the old tables is dropped and the temporary schema is removed. It does not leave an unfinished replace behind.

The point of no return is the moment the agent has written down that it is about to drop the first trigger. From there the job does not stop for a cancel or for the time limit, and the steps have 10 minutes together. In order:

1. In one client session, the triggers of both schemas are dropped, the tables of `{db}` move to `{db}_before_restore_{date}` and those of the temporary schema into `{db}` with one `RENAME TABLE`, and the triggers are created again, each on its table, in the order in which they fire: triggers of one table, time and event keep their `ACTION_ORDER`, and the order is kept without `FOLLOWS` or `PRECEDES`. A trigger that was created with the name of its schema is created again in the schema it now belongs to.
2. The views, then the procedures and functions, are created one by one in their new schema and dropped from the old one.
3. The events move one by one. The events of `{db}_before_restore_{date}` are turned off; those of the restored schema are enabled as the snapshot had them. Definers (a MariaDB role included) and `sql_mode` of the objects are kept, and so are the grants on the schema and its tables, which belong to the name `{db}`.
4. The temporary schema, which is empty by now, is dropped.

The default character set and collation of `{db}` become those of the snapshot.

**Triggers of two collations (MySQL).** MySQL cannot change the default collation of a schema while its tables are locked, and a trigger takes the default of its schema at the moment it is created. A replace therefore refuses, before the point of no return, when the triggers of one schema, the live one or the snapshot, were created under different default collations. The message names the triggers by collation and ends with "`{db}` is not touched". MariaDB does not lock the tables and does not make this check. To see the collations of the live triggers:

```sql
SELECT TRIGGER_NAME, DATABASE_COLLATION FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = 'shop';
```

There are two ways out. Bring the triggers of the live schema to one collation: set the default of the schema with `ALTER DATABASE shop COLLATE …`, drop the triggers that have another one and create them again, then take a new snapshot (the snapshot that holds triggers of two collations cannot replace anything). Or restore the snapshot into a new schema, which does not lock the live tables, and move to it.

**Not possible with GTIDs and MyISAM (MySQL).** With `enforce_gtid_consistency=ON`, MySQL refuses `LOCK TABLES … WRITE` on a schema that holds a MyISAM table, in either of the two schemas, with error 1785. The replace stops at the trial lock, before it changes anything: `{db}` is not touched and the temporary schema is removed. Such a schema cannot be replaced; restore the snapshot into a new schema instead, which works. MariaDB takes no lock and is not affected.

**Stop writers first.** On MySQL 8.4 the tables of both schemas are locked with `LOCK TABLES … WRITE` while they move, and writers wait. MariaDB does not allow `RENAME TABLE` under `LOCK TABLES` (error 1192), so a replace on MariaDB runs without a lock, and the job warns with `db_replace_unlocked`: a writer that runs at the moment of the swap can write to a table that has no triggers yet. Stop the applications that write to the schema before you start a replace, on either product. For a few seconds clients can see some tables from the snapshot and some from before; views, triggers, routines and events follow after the tables.

`{db}_before_restore_{date}` is the old schema, intact. It is not hidden: the next backup of "all schemas" backs it up as a schema of its own. Put it in `excludeDatabases` or drop it when you have checked the result. Lodestore never deletes a schema.

After a replace the key of the schema does not change, so the history continues.

### Finish a replace by hand

If the agent stops after the point of no return, that is after it has written down that it drops the first trigger (a crash, a reboot, `kill -9`), the record `{state_dir}/db-restore/{job_id}.json` and the journal stay, and the agent finishes what it can on its own, at start, every minute, and before every database job, until the record has an outcome:

- It puts back **the triggers** on their tables, wherever the tables are now. Nothing else is repaired automatically.
- It ends a client session of the job that outlived the agent, found by the lock `lodestore-replace-{job_id}`.

The report of the job is `db_replace_incomplete`, with the step that was reached, the path of the journal and the number of triggers put back. Finish the **views, procedures, functions and events**, and the dropping of the temporary schema, by hand, from the journal. It is a commented SQL script in the order of the steps, with the definitions of the objects. Look at what is on the server first (which tables, views, routines and events are in `{db}` and in `{db}_before_restore_{date}`), then run only the parts that have not happened:

```sh
sudo mysql --binary-mode < part-of-the-journal.sql
```

On MariaDB, run the same with its client; MariaDB 11 has no `mysql` client without its compatibility package:

```sh
sudo mariadb --binary-mode < part-of-the-journal.sql
```

When the schema is as you want it, delete the record `{job_id}.json`, and the journal and the `.objects` file next to it if you no longer need them. Until the record is deleted, the agent refuses a new restore or replace of this schema with `db_restore_pending`, with the path of the record. If the server was not reachable when the agent stopped, the report says that the agent puts the triggers back as soon as it can reach it.

A replace that stops for a reason inside the job before the point of no return leaves nothing to finish: `{db}` was not touched, and the job removes the temporary schema itself.

If the agent itself is killed before the point of no return, it cannot drop the temporary schema. At the next start it undoes the preparation: the default character set and collation of `{db}` are back, the empty `{db}_before_restore_{date}` is dropped, a session of the job that outlived the agent is ended, and the record is released, since nothing of the live schema was touched. The report is `db_replace_interrupted`, and it names the restored copy `{db}_restoring_{date}…` that is still on the server. The agent does not drop it; drop it by hand.

A restore into a new schema that is cut while it loads leaves the unfinished schema on the server; the agent only reports it (`db_restore_interrupted`), so drop the schema by hand. A restore whose dump was loaded completely, with the end of the dump seen and the client exited with code 0, is different: if the agent stops after that, the schema is complete and the agent leaves it alone, and the report shows a success. If it could not mark the end on the host, the job succeeds with the warning `db_restore_unmarked`, which names the record; delete that file by hand.

Stopping the service waits for a replace that is past the point of no return. The unit of the agent has `KillMode=mixed` and `TimeoutStopSec=12min`, so `systemctl stop`, `systemctl restart` and a shutdown wait up to 11 minutes for the steps to end instead of killing them. A host that was installed before this version has a unit without these lines: run the install command of [Add a host](/docs/quickstart/#add-a-host) again, without `--force`. On a host that is already registered it keeps the identity, updates the binary and rewrites the unit.

## Recovery by hand

The bucket and the repository password or recovery key are enough to get a schema back, with `lode` and the `mysql` client (`mariadb` for MariaDB) and without the server. Set up `lode` as in [Restore without the server](/docs/recipes/restore-without-server/), then find the snapshot:

```sh
lode snapshots --source-type mysql
```

Each line ends with the source key and the label of the snapshot: the label (`shop · MySQL 8`, `shop · MariaDB 11`) tells the schemas apart, and the key before it is what `latest@` takes. Take the id from the first column. A snapshot of a schema is not `latest`: name it by its id, or take the newest of one schema with `latest@mysql/{server uuid}/{schema}`, the key from that line:

```sh
lode ls latest@mysql/0b6f1a2c-3d4e-4f50-8a9b-1c2d3e4f5a6b/shop
```

The dump has no `CREATE DATABASE`, so the schema must exist, with the character set and collation it had. They are in `source_meta` of the snapshot in `lode snapshots --json`, with the first column of the listing as `ID`:

```sh
lode snapshots --source-type mysql --json \
  | jq -r --arg id ID '.snapshots[] | select(.short_id == $id) | .source_meta | [.charset, .collation] | @tsv'
```

Create the schema with them and load the dump:

```sh
set -o pipefail
sudo mysql -e 'CREATE DATABASE shop_restored CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci'
lode dump SNAPSHOT_ID /database.sql | sudo mysql --binary-mode --default-character-set=utf8mb4 --database=shop_restored
```

On MariaDB:

```sh
set -o pipefail
sudo mariadb -e 'CREATE DATABASE shop_restored CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci'
lode dump SNAPSHOT_ID /database.sql | sudo mariadb --binary-mode --default-character-set=utf8mb4 --database=shop_restored
```

That is what a restore into the schema of the same name does. A dump whose triggers were created with the name of their schema (`CREATE TRIGGER \`shop\`.\`t\` … ON \`shop\`.\`orders\``, as MariaDB keeps them), or, on MySQL, whose triggers were created under a default collation other than the one of the schema, must be loaded by hand into a schema with the name of the source. Loaded into another name, the first kind fails with `ERROR 1359 Trigger already exists` or, worse, puts a trigger on the table of a schema that is still alive, and in the second kind the triggers get the default collation of the new schema instead of their own, so the copy differs from the source. After a loss of the server the schema `shop` is empty anyway, so create it, with the character set and collation of `source_meta`, and load the dump into it.

For another name, three things in the dump need your attention, and the agent's filter does them:

- the line `SET @@SESSION.SQL_LOG_BIN= 0;` at the top of a MySQL dump keeps the load out of the binary log; remove it, as the agent does, if replicas should get the schema;
- the lines `ALTER DATABASE \`shop\` CHARACTER SET … COLLATE …` around routines, triggers and events name the source schema, so loaded as they are they change the character set of the schema `shop`: change the name in them to the new schema, or drop them;
- every event that is `ENABLE` should be created `DISABLE` while the schema is a copy.

`sed` can do the first two for a dump of reasonable size:

```sh
lode dump SNAPSHOT_ID /database.sql \
  | sed -e '/^SET @@SESSION.SQL_LOG_BIN= 0;$/d' -e 's/^ALTER DATABASE `shop` /ALTER DATABASE `shop_restored` /' \
  | sudo mysql --binary-mode --default-character-set=utf8mb4 --database=shop_restored
```

On MariaDB the pipe ends in `sudo mariadb --binary-mode --default-character-set=utf8mb4 --database=shop_restored`. A dump of MariaDB has no `SQL_LOG_BIN` line. The dump of an object that was created in `gbk`, `sjis`, `big5`, `cp932` or `gb18030` sets that character set for the session (`SET character_set_client = gbk`); the agent refuses such a dump and your `mysql` runs it, so read those lines before you load it. The users and grants are in `grants.sql`; read it, change what you need and run it yourself:

```sh
lode dump SNAPSHOT_ID /grants.sql
```

Loaded by hand, the dump runs as the account you give `mysql`, with the definers it names, and nothing of the above is checked for you: this is the way out for a dump that the agent refused for a reference to another schema (`db_cross_schema_reference`), for text that a client reads as commands (`db_definer_not_restored`), for triggers or functions under `binlog_format = STATEMENT` (`db_binlog_statement`), for `DATA DIRECTORY`, and for a server that the agent refuses for `db_restore_isolation`. Read the dump before you load it.

### An account or a flag left behind

If the agent was killed in the middle of a restore, it removes the account and puts the flag back by itself at the next start, every minute and before every database job, and until it has, a new restore on that server is refused with `db_restore_pending`. When it cannot, because it cannot reach or sign in to the server, the job says so, and you do it by hand:

```sql
SELECT User, Host FROM mysql.user WHERE User LIKE 'lodestore\_r\_%';
DROP USER 'lodestore_r_…'@'localhost';
SET GLOBAL log_bin_trust_function_creators = 0;
```

Use the value that `trust_orig` holds in the record `{state_dir}/db-restore/{job_id}.json`, if it is there, instead of 0 when the server had the flag at 1. Delete the file `{job_id}.cnf` next to the record too. A schema that was cut while it loaded stays, and you drop it ([Finish a replace by hand](#finish-a-replace-by-hand)). The accounts made for missing definers (`roles_created`) are locked, hold no privileges and stay; drop one with `DROP USER` when no object needs it. An account that `db_load_account_kept` names is locked and holds no privileges: drop it with the command in the message once no object names it as its definer.

### Before you go back to an older agent

The record has two fields, `account` and `trust_orig`, that an agent from before the isolation does not know. Such an agent releases a record without removing the account, its `{job_id}.cnf` file with the password, or the raised flag. Before you install an older agent, wait until `{state_dir}/db-restore/` has no record. After you went back, run the query above for `lodestore_r_%`, drop what it finds, delete the `.cnf` files and check `log_bin_trust_function_creators`.

## Limits

- **One dump, one entry.** At most 105 GiB are guaranteed, as above.
- **Not one transaction.** A replace moves objects one at a time, see [Replace a live schema](#replace-a-live-schema). A restore into a new schema is not atomic either; on failure the new schema is dropped.
- **Non-transactional tables.** The dump of such a table is consistent only with `nonTransactional: lock`.
- **Grants.** They are not applied. `grants.sql` has the users that hold a privilege on the schema and not those that hold a pattern grant or a global one.
- **MySQL 8.4 with GTIDs and MyISAM.** A schema with a MyISAM table cannot be replaced while `enforce_gtid_consistency=ON` (error 1785); restore it into a new schema. A restore into a new schema works.
- **Triggers of two collations.** On MySQL a replace is refused when the triggers of one schema, the live one or the snapshot, were created under different default collations, see [Replace a live schema](#replace-a-live-schema).
- **Objects created in `gbk`, `sjis`, `big5`, `cp932` or `gb18030`.** A snapshot of a schema with such an object cannot be restored into a new schema or used for a replace, and a replace over a live schema that has one is refused (see [Replace a live schema](#replace-a-live-schema)), in each case before anything changes. Create the object again under `utf8mb4` (connect with `SET NAMES utf8mb4`, drop it, create it) and take a new snapshot. To get the data out of the old snapshot, load its dump by hand as in [Recovery by hand](#recovery-by-hand); nothing checks what a dump that you load yourself sets.
- **Objects with client commands in their text.** A restore into a new schema is refused with `db_definer_not_restored` when an object of the dump has such text, see [What a restore changes](#what-a-restore-changes). A replace is refused, before anything changes, when a view, trigger or routine of the live schema or of the snapshot has a backslash followed by `d` or `C`, two dashes followed by a control character or a byte past ASCII, or a line that starts with `delimiter` (see [Replace a live schema](#replace-a-live-schema)). The check is coarse and also refuses an object that only has such text in a string or a comment; recreate the object without it, or restore into a new schema.
- **Other schemas.** An object that needs rights on another schema (a foreign key to a table of another schema, a view over it) is not created: the restore fails with `db_cross_schema_reference`. Load such a dump by hand ([Recovery by hand](#recovery-by-hand)).
- **`binlog_format = STATEMENT`.** With the binary log on and `log_bin_trust_function_creators` at 0, a dump with a trigger or a function is refused with `db_binlog_statement` before anything changes; use `ROW` or `MIXED`, or load it by hand.
- **Galera and replicas.** A Galera cluster gets the load account on every node until the job ends (`db_galera_accounts`), and replicas that apply events with `PRIVILEGE_CHECKS_USER` can stop at an object whose definer is the load account. Neither is part of the tests.
- **Server engines that open connections.** A restore is refused with `db_restore_isolation` when the server has the engine `FEDERATED`, `FederatedX`, `CONNECT` or `Spider` available, because a table of such an engine connects to the address it names, the same server included (see [The account that loads the dump](#the-account-that-loads-the-dump)). Turn the engine off on a host where you restore (`--skip-federated`, or do not load the plugin). Other ways the server could connect out, a plugin outside this list or a user-defined function, are not checked.
- **Definers.** The objects of a restored schema run with the definers they had in the source, also those of a snapshot from another host. The definers that the server lacked are locked accounts without privileges, and stay.
- **Bodies that name the source.** A trigger, procedure, function or event whose body names its own schema as `shop.` writes there from a copy under another name; the restore warns with `db_source_referenced` and does not rewrite the body.
- **A server the agent cannot list.** With named `databases`, such a server is not checked, see [Policies](#policies).
- **MySQL 8.4 in the tests.** The filter, the script of the replace and the rights of the load account are tested against a real MySQL 8.4 and MariaDB 11.4 and 11.8 in containers (the detection of what an account would get, also on MariaDB 10.11), and the whole of MySQL 8.4 by the end-to-end checks; the integration tests of the agent that run the real jobs run against MariaDB.
- **Same product, same or newer server.** A snapshot restores into a server of the same product and the same or a newer version, never an older one.
- **Another host.** A snapshot can be restored on another host that has an agent. The dump is executable SQL of the source and runs there with the agent's login; see the [threat model](/docs/security/threat-model/#database-dumps-and-restores). A replace works only on the server the snapshot was taken from.
- **Not covered.** Physical backups (`mysqlbackup`, `mariabackup`), point-in-time recovery from the binary log, replication objects and remote or managed servers (such as RDS) are not part of this source. The binlog position in the snapshot is there for you to use.
