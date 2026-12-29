---
title: "ADR 0011: Audit log"
description: "The audit log of the server: when a record is written, its frozen form and hash chain, the seal of service records, the three kinds of export and how long records are kept."
---
Status: Accepted
Date: 2026-12-29

## Context

The server had no account of who did what. A record of it has to be written before the action, so that an action cannot happen without one; it has to have a form that does not change, because exports leave the server and are kept for years; and the one thing that deletes records must not be steerable by whoever can write to the database.

The log lives in the server database, in `audit_events` and `audit_head`. The bodies of the records are what counts. Every other column is a projection of them for filtering.

## Decision

### Order of writing

A request that changes something writes an **event** before its handler runs, in a transaction of its own that reaches the disk first (`synchronous = FULL` on SQLite; `synchronous_commit = on` on PostgreSQL, which the server sets for its connections if the database has it off). If the event cannot be written within 10 seconds, the action does not start and the request answers `503` `audit_unavailable`.

The **outcome** is a second record that names the event. A handler that changes the database writes it as the last statement of the same transaction, so the change and its account appear together or not at all. Otherwise it is written after the response.

| How the request ended | The change had been committed or started | Outcome |
|---|---|---|
| not yet | | `started` |
| `2xx` | | `done`; `running` while a job carries the action on |
| `2xx`, and the server knows that not all of it happened | | `unknown`, with a code |
| `403` | no | `refused` |
| other `4xx` | no | `failed` |
| `403` or other `4xx` | yes | `unknown`, with a code |
| `408`, `5xx`, a panic, a stopped process | | `unknown`, with a code |

`failed` and `refused` mean that nothing changed. `unknown` means that the server cannot promise that: the action may have happened in whole or in part, and the code and details say what is known. `started` and `running` are never final.

Two outcomes are `done` although not everything was done: a restore that ended with warnings has the code `warnings`, and a cleanup that Object Lock kept from erasing some versions is `done` with their number. A cleanup whose deletion of packs was run again, after the server stopped or a delete failed, is `unknown` without numbers, with `gc_incomplete` or the code of the earlier stop: a run counts only what it removes itself.

Three things about a cleanup the log does not tell. One that found nothing to delete but hidden versions, and was run again after the server stopped, is `done` with the numbers of the last run only. One that could not record the removal of hidden versions leaves them for the next cleanup and is still `done`; the log of the cycle says so. And where a cycle has two records, one with `hidden_only` and one without, both outcomes carry the numbers of the whole cycle.

One `failed` changed something: the fifth wrong password in a row typed under a session ends that session, and its record, written on its own rather than folded with the guesses before it, says so with `details.session_ended`. At sign-in or password change, a second session of the same user that ends this way within the hour is only counted with the first.

A sign-in, the setup of the server, a password change, an accepted link, a change of the retention period, a host enrollment, a refusal made before the action starts and `audit.expired` are one record each instead of this pair.

Repeats of such a refusal, and of a wrong password at sign-in or password change, are folded within an hour: the first is written at once, and a later record says how often it came (`count`, from `first_at`, the last time in `details.last_at`). For a signed-in caller and for wrong passwords of one account, that record also has `details.addresses`: the first 10 addresses they came from, with a `total` counted up to 256. A kind is who was refused what: for a signed-in caller the user or token, the action, the code and the object (for the growth limit the user or token and the code only, under the first action refused); for anyone else the address, the action and the code. Only 64 kinds an hour are written apart for one user with their tokens, and 16 per action for all callers who are not signed in (the refusals of the demo, and those of the growth limit, are one group each in place of an action). What goes past that is counted in one shared record, marked `details.others` for a user and `details.other_addresses` for the rest: it has no object, the latter also no address, and its action and code are those of the first that went past.

A refusal that a recorded action meets after it started, such as `step_up_required`, and a wrong password at step-up are not folded: each writes an event and an outcome.

### The record

A record is one JSON object, serialised once. The fields appear in this order; one marked optional is left out when it has no value or is empty.

| Field | Content |
|---|---|
| `v` | 1 |
| `log` | 32 hex characters that name this log |
| `seq` | 1, 2, 3 and so on |
| `prev` | the hash of record `seq - 1` in hex; 64 zeros in record 1 |
| `at` | milliseconds since the Unix epoch, by the clock of the server |
| `kind` | `event` or `outcome` |
| `of` (optional) | the `seq` of the event an outcome belongs to |
| `actor` (optional) | `kind` (`user`, `token`, `host`, `system`, `unknown`), `id`, `name`, `role`, `owner` (`id`, `name`: the user a token belongs to); all but `kind` optional |
| `address` (optional) | the address the request came from |
| `action` | a code such as `user.create` |
| `object` (optional) | `kind`, `id`, `name`; all but `kind` optional |
| `outcome` | `started`, `running`, `done`, `refused`, `failed`, `unknown` |
| `code` (optional) | why, such as `audit_unavailable` or `warnings` |
| `needs` (optional) | the rights a refusal asked for, any one of which would have done |
| `count`, `first_at` (optional) | the repeats a folded record stands for, and when they began |
| `follow` (optional) | `kind`, `id` of the job that carries the action on |
| `changes` (optional) | what changed, see below |
| `details` (optional) | an object of names, in byte order, to a boolean, a number, a string or a list |

A change has one of three forms:

- `{"field", "was", "now"}`: a value; `was` and `now` are optional.
- `{"field", "added", "removed", "added_total", "removed_total", "codes"}`: what a list gained and lost. With both totals 0 only the order changed. `codes` is present, and true, for items that are never cut: those from a closed set and ids, such as those of snapshots.
- `{"field", "secret": true}`: a secret changed. Neither side of it is written.

A list in `details` is `{"items", "total", "codes"}`.

A string that was not kept whole is `{"part", "bytes", "digest"}`: its start, its length in bytes and the first 32 hex characters of the BLAKE3 of all of it, so that two different values are very unlikely to look the same by chance. 128 bits do not stop somebody who chooses both values. A value that is not UTF-8, such as a path, is written this way too.

A body is at most 32 KiB, with at most 48 changes and 24 details. Whatever the size of the record, its writer keeps at most 10 items of a list and 512 bytes of a string, except as said below; if the record still does not fit, it takes the next level for the whole record, the first of these that fits:

| Items kept of a list | Bytes kept of a string, as JSON writes it |
|---|---|
| 10 | 512 |
| 5 | 256 |
| 2 | 128 |
| 0 | 64 |

Numbers, booleans, ids, codes, the address and lists of codes are never cut. A sealed record is never cut at all; one that does not fit is not written. Cutting is a rule of the writer: a reader does not depend on it.

`v` grows only when the meaning of `v`, `log`, `seq`, `prev`, `at` or of the hash changes. A new field or a new name in one of the lists above leaves it alone. A reader needs only the first five fields to check the chain; it ignores a field it does not know and keeps a name it does not know as it is written.

### Hash and chain

The hash of a record is the BLAKE3 `derive_key` of the exact bytes of its body with the context `lodestore v1 audit record`. A record is never serialised again to check it. Each record holds the hash of the one before it in `prev`.

### Seal

The chain alone does not say who wrote a record: whoever can write to the database can write a chain. The records that decide what is deleted therefore carry a seal for every connected repository:

```
keyed BLAKE3 under k_srv of: "lodestore v1 audit seal" || repo_id (16 bytes) || hash of the record (32 bytes)
```

`k_srv` is the server MAC key of [ADR 0005](/docs/adr/0005-server-attestations/). It is derived from the master key and is not in the database in a usable form. A seal is `{"repo": "<hex>", "mac": "<hex>"}`. The MAC covers the hash, and the hash covers the log, the number, the record before and every field, so there is no second serialisation, and a seal of one record or repository does not pass for another.

The seals are stored beside the record, not inside it: the form of the chain does not depend on which repositories are connected. There are at most 128; with more repositories, the first 128 in the order of their ids in the server seal the record.

Two records are sealed:

- `audit.change_retention`: who set the period, `details.days`, and the change of `days` from the old value to the new one.
- `audit.expired`: written by the server with each deleted batch: `through_seq` and `through_hash` of the last deleted record, `cutoff` (the time before which records were deleted), `count`, `days` (the period) and `days_set_by`.

### Export

There are three kinds of export. Each is itself recorded (`audit.export`).

1. Every record of a period, `[from, to)`, as JSON Lines. `to` is never later than the moment of the export.
2. Every record after a number, as JSON Lines.
3. The events that a filter selects, as JSON Lines or CSV. **This one cannot be checked**: it has no header and no hashes. A CSV cell that starts like a formula gets an apostrophe in front. That guards the start of a cell only: a spreadsheet that separates cells with `;` can still start a new one inside a value.

The first two begin with a header line, at most 1 MiB:

| Field | Content |
|---|---|
| `lodestore_audit` | 1, the version of the export |
| `log` | the log the records are of |
| `from`, `to` | the period; `null` for a fetch by number, and `from` is `null` when none was asked for |
| `after` | the number asked for, or `null` |
| `first`, `last` | the lowest and highest number of the records that belong to what was asked for; `null` if there are none |
| `through` | the number of the last line |
| `service` | lines that the file may not hold and a reader needs: the latest `audit.expired` record, when the log no longer starts at record 1 |

Every further line, at most 64 KiB, is one record with the exact bytes of its body; `seals` is present only when the record has any:

```
{"hash":"<64 hex>","seals":[...],"record":<body>}
```

Lines are in the order of `seq` and end with a line feed. A reader skips a header field it does not know, and a higher `lodestore_audit` means a newer version, not a damaged file. It grows when the form of a line or of a seal, the rules below or the meaning of a header field changes.

A file is complete when:

1. The header parses and its version is known.
2. Every line has the hash of its body, the `log` of the header, the number after the line before and that line's hash in `prev`.
3. There is at least one line, and the number of the last one is `through`.
4. For a period: `first` and `last` are the lowest and highest numbers with `from <= at < to`. The first line is older than `from`, or is the start of the log. The last line has `at >= to`.
5. For a fetch by number: the first line is record `after`, or is the start of the log and has a higher number. `first` is `after + 1` in the first case and the number of the first line in the second; `last` is `through - 1`, the last line being the record of the export itself. Both are `null` when there is no such record.

A line is the start of the log if it is record 1 with a `prev` of 64 zeros. A later line is, if a `service` line has the hash of its body, has the `log` of the header, is an `audit.expired` record whose `through_seq` is its number less one and whose `through_hash` is its `prev`, and one of its seals verifies with the key of a repository. A reader without such a key cannot tell: it reports that the start is not proven, not that the file is complete.

So a period export holds the neighbours of the period, and an empty period is a header with no `first` and `last` and the two records around it. Limits of these rules:

- They find the edge of a period by the time of a record. A file cut right after a record whose clock had jumped past the end of the period, or right before one that had jumped before its start, is accepted.
- The hash does not cover the seals, so seals removed from a file go unnoticed, except where the start of the log needs one.
- A file fetched by number proves nothing past its last line: with lines removed from the end and `through` rewritten it still passes. The next fetch shows the gap.
- They show that nothing is missing between the lines of the file, not that the records are the ones the server first wrote. Somebody can make up a chain of their own.

There is no command that checks a file yet.

### Retention

The log is kept for 365 days unless set otherwise, at least 90 and at most 3650. No route deletes a record. The server deletes only from the start of the log, only what is older than the period, once a repository is connected to seal the deletion with.

The period is not a setting. It is read from the body of the latest `audit.change_retention` or `audit.expired` record whose outcome is `done`, and it counts only if the hash, the log and the number of that body match and one of its seals is of a connected repository. If they do not, **nothing is deleted** until an administrator sets the period again; an earlier record is not used instead. That helps only where the period record is all that is wrong: if the record that does not verify is the only one that accounts for where the log starts, because an `audit.expired` lost its seal or the repositories that sealed it are gone, every later pass still fails. A log without such a record has the period of 365 days.

A record has expired if it is older than the start of the current day (UTC) less the period and comes before the first record dated from that boundary to now. A record dated in the future does not stop the rest.

- The server looks once an hour. What has expired is noted first and deleted no sooner than a day later, and only what has expired both times, so that a clock that is wrong for a short while deletes nothing. The day is checked against a clock that nobody sets: if the wall clock has run more than an hour further than that one since the last note, what has expired is noted again instead of deleted. That clock starts with the server process, so a step made while the server was stopped, or in the hour before a restart, may not be seen. It may stand still while the machine sleeps, which puts a deletion off: on a machine that sleeps more than an hour every day, for good.
- Before the first deletion the whole log is read and checked from the bodies: hashes, the chain, the number, time and action columns against the bodies, the end against the head, and the start against a sealed `audit.expired`. If anything does not fit, a value of the wrong type included, nothing is deleted and the reason is reported.
- Deletion goes in batches of at most 10 000 records and 16 MiB of bodies. Each batch and its `audit.expired` record are one transaction, and the records appended meanwhile are checked before it. A period set between two batches counts from the next one.

## Consequences

- The form of a record, of its hash, of a seal and of an export line does not change without a new version. Golden vectors in `crates/lodestore-format/tests/fixtures/v1` (`audit-vectors.json`, `audit-export-vectors.json`) hold them.
- A SQLite database grew by 2.6 times the sum of the record bodies in a measurement of 10 000 records.
- Every transaction that writes waits for the disk, those of the log and all others, because the outcome of an action is written in the action's own transaction. For 1000 short transactions:

  | Where | `synchronous = NORMAL` | `synchronous = FULL` |
  |---|---|---|
  | macOS on APFS, the server's own log writes, debug build | 169 to 175 ms | 187 to 192 ms |
  | Linux in a virtual machine on macOS (OrbStack), SQLite 3.46.1, an update and an insert per transaction | 27 to 41 ms | 470 to 531 ms |

  macOS does not flush the cache of the disk on an ordinary sync, and the flush of a virtual machine need not reach the disk. On a real Linux server the cost is that of a flush of its disk, about 0.5 ms per transaction in the second measurement; it was not measured on hardware.

## Not covered yet

- The server does not check the chain, and there is no command that does.
- Nothing outside the database anchors the chain, so a rewritten or shortened log is not noticed.
