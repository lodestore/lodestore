---
title: "ADR 0011: Audit log"
description: "The audit log of the server: when a record is written, its frozen form and hash chain, the seal of service records, the three kinds of export, how long records are kept, and the anchors in storage the log is checked against."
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

`v` grows only when the meaning of `v`, `log`, `seq`, `prev`, `at` or of the hash changes. A new field or a new name in one of the lists above leaves it alone. A reader needs only the first five fields to check the chain; it ignores a field it does not know and keeps a name it does not know as it is written. The same holds for a value that is none of the kinds above, such as a fraction or `null`, and for a change of another form: both are kept as they are, and the record stays readable. A record with a higher `v` is another matter: `lode` answers that a newer version made it, and the server, which never writes newer than itself, counts it as damaged.

### Hash and chain

The hash of a record is the BLAKE3 `derive_key` of the exact bytes of its body with the context `lodestore v1 audit record`. A record is never serialised again to check it. Each record holds the hash of the one before it in `prev`.

### Seal

The chain alone does not say who wrote a record: whoever can write to the database can write a chain. The records that decide what is deleted therefore carry a seal for every connected repository:

```
keyed BLAKE3 under k_srv of: "lodestore v1 audit seal" || repo_id (16 bytes) || hash of the record (32 bytes)
```

`k_srv` is the server MAC key of [ADR 0005](/docs/adr/0005-server-attestations/). It is derived from the master key and is not in the database in a usable form. A seal is `{"repo": "<hex>", "mac": "<hex>"}`. The MAC covers the hash, and the hash covers the log, the number, the record before and every field, so there is no second serialisation, and a seal of one record or repository does not pass for another.

The seals are stored beside the record, not inside it: the form of the chain does not depend on which repositories are connected. There are at most 128; with more repositories, the first 128 in the order they were connected seal the record.

Three actions are sealed, in records of the kind `event` with the outcome `done`. A refusal under the same code is an ordinary record and has no seal.

- `audit.change_retention`: who set the period, `details.days`, and the change of `days` from the old value to the new one.
- `audit.expired`: written by the server with each deleted batch: `through_seq` and `through_hash` of the last deleted record, `cutoff` (the time before which records were deleted), `count`, `days` (the period) and `days_set_by`.
- `audit.acknowledge_gap`: an administrator took note of a problem a check found, see [Acknowledging a problem](#acknowledging-a-problem).

A sealed record counts only if the seals of **every** repository it needs verify, and the `log` in its body is the log being checked. Record number N needs the first 128 repositories that were connected when the log was still shorter than N: those whose `since`, the number of the last record at the time of connecting, is **less** than N. Less, not "at most": record `since` was already in the log when the repository was connected and cannot carry its seal. A record that needs no repository does not count. `lode` holds the key of one repository and does not know when it was connected, so it takes `since` as 0. The rule is all of them and not any one, so that whoever connects a repository of their own cannot seal a retention period, a deletion or an acknowledgement over the older records.

### Export

There are three kinds of export. Each is itself recorded (`audit.export`).

1. Every record of a period, `[from, to)`, as JSON Lines. `to` is never later than the moment of the export.
2. Every record after a number, as JSON Lines. Where that record is gone, the file starts at the last record before it, or at the start of the log, and its header says so in `after`.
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
| `service` | lines that the file may not hold and a reader needs: the latest `audit.expired` record, when the log no longer starts at record 1, and the `audit.acknowledge_gap` records. A reader skips a line of an action it does not know; a line that does not parse or does not have the hash of its body makes the file malformed |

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

A line is the start of the log if it is record 1 with a `prev` of 64 zeros. A later line is, if a `service` line has the hash of its body, has the `log` of the header, is an `audit.expired` record whose `through_seq` is its number less one and whose `through_hash` is its `prev`, and its seals verify by the rule under [Seal](#seal). A reader without a key cannot tell: it reports that the start is not proven, not that the file is complete.

So a period export holds the neighbours of the period, and an empty period is a header with no `first` and `last` and the two records around it. Limits of these rules:

- They find the edge of a period by the time of a record. A file cut right after a record whose clock had jumped past the end of the period, or right before one that had jumped before its start, is accepted.
- The hash does not cover the seals, so seals removed from a file go unnoticed, except where the start of the log needs one or the record is an acknowledgement: one without a valid seal forgives nothing, and a file that holds it is `acknowledged` at best, never `ok`.
- A file fetched by number proves nothing past its last line: with lines removed from the end and `through` rewritten it still passes. The next fetch shows the gap.
- They show that nothing is missing between the lines of the file, not that the records are the ones the server first wrote. Somebody can make up a chain of their own.

The end of a period file is moved forward to a record that an anchor signs, at most 10,000 records further, so that no anchor the server knows and that was made before `to` is left beyond it. An honest file can still be reported as not matching, or not be had:

- no suitable end lies within 10,000 records: the old end stays;
- the clock was set back after the file was written, which dates a later anchor before `to`;
- the repository holds an anchor the server does not know;
- the longer file runs into a gap nobody acknowledged: the export breaks off.

A period that ends shortly before the latest records can be reported as not confirmed until the next anchor is written, and any file whose last line no anchor signs [once a later anchor is there](#the-end-of-a-file).

A file holds the stored bytes of its records. If an acknowledged record was damaged so that its body is not JSON, or no longer says its own number, the file is reported as damaged and cannot be checked until retention deletes that record. It is never reported as confirmed.

A file with numbers missing does not meet these rules. It gets a third answer, **acknowledged**, and not "complete", if every missing stretch is covered by a sealed `audit.acknowledge_gap`. The version of the export is 1; no reader of a file had been released when `service` got its wider meaning.

[`lode audit verify`](/docs/reference/cli/) checks a file by these rules and against the [anchors](#anchors). A line is read within the limits above and must be, byte for byte, what an export writes. Its answer about a file that is not an export of all records, is cut, is damaged or was made by a newer version says which of these it is.

### Retention

The log is kept for 365 days unless set otherwise, at least 90 and at most 3650. No route deletes a record. The server deletes only from the start of the log, only what is older than the period, once a repository is connected to seal the deletion with, and only after a check against the anchors has reached the last record to be deleted.

The period is not a setting. It is read from the body of the latest `audit.change_retention` or `audit.expired` record whose outcome is `done`, and it counts only if the hash, the log and the number of that body match and one of its seals is of a connected repository. If they do not, **nothing is deleted** until an administrator sets the period again; an earlier record is not used instead. Where the record that does not verify is the one that accounts for where the log starts, because an `audit.expired` lost its seal or the repositories that sealed it are gone, the administrator first acknowledges that problem and then sets the period. A log without such a record has the period of 365 days.

A record has expired if it is older than the start of the current day (UTC) less the period and comes before the first record dated from that boundary to now. A record dated in the future does not stop the rest.

- The server looks once an hour. What has expired is noted first and deleted no sooner than a day later, and only what has expired both times, so that a clock that is wrong for a short while deletes nothing. The day is checked against a clock that nobody sets: if the wall clock has run more than an hour further than that one since the last note, what has expired is noted again instead of deleted. That clock starts with the server process, so a step made while the server was stopped, or in the hour before a restart, may not be seen. It may stand still while the machine sleeps, which puts a deletion off: on a machine that sleeps more than an hour every day, for good.
- Before the first deletion the whole log is read and checked from the bodies: hashes, the chain, the number, time and action columns against the bodies, the end against the head, and the start against a sealed `audit.expired`. If anything does not fit, a value of the wrong type included, nothing is deleted and the reason is reported.
- An acknowledgement stays in force after its record expired: the server keeps it, up to 4 MiB of them. Past that, retention stops in front of the next one.
- Deletion goes in batches of at most 10 000 records and 16 MiB of bodies. Each batch and its `audit.expired` record are one transaction, and the records appended meanwhile are checked before it. A period set between two batches counts from the next one.

## Anchors

The chain and the seals live in the database, so whoever can write to it can rewrite the log or cut its end off. Anchors put the head of the chain where that person cannot reach: in the bucket. With them the log is tamper-evident, **within the limits listed under [What an attacker can do](#what-an-attacker-can-do)**: nothing is prevented, and some changes are not seen.

The server writes an anchor to every connected repository once an hour, when the log has grown. A repository an administrator stopped using for the log gets none, and one whose last anchor is gone gets no other until a check has read the whole repository without it. The server keeps every anchor for 30 days and after that the last one of each UTC day, without a time limit. Records after the last anchor can be removed unnoticed.

### The name

An anchor is an object with an **empty body**. Everything it says is its name:

```
locks/audit-v1-<log>-<seq>-<created>-<hash>-<mac>
```

| Field | Bytes | Characters | Content |
|---|---|---|---|
| `log` | 16 | 26 | the log |
| `seq` | 8 | 13 | the number of the last record, at least 1, as `BE8` |
| `created` | 6 | 10 | when the anchor was made, milliseconds since the Unix epoch, as `BE6` |
| `hash` | 32 | 52 | the hash of record `seq` |
| `mac` | 16 | 26 | see below |

Each field is base32hex (RFC 4648, section 7) without padding, in lower case. `BE8` is a signed 64-bit integer, big-endian in two's complement; `BE6` is an unsigned 48-bit integer, big-endian. A time outside `0 ..= 2^48-1` cannot be named: it is an error, never cut. The names of one log sort by number. The part after `locks/` is 140 characters, under the limit of 143 of encrypted folders on some NAS systems.

A reader accepts a name only if building it again from the decoded fields gives the same text, so another spelling of the same bytes and anything appended are refused.

Why a name and not a signed object: listing is then all there is to read, so a planted object of any size costs its name and nothing else; overwriting an anchor changes nothing; and a deleted anchor is still seen in a bucket with versions, without reading any version. Anchors are never merged: the server only deletes the ones it thins, after a check that succeeded. Merging would rewrite the evidence and would need bodies, versions and a way back from half done.

The `v1` is the version. A reader does not open `locks/audit-v2-…` to `locks/audit-v9-…`: it says that a newer version made them, does not count them as confirmation and does not delete them.

### Exact bytes

`H(x)` is the hash of a record body as under [Hash and chain](#hash-and-chain), always computed again from the body. `log` and `repo_id` are 16 bytes, a hash is 32. All lengths are fixed and there are no separators. Every result is the first 16 bytes.

| What | Function | Input, in order |
|---|---|---|
| MAC of an anchor | keyed BLAKE3 under `k_srv` | `lodestore v1 audit anchor` (25 bytes of ASCII), `repo_id`, `log`, `seq` `BE8`, `created` `BE6`, `hash` |
| point id | BLAKE3 `derive_key`, `lodestore v1 audit point` | `log`, `seq` `BE8`, `created` `BE6`, `hash` |
| break digest | `derive_key`, `lodestore v1 audit break` | `log`, left number `BE8`, `H(left body)`, right number `BE8`, the hash the right side names as the one before it |
| unsealed digest | `derive_key`, `lodestore v1 audit unsealed` | `log`, `seq` `BE8`, `H(body)` |
| problem id | `derive_key`, `lodestore v1 audit problem` | `log`, one byte for the kind (1 missing, 2 changed, 3 other log, 4 columns, 5 anchor gone), then the point, break and unsealed digests and log ids it is made of, ascending, each once. For an other log that is the id of that log |
| problem id of columns | as above, kind byte 4 | `log`, the byte 4, then **by record number** the first 16 bytes of `H(body)` of every record whose columns differ, all of them, and then the unsealed digests of the first 1000 records without a seal, by record number |

For `k_srv` = 32 bytes of `07`, `repo_id` = 16 bytes of `09`, `log` `00112233445566778899aabbccddeeff`, record 18204 with the hash `396b5e06e3767756a31bd99cf2e224cbcde1119dd775bf2729a790ce27b7c7c4` and `created` 1700000000000, the MAC is `ea327a07e96d02cd63b40e240ce80ef6`, the point id `88c0047c9b0ec62362954f54872308ec` and the name

```
locks/audit-v1-008i4cq4alj7f24platspnfevs-00000000013ho-065svpb800-75lls1n3eprld8orr6ef5oh4pf6u24ctqtqru9p9ku8cs9tnov20-t8p7k1v9dk1cqotk1oi0pq0euo
```

A **break** is a boundary between two rows where the chain does not hold: the numbers are not consecutive, the `prev` of the right record is not `H` of the left body, or the hash stored with a row is not `H` of its body (the break is then right after that row). The edges:

- **Start.** Where there is no left record, the left number is 0 and the left hash 32 zero bytes; the right side is the first row and its `prev`.
- **A row numbered below 1** always has a break before it, even if its `prev` holds. Numbers are those of the database.
- **End.** There is no right record: the log breaks there if the head is not the number of the last row and `H` of its body. The right number is the number in the head **plus 1** and the right hash the hash in the head, which is what the next record would name, so the id stays when the log grows. In a file the head is the last line.
- **Rows beyond the head** are rows of the chain: there is a break before the first of them, and the break of the end after the last. If the chain holds there, the left side is the number and hash in the head, and the right side is the number after it naming that same hash.
- **A right record that does not parse**, or whose `prev` is not 64 characters `0-9a-f`: the right number is that of the row and the right hash 32 zero bytes.
- **A `seq` or `log` in the body that is not that of the row and the log**: a break before the record even if `prev` holds; the right hash is its `prev`.
- A body that is not text counts as an empty body.

### Reading anchors

The reader lists the names under `locks/audit-v1-` and nothing else, at most 1,000,000 per repository; with more, the set is not complete. A name whose MAC does not verify is counted and otherwise ignored. In a bucket with versions it then lists every version and delete marker: an anchor seen only there is **hidden**, and counts as an anchor. Thinning deletes only what does not have to stay: an anchor younger than 30 days, and the last of its UTC day, stay. An anchor that is there yields only to a later one that is there too, not to a hidden one. A hidden anchor that had to stay was deleted by somebody else.

The listing of versions has three answers: read; not supported (a folder, SFTP, a store without versions or without the call, or one whose listing is empty although anchors are there); refused (the key may not list versions). With the last two, an anchor deleted by somebody else is not seen in the listing; only a server that remembers what it wrote can miss it. Refused also means that the read was not complete.

### What a check establishes

The server and `lode` run the same check. A check without problems means:

1. The numbers are consecutive, every hash is `H` of its body, every `prev` is `H` of the body before, and `seq` and `log` in a body are those of the row.
2. Every anchor of this log with a number between the first and the last row matches the hash of that record, and an anchor at `through_seq` of the accepted `audit.expired` matches its `through_hash`.
3. No anchor of this log is beyond the last row. For a file, none that was made before the `to` of the file; later ones are only reported.
4. The log starts at record 1 with a `prev` of zeros, or a sealed `audit.expired` accounts for the first row. A file may also start at a neighbour of its period, by the rules under [Export](#export).
5. Anchors of another `log` are problems. A file is concerned with another log if it starts at record 1, or the last anchor of that log is not older than the first line; other logs are only listed, acknowledged or not.

There is one answer for the server, its alerts, the web interface and `lode`. A higher line wins over a lower one.

| Answer | When | Exit code of `lode` |
|---|---|---|
| `mismatch` | a problem is not acknowledged, or more is wrong than the check [remembers](#problems) | 3 |
| `unconfirmed` | no problem, but no completely read repository confirms every record older than 2 hours, or a file [is not confirmed to its end](#the-end-of-a-file) although the log went on, or a repository the server trusted has changed | 5; 8 if the only anchors are of a newer version |
| `acknowledged` | confirmed, but something was forgiven by an acknowledgement, or one is part of the log; in a file also one whose seal does not verify, because it was removed or because a repository connected later has not sealed it yet | 6 |
| `ok` | confirmed, with nothing to forgive | 0 |

`lode` has further codes for a file that gives no answer; all of them are in the [CLI reference](/docs/reference/cli/#checking-an-export-of-the-audit-log).

**An incomplete read may accuse but never confirm**: a mismatch with any anchor that was read is a mismatch, and only a completely read repository can say that the log is confirmed. A record dated more than 2 hours ahead of the clock does not count as young. The reasons of `unconfirmed`, also the state of each repository: `no_repository`, `no_anchors`, `unreachable`, `partial`, `crowded` (more names than the limit), `behind`, `newer_version`, `store_changed`, `check_stalled`, `check_failed`.

#### The end of a file

For a file the 2 hours count from its end, the `to` of a period or else the time of the last line (or from the clock of the reader, if that is earlier), not from the moment of the check: a file that is years old has young records too. They count to both sides, as the lines of a period can go on past its `to`: records without an anchor pass if their times lie less than 2 hours before that end and at most 2 hours after it. The times in a file are what the file claims, so that a record of it is young is only what the file says of itself. So where the repository holds an anchor of the log beyond the last line, the last line itself has to be confirmed: if it is not, the answer is `unconfirmed` with `behind`, whatever the age of the records. Otherwise somebody could cut a file before an anchor and make up the records at its new end.

This also meets honest files. A whole export or one by number ends at the record of the export, which an anchor signs only by chance: checked at once it is `ok`, checked after the next anchor it is `unconfirmed`. The remedy is a new export that reaches further. A period file is moved forward to an anchor and stays `ok`, unless no anchor was near enough, or the anchor that signs its end was thinned since or is in another repository only.

A file that ends after the last anchor of the repository it is checked against is `ok` with records that nothing confirms, dated up to 2 hours to either side of its end. `lode` names them, up to the last line. An anchor beyond it that only another repository holds is not seen: `lode` reads one repository.

Acknowledged anchors do not count as anchors beyond a file by number (`?after=`): after a restore the numbers of the log can stay below such an anchor for long, and an honest file would never be confirmed. The same holds in a period file for an acknowledged anchor made before its `to`. One made at `to` or later still counts, because the log did go on after that period, and the last line then has to be confirmed. The price is a window: after a gap that covers every anchor beyond the last line is acknowledged, a made-up end of a file can be `acknowledged`, never `ok`, until the next anchor is written, usually within the hour. That anchor is not acknowledged, so from then on the end has to be confirmed.

### Problems

The anchors that do not match are taken in the order they were made. A matching anchor, or a number that goes back, ends a problem. It is **missing** records if a row numbered at or below an anchor is later than the anchor, or the anchor is beyond the last row or in a gap of the numbers; else **changed** records. Breaks with a side inside the problem belong to it. Other breaks on boundaries next to each other are one **changed** problem, so that thousands of damaged records in a row need one acknowledgement and not thousands; a single break over a gap is **missing**. Rows numbered below 1 and rows beyond the head are problems of their own. Each foreign log is one problem. The id of a problem is the digest of its kind and its parts, so a change of what is wrong changes the id, and an edit made after a restore is a second problem and does not disappear into the first.

The server adds two kinds that the bodies cannot show: **columns** that differ from their bodies, and an **anchor gone**, one it wrote and no repository has.

The check remembers at most 100,000 breaks and records without a seal together. With more, the answer is always `mismatch`, even if everything it remembered is acknowledged: what was not remembered was seen by nobody. Retention deletes nothing then. A report names at most 1000 breaks and 1000 records without a seal; the rest appear after those are acknowledged.

#### How a problem ends

On the server a problem ends in two ways: an administrator acknowledges it, or a later check compares the log with the same evidence and it fits again, as after the right database was put back. That the evidence is no longer to be seen ends nothing. What is wrong inside the database, breaks, columns and lost seals, is read again whole by every check. An anchor that does not match the log is kept in the sealed memory of the server from the check that found it, one for each other log, and every later check holds the log to it: after its repository stopped answering, was crowded, removed, accepted at another place or taken out of use for the log, after the anchor was deleted, and after a restart. An anchor that is gone is remembered too, and that problem ends only when it is acknowledged, even if the anchor comes back.

The memory holds up to 5000 anchors that do not match and up to 5000 that are gone. With more of the first, `more` says that not everything is listed, and the answer stays `mismatch`, acknowledged or not, until every repository in use has been read whole again. A repository taken out of use, or accepted at another place, no longer has to show its old anchors: what was not kept of them then ends with the acknowledgement of what is listed. With more of the second, no new anchor is put where the last one is gone until those are acknowledged.

Two limits remain. A break above the last anchor can be undone by whoever made it, by writing the rest of the chain anew, like any change up there. And with the memory itself lost, what it held is lost: the server then asks for a decision about every repository.

### Acknowledging a problem

An `audit.acknowledge_gap` record is sealed like the other two. One record names one problem; a large one takes several records with the same `problem`, written in one transaction. Its `details`:

| Field | Content | Decides |
|---|---|---|
| `kind` | `missing`, `changed`, `other_log`, `columns`, `anchor_gone`; a reader shows a kind it does not know | shown |
| `problem` | the problem id, 32 hex characters | shown |
| `reason` | what the administrator wrote | shown |
| `from`, `to` | the first and last record number | shown |
| `from_at`, `to_at` | their times; left out when unknown | shown |
| `count` | how many records; left out when unknown | shown |
| `points` | point ids, 32 hex each | forgives |
| `breaks` | break digests | forgives |
| `unsealed` | unsealed digests | forgives |
| `logs` | ids of other logs | forgives |

Only what the four lists name is forgiven, so an acknowledgement covers what was seen and nothing that happens later, and it forgives only in the log it is written into. A record whose seal is lost, or whose body gives no record, can be forgiven but gets no force back: a lost seal cannot be told from one that was never there. Columns follow from the bodies, so they are repaired and not forgiven. A seal proves only that the holder of a repository key wrote the record, which is why the answer is `acknowledged` and not `ok`.

### What an attacker can do

| Who | Can | What the check sees |
|---|---|---|
| Writes to the server database, has no key | edit, delete, recompute the tail, add records, replace `audit_head`, a repository row, its key or the list of repositories | everything below the last anchor; a changed list, address or key, by what the server remembers under a key that is not in the database; forged records appended at the end cannot be told from real ones |
| The same, who also puts back an earlier sealed state of that memory, or erases the log together with it, points the repositories at storage of their own and waits for a restart; the rest of the database may be untouched | the real bucket is asked by nobody | the server says `ok`: **a limit**. Only `lode`, with a bucket address not taken from the server, sees it |
| The same, while the server runs | give an administrator a new password, sign in and acknowledge the gap | the acknowledgement stays in the log and in the answer, `lode` exits with 6; who really made it is not seen |
| The same, who connects a repository of their own | write an `audit.expired`, a period or an acknowledgement with its seal | a service record without force: it lacks the seals of the earlier repositories |
| A host with the storage key | plant names; on a folder, SFTP, R2, B2, or Azure with the account key, delete or hide anchors | planted names fail the MAC; hidden ones are seen in the versions; for one deleted without a trace, only the server remembers it |
| A host and the database together, on storage without versions | delete anchors, the memory of them and records | nothing: **a limit** |
| The holder of a repository password | derive `k_srv` and sign any anchor; for `lode` also any service record | `lode` sees nothing: **a limit**. The server sees a record without the seals of the other repositories; with the passwords of all connected before it, nothing |
| A captured server | write lies, stay silent, acknowledge its own gap | whatever differs from the earlier anchors; an acknowledgement shows as exit code 6, not as success |

## Consequences

- The form of a record, of its hash, of a seal and of an export line does not change without a new version. Golden vectors in `crates/lodestore-format/tests/fixtures/v1` (`audit-vectors.json`, `audit-export-vectors.json`, `audit-anchor-vectors.json`) hold them.
- The name of an anchor and the digests above do not change without a new version of the name.
- A SQLite database grew by 2.6 times the sum of the record bodies in a measurement of 10 000 records.
- Every transaction that writes waits for the disk, those of the log and all others, because the outcome of an action is written in the action's own transaction. For 1000 short transactions:

  | Where | `synchronous = NORMAL` | `synchronous = FULL` |
  |---|---|---|
  | macOS on APFS, the server's own log writes, debug build | 169 to 175 ms | 187 to 192 ms |
  | Linux in a virtual machine on macOS (OrbStack), SQLite 3.46.1, an update and an insert per transaction | 27 to 41 ms | 470 to 531 ms |

  macOS does not flush the cache of the disk on an ordinary sync, and the flush of a virtual machine need not reach the disk. On a real Linux server the cost is that of a flush of its disk, about 0.5 ms per transaction in the second measurement; it was not measured on hardware.
