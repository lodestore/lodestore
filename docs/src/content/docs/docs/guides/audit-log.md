---
title: "Audit log"
description: "See who changed, restored, downloaded or was refused what in Lodestore, check that the log still matches its anchors, set how long it is kept, export it and verify an export without the server."
---
The server records who did what. An `admin` reads, checks and exports the log under **Settings, Audit log**; the other roles do not see the page. A script reads it through the [REST API](/docs/reference/api/#audit-log) with an API token that has the scope `audit:read`.

The log is **tamper-evident**, within limits: the last records, up to an hour of them and longer while anchors are not being written, can be removed without a trace, and a server that was taken over can write what it likes from then on. The whole list is in the [threat model](/docs/security/threat-model/#where-it-stops).

## What is recorded

- Changes, restores, downloads and exports of the log.
- Sign-ins, sign-outs and refused requests.
- The enrollment of a host.
- What the server deletes by itself: snapshots by retention, cleanup and expired records of the log.

Scheduled backups, reading of lists and searches, and what `lode` does with the bucket directly are not recorded; the full list is in the [threat model](/docs/security/threat-model/#audit-log). Passwords, keys and webhook URLs are never written, only that they changed. User names, addresses and file paths are.

## Read and filter

Records are listed by day. Narrow the list with the search field and the filters for who, action, result and period; the period is the last 30 days until you change it. The search looks at who did it, the address, the action, the object, the code and the changes and details.

A record shows a result only when it is not done:

| Result | Meaning |
|--------|---------|
| Running | A job is still carrying the action out. |
| Refused | The user or token was not allowed to. Nothing changed. |
| Failed | Nothing changed. |
| Outcome unknown | The server cannot promise that nothing happened, for example because it restarted before the result was recorded. Check the object. |

Open a record for the exact time, its number and buttons that show all records by the same user or token, or all records about the same object. Repeats of one refusal within an hour are folded into one record with their number.

## Check that the log can be trusted

Once an hour, when the log has grown, the server writes an **anchor** of it, a signed mark of the latest record, to every connected repository that is in use for the log. It checks the log against the anchors a minute after it starts, then once a day (hourly while the log is not confirmed), before it deletes records, and when you ask.

The line above the filters gives the result. **Check details** shows each repository with its latest anchor and whether Object Lock is on, and **Check now** runs a check at once. Object Lock and a second repository keep that evidence safest: see [the threat model](/docs/security/threat-model/#audit-log).

### "Not confirmed"

Nothing wrong was found, but no repository vouches for the log up to the last 2 hours, or a repository changed. The line names the repository and the reason. Until a check confirms the log, no record is deleted. The step for each reason is in [What to do when the log is not confirmed](/docs/guides/alerts/#what-to-do-when-the-log-is-not-confirmed).

## Records do not match the anchors

A red warning replaces the line, and the critical alert [Audit log does not match](/docs/guides/alerts/#audit-log-alerts) is raised. The server keeps recording and working.

1. Read what it says: which records are missing or changed, and which anchor shows it.
2. Find out why before you close it. A restored database or a reinstalled server explains it, see below. If neither happened, someone with access to the database did this: keep the database as it is, and compare with the copies of the log you [send to another system](#send-the-log-to-another-system). If you still have the database that holds the records, put it back: the warning closes once a check finds that the log fits again.
3. Choose **Acknowledge gap**, write the reason and confirm. The server asks for your password if you have not entered it in the last 15 minutes.

The gap stays in the log with your name and reason, and the line says that the records match except for it. Acknowledging does not bring missing records back. From then on `lode` answers 6 for a file with such a gap, not 0.

With more than 100,000 breaks there is nothing to acknowledge: the warning stays and nothing is deleted from the log.

### After you restore the server database from a backup

The records written since that backup are reported as missing or changed. This is expected. If another system received the log, compare the missing period with its copy, then acknowledge the gap once.

### After you install the server again

A new server connected to a bucket that holds anchors of the earlier log reports **Another log was here before**. Acknowledge it once. Two servers that share a bucket each report the other once.

If the warning says that **another copy of this server** writes to the bucket, two servers run on copies of one database. Stop the extra one, then acknowledge.

## A repository moved or is no longer needed

The server remembers the repositories it writes anchors to, apart from their rows in the database. When one moves, gets another key or other contents, disappears or appears outside Lodestore, the log is not confirmed and you are warned. In **Check details**:

- **Accept this address**, if you made the change yourself. It is offered only when the server can accept the repository; one with a key the server cannot open is not offered.
- **Stop using it**, for a repository you removed, or one that changed, does not answer or holds too many objects. No new anchors go there and checks no longer wait for it. Existing anchors stay, and backups are not affected.
- **Use again** brings it back.

Each asks for a reason, and for your password if you have not entered it in the last 15 minutes, and is recorded. **If you did not make the change, do not accept it:** someone edited the server database or the bucket.

## Other files under `locks/`

Anchors are empty objects named `locks/audit-v1-…`. Other files that do not belong under `locks/` can slow a folder or SFTP repository so much that a check does not finish. The server does not delete them: list them with your storage tool and remove them by hand. Leave the objects Lodestore keeps there, listed in the [bucket layout](/docs/adr/0003-object-layout/#locks).

If a host floods the repository with names `locks/audit-v1-…` (**too many objects**), revoke the key of that host: the server then removes the names itself, except under Object Lock. Or connect another repository and stop using this one for the log.

## How long records are kept

The log is kept for 365 days. Change it with **Kept for …** above the filters: from 90 to 3650 days. Before you shorten it, the dialog shows how many records will be deleted and older than which date; this cannot be undone, so export them first if you need them. A shorter period asks for your password if you have not entered it in the last 15 minutes.

The server deletes only the oldest records, at least a day after it noted that they had expired, and **only after a check against the anchors confirms them**. Otherwise a damaged or rewritten log could be cleaned away. While it does not delete, the dialog says why and what to do; the database grows meanwhile.

## Export

Set the filters and the period, then choose **Export**:

| Choice | What you get | Can `lode` check it |
|--------|--------------|---------------------|
| Every record, JSONL | All records of the period, with the hash chain. The other filters do not apply. | Yes |
| Only what matches the filter, JSONL | The records the filters select | No |
| Only what matches the filter, CSV | The same, for a spreadsheet | No |

The file holds user names, addresses and file paths, so store it accordingly. Each export is recorded. While records are missing and the gap is not acknowledged, an export of every record stops at the gap.

## Send the log to another system

A copy outside the server is what still shows the records if the server or its database is lost or taken over. Create an API token with the scope `audit:read` under **Settings, API tokens** and fetch the new records once a day, by number:

```sh
#!/bin/sh
set -eu
after=$(cat audit.after 2>/dev/null || echo 0)
file=audit-$(date -u +%Y%m%dT%H%M%SZ).jsonl
curl -fsS -H "Authorization: Bearer $LODESTORE_TOKEN" -o "$file" \
  "https://lodestore.example.com/api/v1/audit/export?after=$after"
last=$(head -n 1 "$file" | jq -r '.last // empty')
if [ -n "$last" ]; then echo "$last" > audit.after; fi
```

The first line of the file is its header; the records follow, one per line. Each file starts with the record that `after` names, which you already have, so that nothing falls between them. How to notice a restored or rewritten database from that line is in [Fetching the log into another system](/docs/reference/api/#fetching-the-log-into-another-system).

## Check an export without the server

`lode audit verify` checks an export of every record against the anchors in a repository. It needs the repository password or recovery key, not the server:

```sh
lode audit verify audit.jsonl -r s3:https://s3.eu-central-1.amazonaws.com/my-bucket
```

**Keep the address of the bucket with the recovery key.** Use that address, not one the server shows you: a server whose database was replaced shows its own. On S3 the key `lode` reads with needs `s3:ListBucketVersions`.

| Code | Meaning |
|------|---------|
| 0 | Confirmed |
| 1 | The file or the repository could not be opened |
| 2 | Wrong flags, or `--writer-keys` |
| 3 | The file does not match the anchors, is incomplete or damaged, or could not be read to the end |
| 5 | Not confirmed: the output says why, for example that no anchor reaches the last records |
| 6 | Confirmed, except acknowledged gaps, or the file holds an acknowledgement without a valid seal of this repository (`unsealed_acknowledgements` in `--json`) |
| 7 | Not an export of every record: a filtered export cannot be checked |
| 8 | The file or all the anchors were made by a newer version: update `lode` |
| 12 | Wrong password |

Only 0 means confirmed.

- **Check a file as soon as you export it.** A file exported from the page ends at the moment of the export, and no anchor covers its last record yet. Once the server writes a later anchor, `lode` usually answers 5 for that file, even if nothing is wrong.
- **To check a period later,** ask the API for one that ended more than an hour ago, with `scope=all`, `from` and `to` ([API](/docs/reference/api/#audit-log)). Where it can, the server ends such a file at a record an anchor covers.
- Check within 30 days: the server thins older anchors.
- `lode` reads one repository. With several, check the file against each.
- Right after a gap is acknowledged, and until the next anchor, a file with a made-up end can still get 6. The [exact limit](/docs/adr/0011-audit-log/#the-end-of-a-file) is in ADR 0011.

More on the command is in the [CLI reference](/docs/reference/cli/#checking-an-export-of-the-audit-log).
