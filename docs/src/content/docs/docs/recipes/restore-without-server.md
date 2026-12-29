---
title: Restore without the server
description: Restore files from a Lodestore repository with only the bucket and the repository password or recovery key, when the server is gone.
---

This is the promise Lodestore is built around. The server only manages and catalogs. Your data is in the bucket, encrypted, and the `lode` command line client opens it with nothing else: no server, no agent, no database.

A continuous integration job runs the same restore from the last step of the [Quickstart](/docs/quickstart/#restore-without-the-server) on a clean machine for every pull request. Try it once on your own repository before you need it.

## What you need

- The `lode` binary. See [Binary](/docs/install/binary/) for the download and how to check it. It runs on any Linux machine; it does not have to be one of your backed-up hosts.
- The bucket, with its address and an access key that can **read** it. The key of the agent cannot read data; use the server's key, or any other key with read access to the bucket.
- The repository password, or a recovery key. The recovery key is the text that the setup wizard showed you once and that starts with `lode-rk1-`.

If you have none of the keys, the data cannot be opened by anyone, including the project. That is the point of the encryption.

## Restore

Put the password or the recovery key in a file that only you can read. A recovery key goes in the same place as a password:

```sh
umask 077
printf '%s' 'lode-rk1-...' > ./repository-key
```

Tell `lode` where the repository is and how to reach the storage:

```sh
export AWS_ACCESS_KEY_ID=your-read-access-key
export AWS_SECRET_ACCESS_KEY=your-read-secret-key
export AWS_REGION=eu-central-1
export LODE_REPOSITORY="s3:https://s3.eu-central-1.amazonaws.com/my-bucket"
export LODE_PASSWORD_FILE=./repository-key
```

The repository location is `s3:` followed by the storage address and the bucket, and a folder inside the bucket if the repository does not start at its root: `s3:https://host/bucket/folder`. For MinIO or another S3-compatible storage use its address, for example `s3:http://192.0.2.20:9000/my-bucket`. `lode` reads the keys and the region from the standard AWS environment variables or the AWS shared config files. Without `AWS_REGION` it uses `us-east-1`, which is right for most S3-compatible storage but not for AWS.

### Azure Blob Storage, Google Cloud Storage and SFTP

For another storage, change the location and the credentials; the password file and the commands below stay the same. Secrets are read from the environment only, never from the location.

Azure Blob Storage, with a container named `backups` and an account key (or `LODE_AZBLOB_SAS_TOKEN` for a SAS token that can read and list):

```sh
export LODE_AZBLOB_ACCOUNT_NAME=mystorageaccount
export LODE_AZBLOB_ACCOUNT_KEY=your-read-access-key
export LODE_REPOSITORY="azblob://backups"
```

Google Cloud Storage, with a service account key file that can read the bucket:

```sh
export LODE_GCS_CREDENTIAL_FILE=./service-account.json
export LODE_REPOSITORY="gcs://my-bucket/folder"
```

`LODE_GCS_CREDENTIAL_FILE` takes only a service account key. For another type of Google credential file, leave it and `LODE_GCS_ENDPOINT` unset and name the file in `GOOGLE_APPLICATION_CREDENTIALS`.

SFTP, with the private key of a user that can read the repository folder, and the host key of the server pinned. `ssh-keyscan -p 22 backup.example.net` prints it; check it against a source you trust before you use it, because `lode` does not trust a host key on first use and refuses to connect without one:

```sh
export LODE_SFTP_KEY_FILE=./restore-key
export LODE_SFTP_HOST_KEY="ssh-ed25519 AAAA..."
export LODE_REPOSITORY="sftp://restore@backup.example.net/srv/lodestore"
```

If the server publishes without hard links, set `LODE_SFTP_PUBLISH=direct` as it was configured for backups. The full list of variables is in [the command line reference](/docs/reference/cli/#repository-location).

List the snapshots, then restore:

```sh
lode snapshots
lode restore latest --target ./restored
```

`lode snapshots` prints the oldest first. Each line is a short id, the time in UTC, the host name and the backed-up paths; a snapshot of a guest, a database or an image ends with its source key and its label. `latest` is the newest signed snapshot of files in the whole repository, whichever host made it, judged by the time the storage wrote it, not by the time the snapshot claims. A snapshot is signed when the server checked it or when `lode backup` with the repository password did. `lode` warns when it skips a snapshot that nothing signed or that claims a time in the future. In a repository that no Lodestore 0.2 server has opened there are no signatures yet; `latest` then warns that it is the snapshot the storage wrote last, and you can name a snapshot by its id instead. If no snapshot is signed, `lode` asks for an id. The marks in the listing and the details are in [the command line reference](/docs/reference/cli/#which-snapshot-is-latest). To restore another one, give its id or any unique start of the id from the first column.

`lode restore` reads an index shard that a Lodestore 0.2 server signed, up to 1 GiB, and an unsigned one of up to 64 MiB. A larger shard is reported as "not in the index". If a 0.1 repository has never been opened by a 0.2 server, or holds a signed shard above 1 GiB, and `lode restore` reports that a blob is not in the index, run `lode repo rebuild-index`: it indexes the packs again into shards under the limit. `lode restore` stops the walk of a snapshot's directory tree that passes the limit of 2^30 entries or 512 GiB of directory data, a directory of more than 2^23 entries or 1 GiB of tree data, or a walk that holds more than 2^24 entries or 2 GiB of tree data at once, with an error that names the limit. `lode backup` refuses a directory of more than 2^23 entries or 1 GiB of tree data and a path whose open directories hold more than 2^24 entries or 2 GiB of tree data together, and writes no snapshot, so a snapshot of this version can be restored as far as these four limits go. The walk limit of 2^30 entries is checked only by the restore, so a tree that large still backs up. A snapshot written before backups refused such directories is restored with `lode restore --allow-large-directories`, which holds each of them in memory whole.

Files land under the target folder at their original absolute path: `/etc/hosts` comes back as `./restored/etc/hosts`. The target folder is required.

## Smaller restores

```sh
lode ls latest --long
lode dump latest /etc/hosts > hosts
lode restore latest:/etc/nginx --target ./nginx
lode restore latest --include /home/anna --target ./restored --dry-run
lode restore latest --target ./restored --verify
```

- `lode ls` lists the files of a snapshot, or of one path with `latest:/etc`.
- A PostgreSQL cluster backed up with its WAL has its own steps: [restoring a cluster without the server](/docs/guides/postgresql-pitr/#restoring-without-the-server).
- A snapshot of another source, such as a guest, a database or a disk image, is not `latest`. The server API chooses `latest_verified_id` for a source inside one host only. Name a snapshot by its id, or take the newest of one instance with `latest@<source key>`, for example `lode ls latest@postgres/7123456789012345678/16384`. If the snapshots of that key come from more than one host, as with a clone or a standby, `lode` refuses and lists the hosts; add `--host` with a host id (or a name that belongs to one host) to choose among the snapshots that host made. `lode snapshots --source-type postgres` lists the snapshots of one type.
- `lode dump` writes one file to standard output.
- `SNAPSHOT:PATH` restores only that path, directly into the target.
- `--include` takes a path or a `.gitignore`-style pattern, anchored at `/`, and may be repeated.
- `--dry-run` shows what would be restored and creates nothing, not even the target.
- `--verify` reads every restored file back and compares it with the snapshot.
- An existing file is replaced only if its content differs. `--overwrite always` or `--overwrite never` changes that.

## Restore a disk image

A snapshot made with `lode backup --image` ([Back up a disk image](/docs/recipes/disk-image-backup/)) comes back as one file:

```sh
lode snapshots --source-type image
lode restore ID --target ./restored
```

The result is `./restored/NAME.img`, sparse where the file system allows. `latest@image/NAME` needs signatures, so in a repository where nothing is signed, name the snapshot by its id, as above.

To write the image to a block device instead, on Linux and as root:

```sh
lode restore ID --to-device /dev/sdX
```

Stop every virtual machine and process that uses the device first: `lode` refuses a device that is mounted, in swap or held by another device, but it cannot see a process that has the device open without an exclusive lock. In a repository with signatures a snapshot that nothing signed is written only with `--accept-unverified`.

A `lode` of 0.2 or earlier reads the snapshot only by its id and restores the segments as files. `lode restore ID:/disks/NAME --target ./segments` and then `cat ./segments/* > NAME.img` give the image.

## Restore a Proxmox VE container

A container snapshot restores like any snapshot: `lode restore ID --target DIR` gives `DIR/fs`, the files of the container with the owners it sees, and `DIR/config/pct.conf`, its configuration. To get a running container back, pack the tree as a vzdump archive and restore it with `pct restore` on a Proxmox VE node. The four steps, and what to remove from the configuration first, are in [Proxmox VE containers, Without the server](/docs/guides/proxmox-containers/#without-the-server). Restore into a folder that only root can read: uid 0 of the container is root of the machine you restore on.

## The password and where it is read from

`lode` takes the secret from the first of: `--password-file`, `--password-command`, `LODE_PASSWORD_FILE`, `LODE_PASSWORD`, or a prompt on a terminal. A value that starts with `lode-rk1-` is a recovery key, whichever way it arrives. Prefer a file: `LODE_PASSWORD` is visible to every process that can read the environment of `lode`.

A recovery key that does not parse or fails its checksum makes `lode` exit with code 12.

## Check a saved audit log

An export of the server's audit log that you saved can be checked without the server too: `lode audit verify audit.jsonl` reads the anchors the server left in the bucket. The key `lode` uses needs to list objects under `locks/`, and on S3 their versions (`s3:ListBucketVersions`). Keep the address of the bucket with the recovery key, and see [Checking an export of the audit log](/docs/reference/cli/#checking-an-export-of-the-audit-log).

## After the restore

Check the result before you declare it good: compare a few files, or run with `--verify`.

After a whole host is restored and you have a server again, enrol its agent with `install.sh --force` and a new join token. Do not count on the agent's keys being in the backup (see [The agent's own files are not backed up](/docs/security/threat-model/#the-agents-own-files-are-not-backed-up)).