<div align="center">

<img src="./web/public/favicon.svg" alt="Lodestore" width="96" />

# Lodestore

**Centralized, encrypted backup for your server fleet. Your data goes straight to your own storage, and a restore needs only the repository and a password.**

[![ci](https://github.com/lodestore/lodestore/actions/workflows/ci.yml/badge.svg)](https://github.com/lodestore/lodestore/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](#license)
[![Latest release](https://img.shields.io/github/v/release/lodestore/lodestore)](https://github.com/lodestore/lodestore/releases)

**[Try the live demo](https://demo.lodestore.dev)**: a read-only server with synthetic data, no sign-up.

</div>

![A terminal recording: start the server with one docker run, install the agent on a host with the join token, run the policy and list the first snapshot](./docs/src/assets/media/install-first-backup.gif)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/src/assets/media/overview.dark.webp">
  <img src="./docs/src/assets/media/overview.light.webp" alt="The Lodestore overview: protected hosts with the time and size of their last successful backup">
</picture>

## What is Lodestore

Lodestore is a backup system for fleets of Linux hosts. A lightweight agent on each host writes deduplicated, encrypted data straight to S3-compatible object storage (AWS S3, MinIO, Ceph and others) or to a local or network folder such as NFS. The server only manages and catalogs, so backups never pass through it and a restore works without it.

- **Restore needs only the repository and a key.** The bucket, plus the repository password or the recovery key, is enough to restore with the `lode` command line, even if the server is gone.
- **Hosts that cannot delete their own backups.** An agent writes with rights that have no delete: the server generates them for S3 services that can restrict a key, for Google Cloud Storage and for Backblaze B2, and on Azure Blob Storage it signs a short-lived access token for each agent. Deletion and cleanup run only on the server, and work with S3 Object Lock and versioning. In COMPLIANCE mode, even the server cannot delete locked data before its retention period ends. So far MinIO and SFTP have been tried on the real service; the other backends are tested on emulators, and [Storage backends](https://lodestore.dev/docs/reference/storage/#verification-status) says which.
- **API tokens with narrow scopes.** Restoring files onto a host, restoring over the original files, changing backup hooks and deleting snapshots are separate scopes. The agent writes restored files only into folders its own configuration allows. From the next release, each person also signs in with their own account and the role admin, operator or viewer: [Users and roles](https://lodestore.dev/docs/guides/users/).
- **An audit log you can check without the server.** From the next release the server records who changed, restored, downloaded or was refused what, and anchors the log in your own storage, so it is tamper-evident [within stated limits](https://lodestore.dev/docs/security/threat-model/#audit-log); `lode` verifies an export against those anchors. [Audit log](https://lodestore.dev/docs/guides/audit-log/)
- **One place to run many hosts.** Schedules and retention as YAML policies, alerts to Telegram, Slack, email and webhooks, Prometheus metrics, a fleet-wide search for a file across every host's snapshots, and agent updates that the agent installs only after checking a signature.
- **Proxmox VE virtual machines and containers.** From the next release, the agent on a Proxmox VE node backs up its virtual machines and containers straight to the same storage, deduplicated with the files of your hosts. After the first backup, the disks of a VM are read changes-only through the dirty bitmap of Proxmox VE, and periodic verification reads check that the increments match the disk. A whole VM restores from the web interface as a new VM or over a stopped one, a container as a new one or file by file, and without the server `lode` and `pct restore` bring a container back and `lode` brings back the disks of a VM. [Proxmox VE virtual machines](https://lodestore.dev/docs/guides/proxmox-vms/), [Proxmox VE containers](https://lodestore.dev/docs/guides/proxmox-containers/)
- **Cleanup that is safe around running backups.** Two-phase garbage collection: mark, wait longer than the longest backup, check again, then delete. A dry run is always available.
- **Encrypted and deduplicated.** Data is deduplicated across the snapshots and hosts of a repository, compressed, then encrypted with XChaCha20-Poly1305 before they leave the host. File names are not readable in the bucket either.
- **One server binary with a web interface.** Run it as a Docker image, a static binary or a Helm chart, with SQLite by default and PostgreSQL for production.

## Quickstart

Start the server with one command, then connect a host and take a first backup in about ten minutes. Set the address of the machine that runs the server, reachable from the host you want to back up, and the release to install:

```sh
export LODESTORE_HOST=192.0.2.10
export LODESTORE_VERSION=0.2.0
docker run -d --name lodestore \
  -p 8080:8080 -p 8443:8443 \
  -v lodestore-data:/var/lib/lodestore \
  -e LODESTORE_PUBLIC_URL="http://$LODESTORE_HOST:8080" \
  -e LODESTORE_GRPC_PUBLIC_ADDRESS="$LODESTORE_HOST:8443" \
  ghcr.io/lodestore/lodestore:$LODESTORE_VERSION
```

Then:

1. Print the one-time setup link and open it in a browser to create the administrator:

   ```sh
   docker logs lodestore 2>&1 | grep 'setup?token='
   ```

2. In the setup wizard, choose your storage (Amazon S3, MinIO, Wasabi, Backblaze B2, Cloudflare R2, Hetzner, Azure Blob Storage, Google Cloud Storage, SFTP or a folder) and connect it. The wizard shows the commands that create a key for your hosts that cannot delete, checks what that key can do, then asks for a repository password and shows the recovery key to save.
3. Open **Hosts**, choose **Add host** and run the command it shows as root on the host you want to back up. The host appears as online within seconds.
4. Open **Policies**, create a policy for the folders to back up, choose the host and run it. When the job succeeds, the snapshot is in your bucket.
5. Open **Restore** to bring files back, or restore without the server:

   ```sh
   export LODE_REPOSITORY="s3:$S3_ENDPOINT/$S3_BUCKET"
   export LODE_PASSWORD_FILE=./repository-key
   lode restore latest --target ./restored
   ```

   `latest` is the newest `files` snapshot the server signed, ordered by the time the storage wrote it, so a snapshot that a compromised host planted with a date in the future is not chosen.

The quickstart uses plain HTTP so that it works on any network; for anything beyond a trial, put the server behind HTTPS: [With HTTPS](https://lodestore.dev/docs/quickstart/#with-https). Full walkthrough with the storage keys: <https://lodestore.dev/docs/quickstart/>

## Installation

- **Docker:** the main way to run the server, with volumes, an unlock key and a reverse proxy. [Running the server with Docker](https://lodestore.dev/docs/install/docker/)
- **Binary:** static Linux binaries for x86_64 and arm64 with minisign signatures, run under systemd. [Installing from release binaries](https://lodestore.dev/docs/install/binary/)
- **Helm:** the chart is published next to the image in `ghcr.io`. [Deploying with Helm](https://lodestore.dev/docs/install/helm/)

## Storage

Repositories live on S3-compatible object storage (AWS S3, MinIO, Ceph and others) or in a local or network folder. From the next release they can also live on Azure Blob Storage, Google Cloud Storage or an SFTP server, and Backblaze B2 has an S3 preset. When you create or connect a repository, Lodestore measures what a host can do to its backups and reports one of four guarantee levels; a weaker result needs your consent, and the server checks every repository again once a day and raises an alert when the protection has become weaker. The server generates the agent's rights without delete for S3 services that can restrict a key, for Google Cloud Storage and for Backblaze B2, signs a short-lived SAS for each agent on a new Azure Blob Storage repository, and writes a deny list for SFTP, where the level stays "host can overwrite or delete"; Object Lock is available on S3-compatible storage, and the level is always measured with the credentials the agent really uses; in a folder the agent can delete and overwrite, so prefer object storage for data that a compromised host must not be able to destroy. See [Storage backends and guarantee levels](https://lodestore.dev/docs/reference/storage/). The server checks every new backup an agent makes, so index metadata forged by a compromised host does not lead to the deletion of other hosts' data. The server signs which host and job made each snapshot, and the server and `lode` pick the latest snapshot from those signatures, not from the time a host writes into the snapshot. See [Agent credentials](https://lodestore.dev/docs/security/threat-model/#agent-credentials) and [index metadata from a compromised agent](https://lodestore.dev/docs/security/threat-model/#index-metadata-from-a-compromised-agent).

## Version 0.2 and roadmap

Version 0.2 backs up files and directories on Linux (x86_64 and arm64). The next release adds PostgreSQL, MySQL and MariaDB: the agent dumps each database straight into the repository, restores it into a new database or over a live one and keeps the old one, and the dump can be restored from the bucket without the server ([PostgreSQL](https://lodestore.dev/docs/guides/postgresql/), [MySQL and MariaDB](https://lodestore.dev/docs/guides/mysql/)). PostgreSQL clusters can also be backed up physically with a continuous WAL archive and [restored to a moment in time](https://lodestore.dev/docs/guides/postgresql-pitr/), from the web interface or from the bucket alone. Other database engines go through [a dump in a pre-backup hook](https://lodestore.dev/docs/recipes/database-backup-hook/). Proxmox VE virtual machines and containers come with the next release too.

What works today, what is next and what comes later is on the public roadmap: <https://lodestore.dev/roadmap/>

## Documentation

Everything below lives on the project site, <https://lodestore.dev>, along with the [blog](https://lodestore.dev/blog/).

- [Quickstart](https://lodestore.dev/docs/quickstart/), [roadmap](https://lodestore.dev/roadmap/) and [FAQ](https://lodestore.dev/faq/)
- [Restore without the server](https://lodestore.dev/docs/recipes/restore-without-server/) and [storage backends](https://lodestore.dev/docs/reference/storage/)
- [Policies and retention](https://lodestore.dev/docs/guides/policies/), [alerts](https://lodestore.dev/docs/guides/alerts/), [cleanup](https://lodestore.dev/docs/guides/gc/), [Proxmox VE virtual machines](https://lodestore.dev/docs/guides/proxmox-vms/), [Proxmox VE containers](https://lodestore.dev/docs/guides/proxmox-containers/)
- [Threat model](https://lodestore.dev/docs/security/threat-model/) and [how we test data safety](https://lodestore.dev/docs/security/how-we-test/)
- Comparisons: [restic](https://lodestore.dev/compare/restic/), [Bareos](https://lodestore.dev/compare/bareos/), [Plakar](https://lodestore.dev/compare/plakar/), [Proxmox Backup Server](https://lodestore.dev/compare/proxmox-backup-server/), [Kopia](https://lodestore.dev/compare/kopia/), [Backrest](https://lodestore.dev/compare/backrest/)

## Contributing and security

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. To report a vulnerability, see [SECURITY.md](SECURITY.md); please do not open a public issue for it.

## License

Everything in this repository is licensed under Apache-2.0; the text is in [LICENSE](LICENSE). See [LICENSING.md](LICENSING.md) for third-party files and the history of the server license.
