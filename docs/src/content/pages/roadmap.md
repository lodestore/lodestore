---
title: Roadmap
description: What Lodestore does today, what comes next and what comes later. The roadmap is public and changes together with the code.
ready:
  - Linux hosts, x86_64 and arm64
  - AWS S3, MinIO, Ceph, any S3-compatible storage, local or NFS folder
  - Server as a container, a static binary or a Helm chart
  - SQLite catalog by default, PostgreSQL for production
limits:
  - title: Restore single files from a Proxmox VM
    status: Next
    note: Backup and restore of Proxmox VE virtual machines and containers come with the next release; a VM restores as a whole, and the files of a container one by one.
  - title: Kubernetes operator
    status: Next
  - title: Physical database backup and point-in-time recovery for MySQL and MariaDB
    status: Next
    note: PostgreSQL, MySQL and MariaDB are dumped and restored by the agent from the next release. PostgreSQL physical backups with a continuous WAL archive and restore to a moment in time also come with the next release. For other engines, dump the database in a pre-backup hook and back up the dump.
  - title: Roles for teams (RBAC)
    status: Next
    note: From the next release, users have the roles admin, operator and viewer, managed over the API. The screen for it is next. API tokens carry scopes that limit what each token can do.
  - title: Windows and macOS agents
    status: Later
  - title: WebDAV and other storage
    status: Later
    note: Azure Blob Storage, Google Cloud Storage and SFTP come with the next release. Today, S3-compatible storage or a local or network folder.
  - title: Single sign-on
    status: Later
---
The roadmap is public and lives in the repository, so it changes together with the code. It lists directions, not dates. Missing something? [Open an issue on GitHub](https://github.com/lodestore/lodestore/issues).

## Now

The current release is about one guarantee: on S3-compatible storage, a host that has been taken over cannot erase or forge its backup history.

- **The server checks every new backup.** After a job finishes, the server opens the new data the snapshot depends on and verifies that the snapshot resolves.
- **Signed snapshot provenance.** Each snapshot carries a signed record of which host and job made it, and the latest snapshot is picked from those records.
- **Tight token scopes.** Restore rights are split into download, restore to a new folder and restore in place, and dangerous actions in the web interface ask for the password again.
- **A signed agent installer.** `install.sh` verifies the agent's minisign signature with the project key.
- **Signed releases.** The Docker image and the Helm chart are signed with cosign, the binaries and the image carry build provenance, and the release notes list the commands that check them.
- **Limits in the format.** Every object read from the bucket is read with a bounded size, so a planted oversized object cannot exhaust a server or an agent.
- **Apache-2.0 everywhere.** The server is now licensed under Apache-2.0, like the agent, the CLI and the format.
- **Documentation and a public site.** Quickstart, guides, a threat model, a comparison with other tools and a read-only [demo](https://demo.lodestore.dev).
