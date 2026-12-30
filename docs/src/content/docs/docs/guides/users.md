---
title: "Users and roles"
description: "Give each person their own Lodestore account with the role admin, operator or viewer: invite them with a link, reset passwords, and end access when they leave."
---
Everyone who works with the server signs in with their own account and has one role: `admin`, `operator` or `viewer`. You manage accounts in the web interface under **Settings, Users**, which only an `admin` can open. For automation, use the [Users API](/docs/reference/api/#users).

## The three roles

| Role | Can | Cannot |
|------|-----|--------|
| `admin` | Everything: users, hosts, repositories, policies and retention, hooks, notifications, deleting snapshots and restoring over live data. | Nothing is closed to an administrator. |
| `operator` | See what a viewer sees. Create and change policies that keep all snapshots, run and cancel backups, download files, and restore next to live data: files into a restore folder of a host, a virtual machine or a container as a new one, a database into a new one. Silence the alerts of a host. | Overwrite live data: restored files get no original owners and do not replace files that exist when the restore starts. Delete or mark snapshots. Set or change retention, or change the schedule of a policy with retention or what it backs up. Change hooks. Add or revoke hosts, update agents, connect storage, change notifications or manage users. |
| `viewer` | See hosts, jobs, snapshots, policies, repositories and the names of files and databases. | Download, restore or change anything but their own account and API tokens. |

A role covers the whole server. It is not limited to some hosts, repositories or policies.

An `operator` cannot change the schedule of a policy with retention, but can remove it, which stops its backups. An operator can also turn off the storage checks of a repository, change which hosts a policy selects, and delete or narrow a policy without retention.

A `viewer` reads each policy whole, hook commands included, and the log of each job with what the hooks printed. **A secret written into a hook command, or printed by a hook, is readable by every viewer.**

:::caution
`operator` is a powerful role. An operator can back up any path of a host and download it, so they can read everything the agent reads as root: `/etc/shadow`, SSH keys and database passwords included. Restoring virtual machines, containers and databases makes an operator close to root on a Proxmox VE node and close to a PostgreSQL superuser. Give the role only to people you trust with that. The exact limits are in the [threat model](/docs/security/threat-model/#users-and-roles).
:::

## Before you give anyone the operator role

Old snapshots can hold the private key and the storage credentials of an agent: a file snapshot that an older agent took of its state folder or of a folder above it, and a disk image of a virtual machine that runs an agent. An operator can restore or download them. So rotate the agents' keys and storage credentials first:

1. Revoke the affected hosts.
2. Replace the agents' [storage credentials](/docs/security/threat-model/#agent-credentials). A repository on Azure Blob Storage, Google Cloud Storage or SFTP where agents use the server's own credentials needs a new repository for this, and whoever holds those credentials can delete backups.
3. Enrol the hosts again. The full steps, with what to set on each new host, are under [Snapshots made before this change](/docs/security/threat-model/#the-agents-own-files-are-not-backed-up).

A later disk image of a machine that runs an agent holds its new keys too.

## Invite a person

1. Open **Settings, Users** and choose **Invite user**.
2. Enter a username and pick a role. The name cannot be changed later.
3. Choose **Create invite link**, then **Copy link**.
4. Send the link to the person. They set their own password and are signed in.

The link works once, for 72 hours, and is shown only once. The server sends no email, so pass it on privately: whoever has the link gets the account. If it expired or got lost, choose **Create new link** in the menu of the user. **Cancel invite** withdraws it.

The web interface asks for your own password again before a change to users when you have not entered it in the last 15 minutes.

## Who did what

The server records sign-ins, changes, restores, downloads and refused requests in its audit log. An `admin` reads, checks and exports it under **Settings, Audit log**; a token with `audit:read` can fetch it into another system. See [Audit log](/docs/guides/audit-log/). What is recorded, and what the log does not protect against, is in the [threat model](/docs/security/threat-model/#audit-log).

## Keep a second administrator

Invite a second administrator before you need one. The server sends no password reset email: only another administrator can reset a lost password. If no administrator can sign in, the way back goes through the database, and every user has to be invited again. The steps are in [When nobody can sign in](/docs/security/threat-model/#users-and-roles).

The server refuses to disable, delete or demote the last administrator who can sign in.

## Reset a password

Choose **Reset password** in the menu of the user and send them the link. It works once, for 24 hours. The old password stops working at once and the user is signed out everywhere. You change your own password under **Settings, Account**.

A reset does not end everything: the API tokens of the account, its unused join tokens and its restores that wait in the queue stay.

**If someone else may have taken over an account, disable it first.** That stops its sessions, API tokens, join tokens and waiting restores at once. Enabling it again brings the tokens back, so delete it instead and invite the person again. Then check what was done with it: jobs that still run, and changes to policies. After an `admin` account, also check the users, the hosts, the hooks and the notification channels.

## Change a role, disable or delete

All three are in the menu of the user and apply from their next request.

| Action | What happens |
|--------|--------------|
| **Change role** | The user stays signed in with the new role. Their API tokens keep only what the role allows, and their unused join tokens work only while they are `admin`. |
| **Disable user** | The user is signed out, and their API tokens and unused join tokens stop working until you choose **Enable user**. |
| **Delete user** | The user is signed out, their API tokens are revoked and their unused join tokens expire. Policies, jobs and snapshots stay, and the name can be used again. |

Each of the three also cancels the restores the user queued that have not started and that they may no longer start. Enabling a user does not bring cancelled restores back. Jobs that already run go on to their end.

A role change, a disable and a delete end an unused invitation or reset link of the user, so create a new one if it is still needed. Links that the user created for others stop working when they are disabled, deleted or no longer `admin`, and when their password changes or is reset.

## API tokens of CI jobs

An API token belongs to the account that created it. It stops working while that account is disabled, is revoked when the account is deleted, and loses what a lower role does not allow.

So before the owner of a token leaves:

1. Find their tokens under **Settings, API tokens**, **All users**.
2. Sign in as another user whose role has the scopes the job needs, and [create a new token](/docs/reference/api/#api-tokens).
3. Put the new token into the job.
4. Delete the old account.
