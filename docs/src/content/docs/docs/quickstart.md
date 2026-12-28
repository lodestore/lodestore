---
title: Quickstart
description: Install the server, connect a host and make a first backup in about ten minutes.
---

This page takes you from nothing to a first backup of one Linux host. It should take about ten minutes. A continuous integration job runs the marked commands of this page on a clean machine for every pull request. [How we test data safety](/docs/security/how-we-test/#the-quickstart-check) says what that job does not cover.

## What you need

- A machine with Docker where the server will run. It must be reachable from the host you want to back up on ports 8080 (web interface and API) and 8443 (agents).
- S3-compatible object storage (AWS S3, MinIO, Ceph and others), a bucket in it, and two access keys: a server key with full access and an agent key without delete rights. The setup wizard shows the commands or the policy that create the agent key for your provider.
- A Linux host with systemd and root access, to back up. It can be the same machine as the server.
- `minisign` on the machine where you run `lode`, to check its signature in [Restore without the server](#restore-without-the-server). Where to get it: the [package table](/docs/install/binary/#agents-for-new-hosts).

Know before you install: version 0.x backs up Linux hosts only (x86_64 and arm64), with no Windows or macOS agent. Proxmox VE virtual machines and containers are backed up and restored from the next release ([virtual machines](/docs/guides/proxmox-vms/), [containers](/docs/guides/proxmox-containers/)); it does not yet back up Kubernetes or restore MySQL and MariaDB to a point in time (PostgreSQL, MySQL and MariaDB are dumped natively from the next release, see [PostgreSQL](/docs/guides/postgresql/) and [MySQL and MariaDB](/docs/guides/mysql/), and PostgreSQL also gets physical backups with a continuous WAL archive and restore to a moment in time, see [PostgreSQL physical backups and WAL archiving](/docs/guides/postgresql-pitr/); for other engines, dump the database in a pre-backup hook), and it has no single sign-on. From the next release each person signs in with their own account as `admin`, `operator` or `viewer`, see [Users and roles](/docs/guides/users/). Lodestore keeps repositories in S3-compatible storage or a folder, with Azure Blob Storage, Google Cloud Storage, SFTP and Backblaze B2 arriving in the next release and no WebDAV; see [Storage backends](/docs/reference/storage/). See the [roadmap](/roadmap/).

No bucket? See [Using a local or network folder](#using-a-local-or-network-folder).

### Why S3-compatible storage

The setup wizard has a tile for each storage provider it knows: Amazon S3, MinIO, Wasabi, Backblaze B2, Cloudflare R2, Hetzner Object Storage, Hetzner Storage Box, Azure Blob Storage, Google Cloud Storage, SFTP, and a local path. For most of them it gives a host a separate key without delete rights and writes the policy or the commands that create it, and Object Lock is available on S3-compatible storage. Those two are what keep a compromised host from destroying its own backups. With Object Lock in COMPLIANCE mode, even the server cannot delete locked data before its retention period ends. Where the storage cannot limit a key (Cloudflare R2, a Hetzner Storage Box), the wizard says so and tells you what to do instead; on Azure with the account key the server signs a short-lived access token for each agent, and there is nothing for you to create. Each backend has a page that says what a host can do there and how to connect it in the wizard, starting with [Azure Blob Storage](/docs/storage/azure-blob/) and [Google Cloud Storage](/docs/storage/google-cloud-storage/).

No delete rights does not mean no overwrite. The wizard tries to replace and delete a throwaway object with the agent key and names what a host can do with this storage:

- **Create-only enforced.** The storage refuses to replace or delete what a host wrote.
- **Overwrite keeps old version.** A host can replace an object, but the storage keeps the earlier version and the host cannot delete it. The wizard shows the result and asks for nothing.
- **Host can overwrite or delete.** A compromised host can replace or delete its backups. The wizard lists why and creates the repository only after you confirm.
- **Unchecked.** The check could not measure what a host can do. You can check again, or confirm and continue.

The level stays visible after the wizard: see [Where you see the level](#where-you-see-the-level).

A bucket without versioning ends at **Host can overwrite or delete**: the storage lets the agent key replace an object, and whoever steals the key can replace objects with garbage. Turn on versioning on the bucket before the wizard, so that a replaced object keeps its earlier version. On MinIO:

```sh
mc version enable ALIAS/BUCKET
```

Object Lock gives the same protection with retention rules. A lifecycle rule on the bucket that deletes objects or their earlier versions lowers the level again. See [Agent credentials](/docs/security/threat-model/#agent-credentials) and [S3 policy with Object Lock](/docs/recipes/s3-iam-object-lock/).

Set the address of the machine that runs the server and the release to install. Use an address the backed-up host can reach.

```sh
export LODESTORE_HOST=192.0.2.10
export LODESTORE_VERSION=0.2.0
```

## Start the server

One command starts the server. The image contains the web interface and the agents, and keeps its state in SQLite in the `lodestore-data` volume.

<!-- ci:run-server -->
```sh
docker run -d --name lodestore \
  -p 8080:8080 -p 8443:8443 \
  -v lodestore-data:/var/lib/lodestore \
  -e LODESTORE_PUBLIC_URL="http://$LODESTORE_HOST:8080" \
  -e LODESTORE_GRPC_PUBLIC_ADDRESS="$LODESTORE_HOST:8443" \
  ghcr.io/lodestore/lodestore:$LODESTORE_VERSION
```

On first start the server prints a one-time link that creates the administrator.

<!-- ci:setup-link -->
```sh
docker logs lodestore 2>&1 | grep 'setup?token='
```

Open the link in a browser, choose a user name and a password.

This quickstart uses plain HTTP so that it works on any network. For anything beyond a trial, use [HTTPS](#with-https).

## Set up the first repository

The wizard opens after you sign in. It has five steps. When you add a repository later, from **Repositories**, the same wizard runs without the last one.

1. **Storage.** Choose a tile: Amazon S3, MinIO, Wasabi, Backblaze B2, Cloudflare R2, Hetzner Object Storage, Hetzner Storage Box, Azure Blob Storage, Google Cloud Storage, SFTP or a local path. Each tile names the way the agent key is limited at that provider. For Ceph and other S3-compatible storage that has no tile, choose Amazon S3 and fill in the **Endpoint** field.
2. **Connection.** Enter where the storage is and the server key, the key with full access that stays on the server: for S3 the endpoint or region, the bucket and the access key; for Azure the account, the container and the account key; for Google Cloud Storage the bucket and the service account key; for SFTP the address, the directory, the user and the private key. On SFTP the wizard first asks the server for its host key and shows the fingerprint: compare it with the one on your server (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`) and choose **It matches**. Only then does the wizard ask for the user and the private key, and the private key of the server is not sent before that. For a local path, Connection also checks the folder.
3. **Agent rights.** The wizard shows the commands or the policy that create an agent key that cannot delete, in the language of your provider. Run them, paste the key they printed, and choose **Check**. The check writes a test object twice and tries to delete it with the agent key, and the result panel shows what a host can do. The result is one of the four levels above; for **Host can overwrite or delete** and **Unchecked** you confirm before you continue. **Skip, use the server key** lets agents use the server key; the wizard then asks you to accept that a host can overwrite or delete its backups. Skip is not offered for Cloudflare R2, where no key can be limited, or for Azure with the account key, where the server signs the access token. Agents of a local path need no key, so the step is not shown.
4. **Recovery key.** Choose a repository password and save the recovery key. Either one opens the repository even if the server is lost.
5. **First host.** The wizard shows the install command for the first host. You can also skip this step and use **Add host** later.

### Where you see the level

- The list under **Repositories** has a **Guarantee** column with the measured level and when it was checked. A check older than 48 hours, a repository that was never checked, and a measured level below the one you accepted are marked with a warning.
- The repository page opens with the card **What a host can do to backups**: the level on its scale, the accepted level, the time of the last check, the reasons, and **Check now**. The server also checks every repository once a day, and an alert fires when the level drops.

### Limit agent rights later

An S3-compatible repository that went through **Skip**, or whose agent key can do more than you want, can be limited from its page. Choose **Limit agent rights**: a panel opens with the same commands as in the wizard. Run them, paste the new key and choose **Check and switch agents**. The panel asks for your password first, then checks the new key and sends it to the agents. The old key keeps working at the provider until you disable it there; the confirmation names the provider. A repository created with its own agent credentials on Google Cloud Storage, SFTP or Azure takes new ones the same way.

Agents of a repository on SFTP, Azure or Google Cloud Storage that skipped the step use the server's own credentials, and only a new repository with a limited key changes that. If you revoke a host that still holds the agent key, the revoke dialog offers **Replace agent key** where replacing it closes the host's access, and opens the same panel.

## Add a host

Open **Hosts** and choose **Add host**. The page shows a command with a one-time join token. Run it as root on the host you want to back up. The installer downloads the agent from your server, checks its checksum and, when `minisign` is installed on the host, its signature, then installs a systemd service and registers the host.

Put the token from the page in a variable:

```sh
export JOIN_TOKEN='paste-the-token-from-add-host'
```

<!-- ci:install-agent -->
```sh
curl -fsSL "http://$LODESTORE_HOST:8080/install.sh" | sudo sh -s -- --insecure --join "$JOIN_TOKEN"
```

:::caution
Over plain HTTP anyone on the network can get root on this host: the installer, the agent binary and its checksum can all be replaced on the way, and the installer runs as root. The `--insecure` flag is there only because this quickstart serves the installer over plain HTTP. With HTTPS in front of the server the command has no such flag: see [With HTTPS](#with-https).
:::

### Check the agent by hand

This step is optional. If `minisign` is installed on the host, the installer does the same check itself. Download the agent and its signature, then verify them with the project key:

```sh
curl -fsSL -o lodestore-agent "http://$LODESTORE_HOST:8080/install/agent/$(uname -m)"
curl -fsSL -o lodestore-agent.minisig "http://$LODESTORE_HOST:8080/install/agent/$(uname -m).minisig"
minisign -V -P RWR4L6XuZIijjGDS/pggnqvsOKeXTnAUspdDGzyF983eIpcnS+mKEREI -m lodestore-agent
```

The last line must be `Trusted comment: lodestore-agent <version> <arch>`. Then run the install command above.

This check does not protect the installer script: over plain HTTP the script can be replaced too, and with it the key it carries. Put the server behind HTTPS to close that gap. The key is also published on [Binary](/docs/install/binary/#check-the-files) and in the release tag; compare the key in the command with that one before you trust it. The check covers the file you downloaded by hand; the installer downloads the agent again and checks that copy itself.

The host appears under **Hosts** as online within seconds.

## Make the first backup

Open **Policies** and create a policy that names the repository and the folders to back up, for example `/etc` and `/home`. Choose the host by label, then run the policy. Progress shows under **Jobs**. When the job ends as succeeded, the snapshot is in your bucket.

## Restore

Open **Restore**, choose the snapshot and the files, choose the host and a folder to restore into, and start the restore. The agent restores only into the folders its `agent.yaml` allows, by default below `/var/lib/lodestore/restore`, and the form suggests one of them. To restore over the original files, enable it on the host: see [Restoring on the host](/docs/install/binary/#restoring-on-the-host).

## Restore without the server

The server only manages and catalogs. Your data is in the bucket, encrypted with the repository password, and `lode` restores it with nothing else. This is the promise the product is built around, so try it once before you rely on it.

Download `lode`, check its signature and install it:

```sh
export ARCH=$(uname -m)
base=https://github.com/lodestore/lodestore/releases/download/v$LODESTORE_VERSION
curl --proto '=https' --tlsv1.2 -fsSLO "$base/lode-linux-$ARCH"
curl --proto '=https' --tlsv1.2 -fsSLO "$base/lode-linux-$ARCH.minisig"
minisign -Vm lode-linux-$ARCH -P RWR4L6XuZIijjGDS/pggnqvsOKeXTnAUspdDGzyF983eIpcnS+mKEREI && sudo install -m 0755 lode-linux-$ARCH /usr/local/bin/lode
```

Before it installs anything, minisign prints `Trusted comment: lode <version> <arch>`. If the signature does not match, the `&&` stops the chain and the file is not installed. The key is the project key; it is also published on [Binary](/docs/install/binary/#check-the-files).

Then set the storage address and the bucket, and put the repository password in a file.

```sh
export S3_ENDPOINT=https://s3.us-east-1.amazonaws.com
export S3_BUCKET=my-backups
umask 077
printf '%s' 'your-repository-password' > ./repository-key
```

If you saved the recovery key instead, put it in the same file:

```sh
umask 077
printf '%s' 'lode-rk1-…' > ./repository-key
```

For MinIO or another S3-compatible store, `S3_ENDPOINT` is its address, for example `http://192.0.2.20:9000`.

<!-- ci:restore-without-server -->
```sh
export AWS_ACCESS_KEY_ID=your-server-access-key
export AWS_SECRET_ACCESS_KEY=your-server-secret-key
export AWS_REGION=us-east-1
export LODE_REPOSITORY="s3:$S3_ENDPOINT/$S3_BUCKET"
export LODE_PASSWORD_FILE=./repository-key
lode restore latest --target ./restored
```

On AWS, set `AWS_REGION` to the region of the bucket, or the request is refused; `us-east-1` suits most other S3-compatible stores. Files land under the target folder at their original absolute path. `latest` is the newest `files` snapshot the server signed, ordered by the time the storage wrote it, not by the time written in the snapshot, so a snapshot that a compromised host planted with a date in the future is not chosen. If `lode` warns that the repository has no server signatures yet, no Lodestore 0.2 server has opened it; see [Restoring without the server](/docs/recipes/restore-without-server/).

## With HTTPS

Use this instead of the plain HTTP server above. You need a DNS name that points at this machine, and ports 80 and 443 open so that Caddy can get a certificate. Caddy ends TLS for the web interface and the API. The agent port 8443 is published directly: agents connect with client certificates and the join token pins the server's certificate authority, so a proxy that ends TLS there breaks them. A proxy in front of 8443 may only pass TCP or TLS through; see [Networking](/docs/reference/networking/#grpc-layer-4-or-tls-passthrough).

```sh
export LODESTORE_DOMAIN=backup.example.com
```

Ports 8080, 8443, 80 and 443 must not be held by the server of the main path, by the folder variant or by an earlier run of this one, so remove them first:

```sh
docker rm -f lodestore lodestore-folder lodestore-https lodestore-caddy
```

Create a network for the server and Caddy. The server trusts the client address that Caddy forwards only from this network, so `LODESTORE_TRUSTED_PROXIES` is its subnet. Port 8080 of the server is not published:

```sh
docker network create --subnet 172.30.0.0/24 lodestore-net
docker run -d --name lodestore-https --network lodestore-net \
  -p 8443:8443 \
  -v lodestore-https-data:/var/lib/lodestore \
  -e LODESTORE_PUBLIC_URL="https://$LODESTORE_DOMAIN" \
  -e LODESTORE_GRPC_PUBLIC_ADDRESS="$LODESTORE_DOMAIN:8443" \
  -e LODESTORE_TRUSTED_PROXIES=172.30.0.0/24 \
  ghcr.io/lodestore/lodestore:$LODESTORE_VERSION
docker run -d --name lodestore-caddy --network lodestore-net \
  -p 80:80 -p 443:443 \
  -v lodestore-caddy-data:/data \
  -v lodestore-caddy-config:/config \
  caddy:2 caddy reverse-proxy --from "$LODESTORE_DOMAIN" --to lodestore-https:8080
```

Get the setup link and open it on `https://` with your domain:

```sh
docker logs lodestore-https 2>&1 | grep 'setup?token='
```

The command for a new host is the one **Add host** shows, with no `--insecure` flag:

```sh
curl --proto '=https' --tlsv1.2 -fsSL "https://$LODESTORE_DOMAIN/install.sh" | sudo sh -s -- --join "$JOIN_TOKEN"
```

The continuous integration job does not run this section.

## Using a local or network folder

A repository can live in a folder: a local disk, or a network share such as NFS mounted at the same path on the server and on every agent. The file system must support hard links.

:::caution
In a folder there is no separate agent key: the agent can delete and overwrite backups, and a compromised host can destroy its own. There is no Object Lock either. The wizard reports **Host can overwrite or delete** and creates the repository only after you confirm it. Prefer S3-compatible storage for data a compromised host must not be able to destroy.
:::

The repository has to be a folder that both the server and the agent can see, at the same path. The agent runs as root and creates files only their owner can read, so the server container has to run as root too. Start it with this command instead of the one above. Ports 8080 and 8443 must not be held by the server of the main path, by the HTTPS variant or by an earlier run of this one, so remove them first:

```sh
docker rm -f lodestore lodestore-folder lodestore-https lodestore-caddy
```

```sh
sudo install -d -m 0700 /srv/lodestore-repo
docker run -d --name lodestore-folder --user 0:0 \
  -p 8080:8080 -p 8443:8443 \
  -v lodestore-folder-data:/var/lib/lodestore \
  -v /srv/lodestore-repo:/srv/lodestore-repo \
  -e LODESTORE_PUBLIC_URL="http://$LODESTORE_HOST:8080" \
  -e LODESTORE_GRPC_PUBLIC_ADDRESS="$LODESTORE_HOST:8443" \
  ghcr.io/lodestore/lodestore:$LODESTORE_VERSION
```

The setup link of this server:

```sh
docker logs lodestore-folder 2>&1 | grep 'setup?token='
```

Choose **Local path** in the first step of the wizard and enter `/srv/lodestore-repo`. The continuous integration job does not run this section.

## Next steps

Schedules and retention, alerts, garbage collection and the command line are described in the guides. To give your colleagues their own accounts, see [Users and roles](/docs/guides/users/).
