mod apply;
mod audit;
mod backup;
mod backup_agent;
mod check;
mod device;
mod dump;
mod find;
mod gc;
mod key;
mod ls;
mod policy;
mod repo;
mod restore;
mod server;
mod snapshots;

use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use anyhow::{Context, Result};
use lodestore_format::provenance::{LatestMode, LatestScope};
use lodestore_format::reader::Reader;
use lodestore_format::snapshot::SnapshotEntry;
use lodestore_format::source::SourceKey;
use lodestore_format::store::Store;

use crate::cli::{AuditCommand, Cli, Command, UsageError};
use crate::client::Client;
use crate::open::{ShardCache, resolve_repository};
use crate::output::{Output, warn_latest};
use crate::profile::load_profile;

/// Returns the process exit code of a command that did not fail: 0, 1 for a
/// restore that left entries out, or 3 for an incomplete snapshot.
/// The format library's futures are not `Send`, so commands run on the
/// calling thread.
pub fn run(cli: Cli) -> Result<u8> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("cannot start the async runtime")?;
    let Cli {
        repo,
        profile,
        json,
        mut secret,
        command,
    } = cli;
    let profile = profile.as_deref().map(load_profile).transpose()?;
    if let Some(profile) = &profile {
        secret
            .profile_password_file
            .clone_from(&profile.password_file);
        secret
            .profile_password_command
            .clone_from(&profile.password_command);
    }
    let out = Output { json };
    let command = match command {
        Command::Server { args, command } => {
            return rt.block_on(server::run(args.server, profile.as_ref(), out, command));
        }
        Command::Apply(args) => {
            return rt.block_on(apply::run(args, profile.as_ref(), out));
        }
        Command::Policy { command } => return policy::run(out, command),
        Command::Gc { server, args } => {
            let client = Client::resolve(server.server, profile.as_ref())?;
            return rt.block_on(gc::run(&client, out, args));
        }
        other => other,
    };
    if let Command::Backup { flags, .. } = &command
        && flags.stdin
    {
        let repo_configured = repo.is_some()
            || std::env::var_os("LODE_REPOSITORY").is_some_and(|v| !v.is_empty())
            || profile.as_ref().is_some_and(|p| p.repository.is_some());
        let default_socket_exists = Path::new(backup_agent::DEFAULT_SOCKET).exists();
        if use_agent(
            flags.agent,
            flags.agent_socket.is_some(),
            repo_configured,
            default_socket_exists,
        )? {
            return backup_agent::run(flags, out);
        }
    }
    let url = resolve_repository(repo, profile.as_ref())?;
    rt.block_on(async {
        match command {
            Command::Repo { command } => repo::run(&url, &secret, out, command).await,
            Command::Backup { paths, flags } => {
                backup::run(&url, &secret, out, &paths, flags).await
            }
            Command::Key { command } => key::run(&url, &secret, out, command).await.map(|()| 0),
            Command::Snapshots { source_type } => {
                snapshots::run(&url, &secret, out, source_type.as_deref())
                    .await
                    .map(|()| 0)
            }
            Command::Ls {
                snapshot,
                host,
                long,
            } => ls::run(&url, &secret, out, &snapshot, host.as_deref(), long)
                .await
                .map(|()| 0),
            Command::Check(args) => check::run(&url, &secret, out, args).await,
            Command::Audit {
                command: AuditCommand::Verify { file },
            } => audit::verify(&url, &secret, out, &file).await,
            Command::Dump {
                snapshot,
                host,
                path,
            } => dump::run(&url, &secret, &snapshot, host.as_deref(), &path)
                .await
                .map(|()| 0),
            Command::Restore {
                snapshot,
                host,
                target,
                to_device,
                accept_unverified,
                flags,
            } => {
                restore::run(
                    &url,
                    &secret,
                    out,
                    &snapshot,
                    host.as_deref(),
                    restore::Destination {
                        target: target.as_deref(),
                        to_device: to_device.as_deref(),
                        accept_unverified,
                    },
                    flags,
                )
                .await
            }
            Command::Server { .. }
            | Command::Apply(_)
            | Command::Policy { .. }
            | Command::Gc { .. } => {
                unreachable!("server commands return before this point")
            }
        }
    })
}

/// A snapshot by `latest`, `latest@<source key>`, id or unique id prefix.
/// `latest` is the newest signed files snapshot; `latest@<key>` is the newest
/// signed snapshot of that source instance, refused when its signed records
/// come from more than one host (clones share a key). `host` chooses one: a
/// host id, or a name that only one host carries. Both follow the signature
/// rules of the format library and explain their choice on stderr.
pub(crate) async fn resolve_spec(
    reader: &Reader<Store>,
    spec: &str,
    host: Option<&str>,
) -> Result<SnapshotEntry> {
    if host == Some("") {
        return Err(UsageError("--host needs a host id or name".into()).into());
    }
    let scope = if spec == "latest" && host.is_none() {
        LatestScope::Files
    } else if let Some(key) = spec.strip_prefix("latest@") {
        if key.is_empty() {
            return Err(UsageError(
                "latest@ needs a source key; plain latest is the files snapshot".into(),
            )
            .into());
        }
        let key = SourceKey::parse(key)
            .map_err(|e| UsageError(format!("latest@KEY needs a canonical source key: {e}")))?;
        match host {
            Some(host) => LatestScope::InstanceOnHost(key, host.to_owned()),
            None => LatestScope::Instance(key),
        }
    } else if host.is_some() {
        return Err(UsageError("--host only applies to latest@<source key>".into()).into());
    } else {
        return Ok(reader.resolve_snapshot(spec).await?);
    };
    let mut cache = ShardCache::load(reader.keys().repo_id());
    let pick = reader.resolve_latest_in(cache.upgraded, &scope).await?;
    if pick.mode == LatestMode::Strict && !cache.upgraded {
        cache.upgraded = true;
        if let Err(e) = cache.save() {
            eprintln!("warning: {e:#}");
        }
    }
    warn_latest(&pick.entry.id, &pick.warnings);
    Ok(pick.entry)
}

/// Whether `lode backup --stdin` hands the data to the local agent (true) or
/// writes to a repository itself (false).
pub(crate) fn use_agent(
    agent_flag: bool,
    socket_flag: bool,
    repo_configured: bool,
    default_socket_exists: bool,
) -> Result<bool, UsageError> {
    let asked = agent_flag || socket_flag;
    if asked && repo_configured {
        return Err(UsageError(
            "--agent and --agent-socket cannot be combined with a repository from -r/--repo, \
LODE_REPOSITORY or a profile"
                .into(),
        ));
    }
    Ok(asked || (!repo_configured && default_socket_exists))
}

/// Creates `path` with mode 0600 and refuses to touch an existing file. A
/// failed write removes the file again.
pub(crate) fn write_new_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    if let Err(err) = written {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(err).with_context(|| format!("cannot write {}", path.display()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::use_agent;

    #[test]
    fn use_agent_mode_selection() {
        assert!(use_agent(true, false, false, false).unwrap());
        assert!(use_agent(false, true, false, false).unwrap());
        assert!(use_agent(false, false, false, true).unwrap());
        assert!(!use_agent(false, false, false, false).unwrap());
        assert!(!use_agent(false, false, true, true).unwrap());
        assert!(use_agent(true, false, true, true).is_err());
        assert!(use_agent(false, true, true, false).is_err());
    }
}
