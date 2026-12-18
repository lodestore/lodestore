use anyhow::Result;
use lodestore_format::index::hex32;
use lodestore_format::provenance::{ProvenanceSet, Signer};
use lodestore_format::snapshot::SnapshotEntry;
use lodestore_format::source::{self, Meta, SourceType};
use serde::Serialize;

use crate::cli::{SecretArgs, UsageError};
use crate::open::open_for_read;
use crate::output::{JsonPath, Output, StatsJson, hex, rfc3339, utc, warn_skipped};

#[derive(Serialize)]
struct SnapshotJson<'a> {
    id: String,
    short_id: String,
    time: String,
    hostname: JsonPath<'a>,
    paths: Vec<JsonPath<'a>>,
    tags: &'a [String],
    incomplete: bool,
    parent: Option<String>,
    stats: StatsJson,
    verified_by: Option<&'static str>,
    source_type: &'static str,
    source_label: Option<String>,
    source_meta: Option<Meta>,
}

#[derive(Serialize)]
struct SnapshotsJson<'a> {
    snapshots: Vec<SnapshotJson<'a>>,
}

/// What the signed record and the snapshot itself say about a source that is not files: the
/// snapshot's own properties (a database's encoding, collation, locale and dump tool) as the agent
/// wrote them, under what the signed record says; `None` for a snapshot with no signed source.
fn source_meta(provenance: &ProvenanceSet, entry: &SnapshotEntry) -> Option<Meta> {
    let key = provenance.source_of(&entry.id);
    if key.is_files() {
        return None;
    }
    let (_, signed) = source::decode(provenance.get(&entry.id)?.source.as_ref()).ok()?;
    let mut meta = match source::decode(entry.snapshot.source.as_ref()) {
        Ok((claimed, meta)) if claimed == key => meta,
        _ => Meta::new(),
    };
    meta.extend(signed);
    Some(meta)
}

pub async fn run(
    url: &str,
    args: &SecretArgs,
    out: Output,
    source_type: Option<&str>,
) -> Result<()> {
    let wanted = source_type
        .map(|t| {
            SourceType::parse(t).map_err(|_| {
                UsageError(format!(
                    "unknown source type {t:?}; use files, proxmox-vm, proxmox-ct, postgres, postgres-cluster, postgres-wal, mysql or image"
                ))
            })
        })
        .transpose()?;
    let reader = open_for_read(url, args).await?;
    let list = reader.list_snapshots().await?;
    warn_skipped(&list.skipped);
    let provenance = reader.provenance().await?;
    let entries: Vec<_> = list
        .entries
        .into_iter()
        .filter(|e| wanted.is_none_or(|t| provenance.source_of(&e.id).kind() == t))
        .collect();
    let strict = provenance.attested_any();
    let verified_by = |id: &[u8; 32]| match provenance.signer(id) {
        Some(Signer::Server) => Some("server"),
        Some(Signer::Owner) => Some("owner"),
        None => None,
    };
    if out.json {
        let snapshots = entries
            .iter()
            .map(|e| {
                let snap = &e.snapshot;
                let id = hex32(&e.id);
                SnapshotJson {
                    short_id: id[..8].to_owned(),
                    id,
                    time: rfc3339(snap.time.as_ref()),
                    hostname: JsonPath(&snap.hostname),
                    paths: snap.paths.iter().map(|p| JsonPath(p)).collect(),
                    tags: &snap.tags,
                    incomplete: snap.incomplete,
                    parent: Some(hex(&snap.parent)).filter(|p| !p.is_empty()),
                    stats: snap.stats.as_ref().into(),
                    verified_by: verified_by(&e.id),
                    source_type: provenance.source_of(&e.id).kind().as_str(),
                    source_label: provenance.label_of(&e.id),
                    source_meta: source_meta(&provenance, e),
                }
            })
            .collect();
        out.emit("snapshots", SnapshotsJson { snapshots });
        return Ok(());
    }
    for entry in entries {
        let snap = &entry.snapshot;
        let paths: Vec<_> = snap
            .paths
            .iter()
            .map(|p| String::from_utf8_lossy(p).into_owned())
            .collect();
        let mark = match (strict, verified_by(&entry.id)) {
            (false, _) | (true, Some("server")) => "",
            (true, Some(_)) => "  owner",
            (true, None) => "  unverified",
        };
        let key = provenance.source_of(&entry.id);
        let source = if key.is_files() {
            String::new()
        } else {
            let label = provenance
                .label_of(&entry.id)
                .map(|l| format!("  {}", l.replace(|c: char| c.is_control(), "?")))
                .unwrap_or_default();
            format!("  {key}{label}")
        };
        println!(
            "{}  {}  {}  {}{mark}{source}",
            &hex32(&entry.id)[..8],
            utc(snap.time.as_ref()),
            String::from_utf8_lossy(&snap.hostname),
            paths.join(",")
        );
    }
    Ok(())
}
