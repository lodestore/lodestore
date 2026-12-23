//! Which database client binaries the agent starts. They come from fixed
//! system directories only, owned by root and writable by nobody else; a
//! path from the config, a job or the server is never used.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::process::{Spec, run_buffered};

const VERSION_TIMEOUT: Duration = Duration::from_secs(10);
const PG_TOOLS: [&str; 4] = ["pg_dump", "pg_dumpall", "pg_restore", "psql"];
const MARIADB_CLIENTS: &str = "MariaDB";

#[derive(Debug, Clone)]
pub struct ClientRoots {
    pub root: PathBuf,
    pub owner: u32,
}

impl ClientRoots {
    pub fn system() -> ClientRoots {
        ClientRoots {
            root: PathBuf::from("/"),
            owner: 0,
        }
    }

    fn at(&self, relative: &str) -> PathBuf {
        self.root.join(relative)
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum ClientError {
    #[error("no database client of a suitable kind is installed on this host")]
    Missing,
    #[error("the newest database client installed here ({found}) is older than the server")]
    TooOld { found: String },
    #[error("{0}")]
    NoServer(String),
}

impl ClientError {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            ClientError::Missing => "db_client_missing",
            ClientError::TooOld { .. } => "db_client_too_old",
            ClientError::NoServer(_) => "pitr_no_server_binaries",
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct PgClients {
    pub dir: PathBuf,
    pub major: u32,
    pub version: String,
}

impl PgClients {
    pub(crate) fn pg_dump(&self) -> PathBuf {
        self.dir.join("pg_dump")
    }

    pub(crate) fn pg_dumpall(&self) -> PathBuf {
        self.dir.join("pg_dumpall")
    }

    pub(crate) fn pg_restore(&self) -> PathBuf {
        self.dir.join("pg_restore")
    }

    pub(crate) fn psql(&self) -> PathBuf {
        self.dir.join("psql")
    }
}

/// The server programs a restored cluster is run with.
#[derive(Debug, Clone)]
pub(crate) struct PgServerBin {
    pub dir: PathBuf,
    pub major: u32,
}

#[derive(Debug, Clone)]
pub(crate) struct MyClients {
    pub dump: PathBuf,
    pub client: PathBuf,
    pub tool: &'static str,
    pub version: String,
}

fn trusted(path: &Path, owner: u32, directory: bool) -> Result<(), String> {
    let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
    if directory != meta.is_dir() || (!directory && !meta.is_file()) {
        Err("it is not what it should be".into())
    } else if meta.uid() != owner {
        Err(format!("it is owned by uid {}", meta.uid()))
    } else if meta.mode() & 0o022 != 0 {
        Err("it is writable by group or others".into())
    } else if !directory && meta.mode() & 0o111 == 0 {
        Err("it is not executable".into())
    } else {
        Ok(())
    }
}

/// The text a client prints for `--version`, run as root from a checked path.
async fn version_text(program: &Path) -> Option<String> {
    let spec = Spec {
        program: program.to_path_buf(),
        args: vec!["--version".into()],
        env: Vec::new(),
        account: None,
    };
    let ran = run_buffered(&spec, VERSION_TIMEOUT, None)
        .await
        .ok()?
        .ok()
        .ok()?;
    Some(String::from_utf8_lossy(&ran.stdout).into_owned())
}

fn leading_number(text: &str) -> Option<u32> {
    let digits = text.bytes().take_while(u8::is_ascii_digit).count();
    text[..digits].parse().ok()
}

fn numbered(dir: &Path, prefix: &str) -> Vec<(u32, PathBuf)> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let digits = name.strip_prefix(prefix)?;
            let all_digits = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
            let major = all_digits.then(|| digits.parse().ok()).flatten()?;
            Some((major, entry.path()))
        })
        .collect()
}

/// Where a PostgreSQL client may live, with the major version the directory
/// name promises (`/usr/bin` promises none).
fn pg_candidates(roots: &ClientRoots) -> Vec<(Option<u32>, PathBuf)> {
    let mut dirs: Vec<(Option<u32>, PathBuf)> = Vec::new();
    for (prefix, parent) in [
        ("", "usr/lib/postgresql"),
        ("pgsql-", "usr"),
        ("postgresql", "usr/lib"),
    ] {
        for (major, path) in numbered(&roots.at(parent), prefix) {
            dirs.push((Some(major), path.join("bin")));
        }
    }
    dirs.push((None, roots.at("usr/bin")));
    dirs
}

async fn pg_candidate(
    roots: &ClientRoots,
    major_hint: Option<u32>,
    dir: PathBuf,
) -> Option<PgClients> {
    if !dir.is_dir() {
        return None;
    }
    if PG_TOOLS.iter().any(|tool| !dir.join(tool).exists()) {
        return None;
    }
    let untrusted = std::iter::once(&dir)
        .map(|d| (d.clone(), trusted(d, roots.owner, true)))
        .chain(
            PG_TOOLS
                .iter()
                .map(|tool| dir.join(tool))
                .map(|p| (p.clone(), trusted(&p, roots.owner, false))),
        )
        .find_map(|(path, verdict)| verdict.err().map(|why| (path, why)));
    if let Some((path, why)) = untrusted {
        tracing::warn!(path = %path.display(), "ignoring the PostgreSQL clients here: {why}");
        return None;
    }
    let text = version_text(&dir.join("pg_dump")).await?;
    let version = text
        .split_once("(PostgreSQL) ")?
        .1
        .split_whitespace()
        .next()?
        .to_string();
    let major = leading_number(&version)?;
    if major_hint.is_some_and(|hint| hint != major) {
        tracing::warn!(dir = %dir.display(), %version, "ignoring the PostgreSQL clients here: the version does not match the directory");
        return None;
    }
    Some(PgClients {
        dir,
        major,
        version,
    })
}

/// The client of the server's own major version if installed, else the
/// newest one that is not older than the server and the job's requirement.
pub(crate) async fn pg_clients(
    roots: &ClientRoots,
    server_major: u32,
    at_least: u32,
) -> Result<PgClients, ClientError> {
    let mut found = Vec::new();
    for (hint, dir) in pg_candidates(roots) {
        if let Some(clients) = pg_candidate(roots, hint, dir).await {
            found.push(clients);
        }
    }
    found.sort_by_key(|c| std::cmp::Reverse(c.major));
    let needed = server_major.max(at_least);
    let exact = (server_major >= at_least)
        .then(|| found.iter().find(|c| c.major == server_major))
        .flatten();
    if let Some(clients) = exact.or_else(|| found.iter().find(|c| c.major >= needed)) {
        return Ok(clients.clone());
    }
    match found.first() {
        Some(newest) => Err(ClientError::TooOld {
            found: newest.version.clone(),
        }),
        None => Err(ClientError::Missing),
    }
}

/// The server programs of exactly `major`: `postgres`, `pg_controldata`,
/// `psql` and, with `needs_waldump`, `pg_waldump`.
pub(crate) async fn pg_server_bin(
    roots: &ClientRoots,
    major: u32,
    needs_waldump: bool,
) -> Result<PgServerBin, ClientError> {
    let mut tools = vec!["postgres", "pg_controldata", "psql"];
    if needs_waldump {
        tools.push("pg_waldump");
    }
    let mut found = Vec::new();
    let mut no_waldump = None;
    for (_, dir) in pg_candidates(roots) {
        if !dir.join("postgres").exists() {
            continue;
        }
        // Nothing here runs before it is known that only root can change it.
        let untrusted = trusted(&dir, roots.owner, true).err().or_else(|| {
            tools
                .iter()
                .map(|tool| dir.join(tool))
                .filter(|path| path.exists())
                .find_map(|path| trusted(&path, roots.owner, false).err())
        });
        if let Some(why) = untrusted {
            tracing::warn!(dir = %dir.display(), "ignoring the PostgreSQL programs here: {why}");
            continue;
        }
        let text = version_text(&dir.join("postgres")).await;
        let Some(version) = text
            .as_deref()
            .and_then(|t| t.split_once("(PostgreSQL) "))
            .and_then(|(_, rest)| rest.split_whitespace().next())
        else {
            continue;
        };
        found.push(format!("{version} in {}", dir.display()));
        if leading_number(version) != Some(major) {
            continue;
        }
        match tools.iter().find(|tool| !dir.join(tool).exists()) {
            None => return Ok(PgServerBin { dir, major }),
            Some(&"pg_waldump") => no_waldump = Some(dir),
            Some(_) => {}
        }
    }
    if let Some(dir) = no_waldump {
        return Err(ClientError::NoServer(format!(
            "{} has no pg_waldump, which a restore to the end of the archive needs. It is in \
             the package postgresql-contrib (from the PostgreSQL repository: \
             postgresql{major}-contrib). Other targets work without it.",
            dir.display()
        )));
    }
    let found = if found.is_empty() {
        "none".to_string()
    } else {
        found.join(", ")
    };
    Err(ClientError::NoServer(format!(
        "PostgreSQL {major} server programs owned by root were not found on this host (found: \
         {found}). Install the PostgreSQL {major} server packages."
    )))
}

/// The version a server announces as major and minor; MariaDB prefixes its
/// own with `5.5.5-` for old replication peers.
fn major_minor(version: &str) -> Option<(u32, u32)> {
    let version = version.strip_prefix("5.5.5-").unwrap_or(version);
    let mut parts = version.split('.');
    Some((
        leading_number(parts.next()?)?,
        leading_number(parts.next()?)?,
    ))
}

fn my_client_version(text: &str) -> Option<String> {
    let words: Vec<&str> = text.split_whitespace().collect();
    if let Some(version) = words
        .iter()
        .find_map(|w| w.trim_end_matches(',').strip_suffix("-MariaDB"))
    {
        return Some(version.to_string());
    }
    let at = words.iter().position(|w| *w == "Ver")?;
    words
        .get(at + 1)
        .map(|v| v.trim_end_matches(',').to_string())
}

pub(crate) async fn mysql_clients(
    roots: &ClientRoots,
    mariadb: bool,
    server_version: &str,
) -> Result<MyClients, ClientError> {
    let pairs: &[(&'static str, &str)] = if mariadb {
        &[("mariadb-dump", "mariadb"), ("mysqldump", "mysql")]
    } else {
        &[("mysqldump", "mysql")]
    };
    let dir = roots.at("usr/bin");
    let server = major_minor(server_version);
    let mut too_old = None;
    if trusted(&dir, roots.owner, true).is_err() {
        return Err(ClientError::Missing);
    }
    for (dump, client) in pairs {
        let (dump_path, client_path) = (dir.join(dump), dir.join(client));
        if !dump_path.exists() || !client_path.exists() {
            continue;
        }
        if let Some(why) = [&dump_path, &client_path]
            .iter()
            .find_map(|p| trusted(p, roots.owner, false).err().map(|why| (p, why)))
        {
            tracing::warn!(path = %why.0.display(), "ignoring this database client: {}", why.1);
            continue;
        }
        let Some(text) = version_text(&dump_path).await else {
            continue;
        };
        if text.contains(MARIADB_CLIENTS) != mariadb {
            continue;
        }
        let Some(version) = my_client_version(&text) else {
            continue;
        };
        if major_minor(&version) < server {
            too_old.get_or_insert(version);
            continue;
        }
        return Ok(MyClients {
            dump: dump_path,
            client: client_path,
            tool: dump,
            version,
        });
    }
    match too_old {
        Some(found) => Err(ClientError::TooOld { found }),
        None => Err(ClientError::Missing),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::db::testing::{euid, script, tempdir};

    fn roots(root: &Path) -> ClientRoots {
        ClientRoots {
            root: root.to_path_buf(),
            owner: euid(),
        }
    }

    fn bin_dir(root: &Path, relative: &str) -> PathBuf {
        let dir = root.join(relative);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        dir
    }

    fn pg(root: &Path, relative: &str, banner: &str) -> PathBuf {
        let dir = bin_dir(root, relative);
        script(&dir, "pg_dump", &format!("echo '{banner}'"));
        for tool in ["pg_dumpall", "pg_restore", "psql"] {
            script(&dir, tool, "exit 0");
        }
        dir
    }

    fn banner(version: &str) -> String {
        format!("pg_dump (PostgreSQL) {version} (Debian {version}-1.pgdg120+1)")
    }

    #[tokio::test]
    async fn pg_clients_prefer_the_exact_major() {
        let (_tmp, root) = tempdir();
        for major in [14, 16, 17] {
            pg(
                &root,
                &format!("usr/lib/postgresql/{major}/bin"),
                &banner(&format!("{major}.4")),
            );
        }
        let roots = roots(&root);
        let picked = pg_clients(&roots, 16, 0).await.unwrap();
        assert_eq!((picked.major, picked.version.as_str()), (16, "16.4"));
        assert_eq!(
            picked.pg_dump(),
            root.join("usr/lib/postgresql/16/bin/pg_dump")
        );
        assert_eq!(pg_clients(&roots, 15, 0).await.unwrap().major, 17);
        assert_eq!(pg_clients(&roots, 16, 17).await.unwrap().major, 17);
        assert_eq!(pg_clients(&roots, 17, 0).await.unwrap().major, 17);
        let error = pg_clients(&roots, 18, 0).await.unwrap_err();
        assert!(matches!(&error, ClientError::TooOld { found } if found == "17.4"));
        assert_eq!(error.code(), "db_client_too_old");
    }

    #[tokio::test]
    async fn pg_clients_report_old_and_missing() {
        let (_tmp, root) = tempdir();
        let roots = roots(&root);
        let error = pg_clients(&roots, 16, 0).await.unwrap_err();
        assert!(matches!(error, ClientError::Missing));
        assert_eq!(error.code(), "db_client_missing");

        pg(&root, "usr/lib/postgresql/14/bin", &banner("14.11"));
        let error = pg_clients(&roots, 16, 0).await.unwrap_err();
        assert!(matches!(&error, ClientError::TooOld { found } if found.starts_with("14")));
    }

    #[tokio::test]
    async fn pg_clients_skip_unusable_directories() {
        let (_tmp, root) = tempdir();
        let roots = roots(&root);

        let incomplete = pg(&root, "usr/lib/postgresql/17/bin", &banner("17.1"));
        std::fs::remove_file(incomplete.join("pg_restore")).unwrap();
        let writable = pg(&root, "usr/lib/postgresql/16/bin", &banner("16.1"));
        std::fs::set_permissions(
            writable.join("psql"),
            std::fs::Permissions::from_mode(0o775),
        )
        .unwrap();
        pg(&root, "usr/pgsql-15/bin", &banner("14.9"));
        let open_dir = pg(&root, "usr/lib/postgresql15/bin", &banner("15.2"));
        std::fs::set_permissions(&open_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(matches!(
            pg_clients(&roots, 15, 0).await,
            Err(ClientError::Missing)
        ));

        std::fs::set_permissions(&open_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let picked = pg_clients(&roots, 15, 0).await.unwrap();
        assert_eq!(picked.dir, open_dir);

        let stranger = ClientRoots {
            owner: euid() + 1,
            ..roots
        };
        assert!(matches!(
            pg_clients(&stranger, 15, 0).await,
            Err(ClientError::Missing)
        ));
    }

    #[tokio::test]
    async fn pg_clients_find_the_unversioned_directory() {
        let (_tmp, root) = tempdir();
        pg(&root, "usr/bin", &banner("16.4"));
        let picked = pg_clients(&roots(&root), 16, 0).await.unwrap();
        assert_eq!((picked.major, picked.dir), (16, root.join("usr/bin")));
    }

    fn server(root: &Path, relative: &str, version: &str, tools: &[&str]) -> PathBuf {
        let dir = bin_dir(root, relative);
        for tool in tools {
            let banner = format!("echo '{tool} (PostgreSQL) {version} (Debian {version}-1)'");
            script(&dir, tool, &banner);
        }
        dir
    }

    const TOOLS: [&str; 4] = ["postgres", "pg_controldata", "psql", "pg_waldump"];

    #[tokio::test]
    async fn pg_server_bin_takes_only_the_major_of_the_cluster_from_trusted_programs() {
        let (_tmp, root) = tempdir();
        let roots = roots(&root);
        let refused = |error: ClientError| {
            assert_eq!(error.code(), "pitr_no_server_binaries");
            error.to_string()
        };
        let text = refused(pg_server_bin(&roots, 16, false).await.unwrap_err());
        assert!(text.contains("none"), "{text}");

        server(&root, "usr/lib/postgresql/17/bin", "17.1", &TOOLS);
        let text = refused(pg_server_bin(&roots, 16, false).await.unwrap_err());
        assert!(text.contains("17.1") && text.contains("16"), "{text}");

        let dir = server(&root, "usr/lib/postgresql/16/bin", "16.4", &TOOLS);
        let found = pg_server_bin(&roots, 16, true).await.unwrap();
        assert_eq!((found.major, &found.dir), (16, &dir));

        let program = dir.join("pg_controldata");
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o775)).unwrap();
        refused(pg_server_bin(&roots, 16, false).await.unwrap_err());
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        let stranger = ClientRoots {
            owner: euid() + 1,
            ..roots
        };
        refused(pg_server_bin(&stranger, 16, false).await.unwrap_err());
    }

    #[tokio::test]
    async fn pg_server_bin_needs_pg_waldump_only_when_asked() {
        let (_tmp, root) = tempdir();
        let roots = roots(&root);
        server(&root, "usr/pgsql-16/bin", "16.4", &TOOLS[..3]);
        assert_eq!(pg_server_bin(&roots, 16, false).await.unwrap().major, 16);
        let error = pg_server_bin(&roots, 16, true).await.unwrap_err();
        assert_eq!(error.code(), "pitr_no_server_binaries");
        let text = error.to_string();
        for part in ["pg_waldump", "postgresql-contrib", "postgresql16-contrib"] {
            assert!(text.contains(part), "{text}");
        }
    }

    fn my(root: &Path, dump: &str, client: &str, banner: &str) {
        let dir = bin_dir(root, "usr/bin");
        script(&dir, dump, &format!("echo '{banner}'"));
        script(&dir, client, "exit 0");
    }

    #[tokio::test]
    async fn mysql_clients_match_the_server_flavour() {
        let (_tmp, root) = tempdir();
        let roots = roots(&root);
        assert!(matches!(
            mysql_clients(&roots, true, "11.4.4-MariaDB").await,
            Err(ClientError::Missing)
        ));

        my(
            &root,
            "mariadb-dump",
            "mariadb",
            "mariadb-dump from 11.4.4-MariaDB, client 10.19 for debian-linux-gnu (x86_64)",
        );
        let picked = mysql_clients(&roots, true, "5.5.5-11.4.2-MariaDB-log")
            .await
            .unwrap();
        assert_eq!(
            (picked.tool, picked.version.as_str()),
            ("mariadb-dump", "11.4.4")
        );
        assert_eq!(picked.client, root.join("usr/bin/mariadb"));
        let error = mysql_clients(&roots, true, "11.8.1-MariaDB")
            .await
            .unwrap_err();
        assert!(matches!(&error, ClientError::TooOld { found } if found == "11.4.4"));
        assert!(matches!(
            mysql_clients(&roots, false, "8.4.3").await,
            Err(ClientError::Missing)
        ));

        my(
            &root,
            "mysqldump",
            "mysql",
            "mysqldump  Ver 8.4.3 for Linux on x86_64 (MySQL Community Server - GPL)",
        );
        let picked = mysql_clients(&roots, false, "8.4.3").await.unwrap();
        assert_eq!(
            (picked.tool, picked.version.as_str()),
            ("mysqldump", "8.4.3")
        );
        assert!(matches!(
            mysql_clients(&roots, false, "9.1.0").await,
            Err(ClientError::TooOld { .. })
        ));
        assert!(matches!(
            mysql_clients(&roots, true, "11.4.4-MariaDB")
                .await
                .map(|c| c.tool),
            Ok("mariadb-dump")
        ));
    }

    #[tokio::test]
    async fn mysql_clients_accept_a_mariadb_mysqldump_only_for_mariadb() {
        let (_tmp, root) = tempdir();
        let roots = roots(&root);
        my(
            &root,
            "mysqldump",
            "mysql",
            "mysqldump  Ver 10.19 Distrib 10.11.6-MariaDB, for debian-linux-gnu (x86_64)",
        );
        let picked = mysql_clients(&roots, true, "10.11.2-MariaDB")
            .await
            .unwrap();
        assert_eq!(
            (picked.tool, picked.version.as_str()),
            ("mysqldump", "10.11.6")
        );
        assert!(matches!(
            mysql_clients(&roots, false, "8.0.30").await,
            Err(ClientError::Missing)
        ));
    }
}
