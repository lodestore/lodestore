//! Primitives for working with the database servers of this host: where a
//! password may come from, how clients are started, which client is used and
//! how a name reaches SQL or a connection string.

#![allow(dead_code)]

pub(crate) mod clients;
pub(crate) mod credentials;
pub(crate) mod mysql;
pub(crate) mod pg;
pub(crate) mod process;
pub(crate) mod quote;

#[cfg(test)]
pub(crate) mod testing {
    use std::io;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex, PoisonError};

    use super::credentials::FilePolicy;

    pub(crate) fn euid() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    pub(crate) fn tempdir() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        (tmp, root)
    }

    pub(crate) fn policy(root: &Path) -> FilePolicy {
        FilePolicy {
            owner: euid(),
            trust_from: root.to_path_buf(),
        }
    }

    pub(crate) fn file(dir: &Path, name: &str, content: &str, mode: u32) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, content).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    pub(crate) fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        file(dir, name, &format!("#!/bin/sh\n{body}\n"), 0o755)
    }

    #[derive(Clone, Default)]
    pub(crate) struct LogBuf(Arc<Mutex<Vec<u8>>>);

    impl io::Write for LogBuf {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let mut inner = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            inner.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl LogBuf {
        pub(crate) fn capture(&self) -> tracing::subscriber::DefaultGuard {
            let buf = self.clone();
            tracing::subscriber::set_default(
                tracing_subscriber::fmt()
                    .with_writer(move || buf.clone())
                    .with_ansi(false)
                    .finish(),
            )
        }

        pub(crate) fn text(&self) -> String {
            let inner = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            String::from_utf8_lossy(&inner).into_owned()
        }
    }
}
