//! The directory of a restored cluster.

use std::fs::File;
use std::path::{Path, PathBuf};

use super::config::ControlData;
use crate::db::Refused;

/// The operating system account `postgres` runs as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
}

/// Where and as whom a copy is restored and run.
#[derive(Debug, Clone)]
pub struct Place {
    pub dir: PathBuf,
    pub port: u16,
    pub account: Account,
    pub bin: PathBuf,
}

pub struct PitrDir;

impl PitrDir {
    pub fn create(_path: &Path, _account: &Account) -> Result<PitrDir, Refused> {
        todo!()
    }

    pub fn log(&self) -> &File {
        todo!()
    }
}

pub fn finish_layout(_dir: &PitrDir, _place: &Place) -> Result<Vec<String>, Refused> {
    todo!()
}

pub async fn control_data(_place: &Place) -> Result<ControlData, Refused> {
    todo!()
}

pub fn seal(
    _dir: &PitrDir,
    _place: &Place,
    _settings: &[(String, String)],
) -> Result<(), Refused> {
    todo!()
}
