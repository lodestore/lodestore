//! Proxmox VE support: the socket operations the Perl backup provider uses to
//! hand a container backup or restore to the agent, and the installer of the
//! provider and the storage plugin.

pub mod install;
pub mod nbd;
pub mod qmp;
pub mod socket;

pub const STORAGE_ID: &str = "lodestore";
pub const VERIFY_STORAGE_ID: &str = "lodestore-verify";
pub const TOKEN_ENV: &str = "LODESTORE_JOB_TOKEN";
pub const ROOT_UID: u32 = 0;
pub const PROVIDER_PROTOCOL: u32 = 3;
pub const MIN_PROVIDER_PROTOCOL: u32 = 1;
pub const MIN_VM_PROVIDER_PROTOCOL: u32 = 2;
pub const MIN_VM_RESTORE_PROVIDER_PROTOCOL: u32 = 3;
