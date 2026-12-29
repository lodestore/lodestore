//! The audit log: every change is recorded before it starts and after it ends,
//! in a chain where each record holds the hash of the one before it.

pub mod api;
pub mod log;
pub mod request;

pub use request::*;

/// What `log::append` takes: a record without its place in the chain, which
/// `append` fills in. An `at` of 0 means now.
pub type Entry = lodestore_format::audit::Record;
