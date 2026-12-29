//! Lodestore repository format v1.
#![forbid(unsafe_code)]

pub mod attest;
pub mod audit;
pub mod check;
pub mod chunker;
pub mod config;
pub mod crypto;
pub mod ct;
pub mod db;
pub mod error;
pub mod fs;
pub mod gc;
pub mod guest_config;
pub mod image;
pub mod index;
pub mod keys;
pub mod locks;
pub mod pack;
pub mod pg_chain;
pub mod pg_physical;
pub mod provenance;
pub mod reader;
pub mod repo;
pub mod restore_table;
pub mod selection;
pub mod snapshot;
pub mod source;
pub mod store;
pub mod tree;
pub mod tree_cache;
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub mod verify_diff;
pub mod verify_snapshot;
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub mod verify_snapshot_reference;
pub mod vm;
pub mod vm_binding;
pub mod vm_run;
pub mod writer;

#[allow(clippy::all, clippy::pedantic)]
pub mod pb {
    include!(concat!(env!("OUT_DIR"), "/lodestore.format.v1.rs"));
}

pub use error::{Error, Result};

pub(crate) type Fut<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = Result<T>> + 'a>>;
