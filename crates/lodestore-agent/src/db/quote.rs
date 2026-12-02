//! The only ways a name from a job or a catalog reaches SQL or libpq.

use std::ffi::OsString;
use std::path::Path;

use data_encoding::HEXLOWER;

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct NameError(&'static str);

const PG_IDENT_MAX_BYTES: usize = 63;
const MYSQL_IDENT_MAX_CHARS: usize = 64;

fn plain(name: &str) -> Result<(), NameError> {
    if name.is_empty() {
        return Err(NameError("the name is empty"));
    }
    if name.contains('\0') {
        return Err(NameError("the name holds a NUL byte"));
    }
    Ok(())
}

pub(crate) fn pg_ident(name: &str) -> Result<String, NameError> {
    plain(name)?;
    if name.len() > PG_IDENT_MAX_BYTES {
        return Err(NameError("the name is longer than 63 bytes"));
    }
    Ok(format!("\"{}\"", name.replace('"', "\"\"")))
}

pub(crate) fn pg_text(text: &str) -> String {
    format!(
        "pg_catalog.convert_from(pg_catalog.decode('{}', 'hex'), 'UTF8')",
        HEXLOWER.encode(text.as_bytes())
    )
}

/// Only for scripts that start with `SET standard_conforming_strings = on;`:
/// then a backslash inside the literal is a backslash.
pub(crate) fn pg_literal(text: &str) -> Result<String, NameError> {
    if text.contains('\0') {
        return Err(NameError("the text holds a NUL byte"));
    }
    Ok(format!("'{}'", text.replace('\'', "''")))
}

fn conninfo_value(value: &str) -> Result<String, NameError> {
    plain(value)?;
    Ok(format!(
        "'{}'",
        value.replace('\\', "\\\\").replace('\'', "\\'")
    ))
}

pub(crate) fn pg_conninfo(
    dir: &Path,
    port: u16,
    user: &str,
    dbname: &str,
) -> Result<OsString, NameError> {
    let dir = dir
        .to_str()
        .ok_or(NameError("the socket directory is not UTF-8"))?;
    Ok(OsString::from(format!(
        "host={} port={port} user={} dbname={}",
        conninfo_value(dir)?,
        conninfo_value(user)?,
        conninfo_value(dbname)?
    )))
}

pub(crate) fn mysql_ident(name: &str) -> Result<String, NameError> {
    plain(name)?;
    if name.chars().count() > MYSQL_IDENT_MAX_CHARS {
        return Err(NameError("the name is longer than 64 characters"));
    }
    if name.ends_with(' ') {
        return Err(NameError("the name ends with a space"));
    }
    Ok(format!("`{}`", name.replace('`', "``")))
}

pub(crate) fn mysql_text(text: &str) -> String {
    format!(
        "CONVERT(X'{}' USING utf8mb4)",
        HEXLOWER.encode(text.as_bytes())
    )
}

pub(crate) fn mysql_account(user: &str, host: &str) -> Result<String, NameError> {
    Ok(format!("{}@{}", mysql_ident(user)?, mysql_ident(host)?))
}
