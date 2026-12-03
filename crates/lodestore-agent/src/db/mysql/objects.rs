//! The objects of a MySQL or MariaDB schema as a replacement moves them: what
//! a schema holds, the definitions the server prints for them and the scripts
//! that create them again. Definitions are bytes: an object keeps the text it
//! was created with in the character set of the session that created it.

use std::time::Duration;

use data_encoding::HEXLOWER;
use serde::{Deserialize, Serialize};

use super::restore::safe_property;
use super::{MyServer, QueryError, query, query_raw};
use crate::db::clients::MyClients;
use crate::db::quote::{mysql_ident, mysql_text};

pub(super) const MAX_OBJECTS: usize = 10_000;
pub(super) const MAX_JOURNAL_BYTES: usize = 16 << 20;
const OBJECTS_VERSION: u32 = 1;
const BATCH: usize = 20;
const MAX_SQL_MODE: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Kind {
    Trigger,
    View,
    Procedure,
    Function,
    Event,
}

impl Kind {
    fn show(self) -> &'static str {
        match self {
            Kind::Trigger => "TRIGGER",
            Kind::View => "VIEW",
            Kind::Procedure => "PROCEDURE",
            Kind::Function => "FUNCTION",
            Kind::Event => "EVENT",
        }
    }

    pub(super) fn plural(self) -> &'static str {
        match self {
            Kind::Trigger => "triggers",
            Kind::View => "views",
            Kind::Procedure => "procedures",
            Kind::Function => "functions",
            Kind::Event => "events",
        }
    }
}

/// One object with what it takes to create it again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Def {
    pub kind: Kind,
    pub schema: String,
    pub name: String,
    /// The table of a trigger.
    pub table: String,
    pub sql_mode: Option<String>,
    pub cs_client: String,
    pub coll_conn: String,
    pub db_coll: Option<String>,
    /// An event that is enabled.
    pub enabled: bool,
    pub stmt: Vec<u8>,
}

/// What one schema holds: its tables and the definitions of everything else
/// the replacement moves.
#[derive(Debug, Default)]
pub(super) struct Catalog {
    pub tables: Vec<String>,
    pub defs: Vec<Def>,
}

impl Catalog {
    pub(super) fn of(&self, kind: Kind) -> impl Iterator<Item = &Def> {
        self.defs.iter().filter(move |d| d.kind == kind)
    }
}

fn sql_mode_ok(mode: &str) -> bool {
    mode.len() <= MAX_SQL_MODE
        && mode
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b',')
}

fn utf8(field: &[u8]) -> Result<String, String> {
    String::from_utf8(field.to_vec()).map_err(|_| "a name of the schema is not UTF-8".to_string())
}

fn property(field: &[u8], what: &str) -> Result<String, String> {
    let text = utf8(field)?;
    if safe_property(&text) {
        Ok(text)
    } else {
        Err(format!(
            "the {what} of an object has characters it cannot have"
        ))
    }
}

fn definition(field: &[u8], what: &str) -> Result<Vec<u8>, String> {
    if field.starts_with(b"CREATE") {
        Ok(field.to_vec())
    } else {
        Err(format!(
            "the server did not show the definition of {what}; the account of the agent needs the right to read it"
        ))
    }
}

/// A row of `SHOW CREATE`, by the kind of the object.
pub(super) fn parse_row(
    kind: Kind,
    schema: &str,
    listed: &Listed,
    row: &[Vec<u8>],
) -> Result<Def, String> {
    let what = format!("{} {} of {schema}", kind.show().to_lowercase(), listed.name);
    let field = |i: usize| {
        row.get(i)
            .map(Vec::as_slice)
            .ok_or_else(|| format!("the server showed {what} in a form the agent does not know"))
    };
    let (mode, stmt, cs, cc, coll) = match kind {
        Kind::View => (None, 1, 2, 3, None),
        Kind::Event => (Some(1), 3, 4, 5, Some(6)),
        _ => (Some(1), 2, 3, 4, Some(5)),
    };
    let sql_mode = match mode {
        Some(i) => {
            let text = utf8(field(i)?)?;
            if !sql_mode_ok(&text) {
                return Err(format!(
                    "the sql_mode of {what} has characters it cannot have"
                ));
            }
            Some(text)
        }
        None => None,
    };
    let db_coll = match coll {
        Some(i) => Some(property(field(i)?, "collation")?),
        None => None,
    };
    Ok(Def {
        kind,
        schema: schema.to_string(),
        name: listed.name.clone(),
        table: listed.extra.clone(),
        sql_mode,
        cs_client: property(field(cs)?, "character set")?,
        coll_conn: property(field(cc)?, "collation")?,
        db_coll,
        enabled: kind == Kind::Event && listed.extra == "ENABLED",
        stmt: definition(field(stmt)?, &what)?,
    })
}

pub(super) struct Listed {
    pub name: String,
    /// The table of a trigger, the status of an event.
    pub extra: String,
}

fn failed(what: &str, e: QueryError) -> String {
    format!("{what}: {}", e.text())
}

/// What `schema` holds. Reads only; the definitions are shown as seen from
/// inside the schema, so that names of its own tables carry no schema.
pub(super) async fn read(
    server: &MyServer,
    clients: &MyClients,
    schema: &str,
    timeout: Duration,
) -> Result<Catalog, String> {
    let s = mysql_text(schema);
    let text = |column: &str| format!("CONVERT({column} USING utf8mb4)");
    let list = format!(
        "SELECT 'table', {t}, '' FROM information_schema.TABLES WHERE BINARY TABLE_SCHEMA = BINARY {s} AND TABLE_TYPE <> 'VIEW' \
         UNION ALL SELECT 'trigger', {tn}, {tt} FROM information_schema.TRIGGERS WHERE BINARY TRIGGER_SCHEMA = BINARY {s} \
         UNION ALL SELECT 'view', {t}, '' FROM information_schema.VIEWS WHERE BINARY TABLE_SCHEMA = BINARY {s} \
         UNION ALL SELECT LOWER({rt}), {rn}, '' FROM information_schema.ROUTINES WHERE BINARY ROUTINE_SCHEMA = BINARY {s} \
         UNION ALL SELECT 'event', {en}, {es} FROM information_schema.EVENTS WHERE BINARY EVENT_SCHEMA = BINARY {s};\n",
        t = text("TABLE_NAME"),
        tn = text("TRIGGER_NAME"),
        tt = text("EVENT_OBJECT_TABLE"),
        rt = text("ROUTINE_TYPE"),
        rn = text("ROUTINE_NAME"),
        en = text("EVENT_NAME"),
        es = text("STATUS"),
    );
    let rows = query(server, clients, &list, timeout)
        .await
        .map_err(|e| failed(&format!("cannot list the objects of {schema}"), e))?;
    let mut catalog = Catalog::default();
    let mut listed: Vec<(Kind, Listed)> = Vec::new();
    for row in &rows {
        let [kind, name, extra] = row.as_slice() else {
            return Err("the server listed an object in a form the agent does not know".into());
        };
        let name = utf8(name)?;
        let extra = utf8(extra)?;
        let kind = match kind.as_slice() {
            b"table" => {
                catalog.tables.push(name);
                continue;
            }
            b"trigger" => Kind::Trigger,
            b"view" => Kind::View,
            b"procedure" => Kind::Procedure,
            b"function" => Kind::Function,
            b"event" => Kind::Event,
            _ => {
                return Err("the server listed an object of a kind the agent does not know".into());
            }
        };
        listed.push((kind, Listed { name, extra }));
        if listed.len() + catalog.tables.len() > MAX_OBJECTS {
            return Err(format!(
                "{schema} has more than {MAX_OBJECTS} objects; the agent does not replace a schema that large"
            ));
        }
    }
    catalog.tables.sort();
    listed.sort_by(|a, b| (a.0, &a.1.name).cmp(&(b.0, &b.1.name)));
    let mut total = 0usize;
    for batch in listed.chunks(BATCH) {
        let mut script = format!("USE {};\n", mysql_ident(schema).map_err(|e| e.to_string())?);
        for (kind, one) in batch {
            let ident = mysql_ident(&one.name).map_err(|e| e.to_string())?;
            script.push_str(&format!("SHOW CREATE {} {ident};\n", kind.show()));
        }
        let rows = query_raw(
            server,
            clients,
            script.as_bytes(),
            &["--default-character-set=binary"],
            timeout,
        )
        .await
        .map_err(|e| {
            failed(
                &format!("cannot read the definitions of the objects of {schema}"),
                e,
            )
        })?;
        if rows.len() != batch.len() {
            return Err(format!(
                "the server showed {} definitions for {} objects of {schema}",
                rows.len(),
                batch.len()
            ));
        }
        for ((kind, one), row) in batch.iter().zip(&rows) {
            let def = parse_row(*kind, schema, one, row)?;
            total += def.stmt.len();
            if total > MAX_JOURNAL_BYTES {
                return Err(format!(
                    "the definitions of the objects of {schema} are larger than the journal of a replacement may be"
                ));
            }
            catalog.defs.push(def);
        }
    }
    Ok(catalog)
}

/// The end of the backtick-quoted name at the start of `text`.
fn quoted_end(text: &[u8]) -> Option<usize> {
    text.first().filter(|&&b| b == b'`')?;
    let mut at = 1;
    while let Some(&b) = text.get(at) {
        at += 1;
        if b == b'`' {
            if text.get(at) != Some(&b'`') {
                return Some(at);
            }
            at += 1;
        }
    }
    None
}

/// `DEFINER = \`user\`@\`host\` ` for a definition that starts with the
/// definer, taken from the text the server printed and nothing else; empty if
/// the definer is not in that form.
pub(super) fn definer_clause(stmt: &[u8]) -> String {
    let Some(rest) = stmt.strip_prefix(b"CREATE DEFINER=") else {
        return String::new();
    };
    let found = quoted_end(rest).and_then(|user| {
        rest.get(user).filter(|&&b| b == b'@')?;
        let host = quoted_end(&rest[user + 1..])?;
        std::str::from_utf8(&rest[..user + 1 + host]).ok()
    });
    found.map_or_else(String::new, |definer| format!("DEFINER = {definer} "))
}

/// A delimiter that is not in the text, and the text ends on a line of its own
/// before it.
fn delimiter(stmt: &[u8]) -> Vec<u8> {
    let mut delimiter = b"$$".to_vec();
    while stmt
        .windows(delimiter.len())
        .any(|w| w == delimiter.as_slice())
    {
        delimiter.push(b'$');
    }
    delimiter
}

/// The script that creates `defs` in `schema`, in one session, each under
/// the settings it was created with. `final_coll` is the default collation
/// the schema keeps at the end: an object takes the default of the schema it
/// is created in, so the schema is switched to the one of the object first.
pub(super) fn recreate(schema: &str, final_coll: &str, defs: &[&Def]) -> Result<Vec<u8>, String> {
    build(schema, Some(final_coll), defs)
}

/// `recreate` for a schema whose tables are locked, where MySQL refuses
/// `ALTER DATABASE`: the schema already has the one default collation that
/// all of `defs` were created under, and keeps it.
pub(super) fn recreate_locked(schema: &str, defs: &[&Def]) -> Result<Vec<u8>, String> {
    build(schema, None, defs)
}

fn build(schema: &str, switch_to: Option<&str>, defs: &[&Def]) -> Result<Vec<u8>, String> {
    let final_coll = switch_to.unwrap_or_default();
    let ident = mysql_ident(schema).map_err(|e| e.to_string())?;
    let mut out = format!("SET @lodestore_mode = @@SESSION.sql_mode;\nUSE {ident};\n").into_bytes();
    let mut current = final_coll.to_string();
    for def in defs {
        if let Some(coll) = def
            .db_coll
            .as_ref()
            .filter(|c| switch_to.is_some() && **c != current)
        {
            out.extend_from_slice(format!("ALTER DATABASE {ident} COLLATE {coll};\n").as_bytes());
            current.clone_from(coll);
        }
        if let Some(mode) = &def.sql_mode {
            out.extend_from_slice(
                format!("SET SESSION sql_mode = {};\n", mysql_text(mode)).as_bytes(),
            );
        }
        out.extend_from_slice(
            format!(
                "SET SESSION character_set_client = {}, collation_connection = {};\n",
                mysql_text(&def.cs_client),
                mysql_text(&def.coll_conn)
            )
            .as_bytes(),
        );
        let end = delimiter(&def.stmt);
        out.extend_from_slice(b"DELIMITER ");
        out.extend_from_slice(&end);
        out.push(b'\n');
        out.extend_from_slice(&def.stmt);
        out.push(b'\n');
        out.extend_from_slice(&end);
        out.extend_from_slice(
            b"\nDELIMITER ;\nSET NAMES utf8mb4;\nSET SESSION sql_mode = @lodestore_mode;\n",
        );
    }
    if switch_to.is_some() && current != final_coll {
        out.extend_from_slice(format!("ALTER DATABASE {ident} COLLATE {final_coll};\n").as_bytes());
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Side {
    Live,
    Temp,
}

/// A trigger as the repair reads it from the file next to the journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct TriggerEntry {
    pub side: Side,
    pub schema: String,
    pub table: String,
    pub name: String,
    /// Hex: the text is in the character set the trigger was created in.
    pub definition: String,
    pub sql_mode: String,
    pub character_set_client: String,
    pub collation_connection: String,
    pub database_collation: String,
}

impl TriggerEntry {
    fn new(side: Side, def: &Def) -> TriggerEntry {
        TriggerEntry {
            side,
            schema: def.schema.clone(),
            table: def.table.clone(),
            name: def.name.clone(),
            definition: HEXLOWER.encode(&def.stmt),
            sql_mode: def.sql_mode.clone().unwrap_or_default(),
            character_set_client: def.cs_client.clone(),
            collation_connection: def.coll_conn.clone(),
            database_collation: def.db_coll.clone().unwrap_or_default(),
        }
    }

    pub(super) fn def(&self, schema: &str) -> Result<Def, String> {
        let stmt = HEXLOWER
            .decode(self.definition.as_bytes())
            .map_err(|_| format!("the definition of trigger {} is not readable", self.name))?;
        let ok = sql_mode_ok(&self.sql_mode)
            && safe_property(&self.character_set_client)
            && safe_property(&self.collation_connection)
            && (self.database_collation.is_empty() || safe_property(&self.database_collation))
            && stmt.starts_with(b"CREATE");
        if !ok {
            return Err(format!("the entry of trigger {} is not valid", self.name));
        }
        Ok(Def {
            kind: Kind::Trigger,
            schema: schema.to_string(),
            name: self.name.clone(),
            table: self.table.clone(),
            sql_mode: Some(self.sql_mode.clone()),
            cs_client: self.character_set_client.clone(),
            coll_conn: self.collation_connection.clone(),
            db_coll: (!self.database_collation.is_empty()).then(|| self.database_collation.clone()),
            enabled: false,
            stmt,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct TableLists {
    pub live: Vec<String>,
    pub temp: Vec<String>,
}

/// The file next to the journal that the repair reads: the tables of both
/// schemas before the move and every trigger with the schema and table it had.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Objects {
    pub v: u32,
    pub db: String,
    pub temp: String,
    pub before: String,
    pub tables: TableLists,
    pub triggers: Vec<TriggerEntry>,
    /// The default character set and collation of the live schema before the
    /// replacement changed them.
    #[serde(default)]
    pub live_charset: Option<String>,
    #[serde(default)]
    pub live_collation: Option<String>,
}

impl Objects {
    pub(super) fn new(
        (db, temp, before): (&str, &str, &str),
        live: &Catalog,
        restored: &Catalog,
    ) -> Objects {
        let side = |side, catalog: &Catalog| {
            catalog
                .of(Kind::Trigger)
                .map(|def| TriggerEntry::new(side, def))
                .collect::<Vec<_>>()
        };
        let mut triggers = side(Side::Live, live);
        triggers.extend(side(Side::Temp, restored));
        Objects {
            v: OBJECTS_VERSION,
            db: db.to_string(),
            temp: temp.to_string(),
            before: before.to_string(),
            tables: TableLists {
                live: live.tables.clone(),
                temp: restored.tables.clone(),
            },
            triggers,
            live_charset: None,
            live_collation: None,
        }
    }

    pub(super) fn with_live_default(mut self, charset: &str, collation: &str) -> Objects {
        self.live_charset = Some(charset.to_string());
        self.live_collation = Some(collation.to_string());
        self
    }

    /// The default of the live schema, if the file says it and it is a name
    /// the agent accepts.
    pub(super) fn live_default(&self) -> Option<(&str, &str)> {
        let (charset, collation) = (
            self.live_charset.as_deref()?,
            self.live_collation.as_deref()?,
        );
        (safe_property(charset) && safe_property(collation)).then_some((charset, collation))
    }

    pub(super) fn to_bytes(&self) -> Result<Vec<u8>, String> {
        serde_json::to_vec(self).map_err(|e| e.to_string())
    }

    pub(super) fn from_bytes(bytes: &[u8]) -> Result<Objects, String> {
        let objects: Objects = serde_json::from_slice(bytes)
            .map_err(|_| "the object list of the replacement is not readable".to_string())?;
        if objects.v != OBJECTS_VERSION {
            return Err("the object list of the replacement is of another version".into());
        }
        Ok(objects)
    }

    /// Where the triggers of each side are while their tables are in the
    /// schemas of the start (`moved` false) or of the end.
    pub(super) fn schema_of(&self, side: Side, moved: bool) -> &str {
        match (side, moved) {
            (Side::Live, false) => &self.db,
            (Side::Live, true) => &self.before,
            (Side::Temp, false) => &self.temp,
            (Side::Temp, true) => &self.db,
        }
    }
}

/// The one default collation the triggers of `catalog` were created under,
/// if it has any. MySQL cannot change the default of a schema while its
/// tables are locked, so triggers that need two cannot be created back.
pub(super) fn trigger_collation<'a>(
    catalog: &'a Catalog,
    what: &str,
    db: &str,
) -> Result<Option<&'a str>, String> {
    let mut by: std::collections::BTreeMap<&str, Vec<&str>> = std::collections::BTreeMap::new();
    for def in catalog.of(Kind::Trigger) {
        if let Some(coll) = def.db_coll.as_deref() {
            by.entry(coll).or_default().push(&def.name);
        }
    }
    if by.len() > 1 {
        let groups: Vec<String> = by
            .iter()
            .map(|(coll, names)| {
                let names: Vec<String> = names.iter().map(|n| format!("`{n}`")).collect();
                format!("{coll}: {}", names.join(", "))
            })
            .collect();
        return Err(format!(
            "The triggers of {what} were created under different default collations ({}). MySQL cannot change the default of a schema while its tables are locked for the replacement. Recreate the triggers under one collation, or restore into a new schema. {db} is not touched.",
            groups.join("; ")
        ));
    }
    Ok(by.keys().next().copied())
}

/// `DROP TRIGGER` for every trigger of the catalogs.
pub(super) fn drop_triggers(catalogs: &[&Catalog]) -> Result<String, String> {
    let mut sql = String::new();
    for def in catalogs.iter().flat_map(|c| c.of(Kind::Trigger)) {
        sql.push_str(&format!(
            "DROP TRIGGER {}.{};\n",
            mysql_ident(&def.schema).map_err(|e| e.to_string())?,
            mysql_ident(&def.name).map_err(|e| e.to_string())?
        ));
    }
    Ok(sql)
}

fn section(out: &mut Vec<u8>, title: &str) {
    out.extend_from_slice(format!("\n-- {title}\n").as_bytes());
}

/// The journal for a person who has to finish a replacement by hand: what
/// each step does, in the order of the steps, with the definitions the steps
/// create. Everything that is not a comment is meant to be run by someone who
/// has looked at what is already on the server.
pub(super) fn journal(
    job_id: &str,
    names: (&str, &str, &str),
    finals: (&str, &str),
    live: &Catalog,
    restored: &Catalog,
) -> Result<Vec<u8>, String> {
    let (db, temp, before) = names;
    let q = |name: &str| mysql_ident(name).map_err(|e| e.to_string());
    let (qdb, qtemp, qbefore) = (q(db)?, q(temp)?, q(before)?);
    let mut out = format!(
        "-- Replacement of {qdb} (job {job_id}). Written before the first change.\n\
         -- {qtemp} holds the restored schema, {qbefore} receives the schema that was live.\n\
         -- Run a part with: mysql --binary-mode < part.sql, only after looking at what is on the server.\n\
         -- Step 7: CREATE DATABASE {qbefore}.\n\
         -- Step 8, in one session: DROP every trigger of both schemas, then\n"
    )
    .into_bytes();
    let mut renames = Vec::new();
    for table in &live.tables {
        renames.push(format!("{qdb}.{} TO {qbefore}.{}", q(table)?, q(table)?));
    }
    for table in &restored.tables {
        renames.push(format!("{qtemp}.{} TO {qdb}.{}", q(table)?, q(table)?));
    }
    if !renames.is_empty() {
        out.extend_from_slice(format!("--   RENAME TABLE {};\n", renames.join(", ")).as_bytes());
    }
    out.extend_from_slice(b"-- then create the triggers again, each on its table, as below.\n");
    // (what it was, where it is created, where it was, the collation the schema keeps)
    let groups = [
        ("live", live, before, db, finals.0),
        ("restored", restored, db, temp, finals.1),
    ];
    for kind in [Kind::Trigger, Kind::View, Kind::Procedure, Kind::Function] {
        let step = if kind == Kind::Trigger {
            "Step 8"
        } else if kind == Kind::View {
            "Step 9"
        } else {
            "Step 10"
        };
        for (label, catalog, to, from, final_coll) in groups {
            let defs: Vec<&Def> = catalog.of(kind).collect();
            if defs.is_empty() {
                continue;
            }
            let moved = if kind == Kind::Trigger {
                String::new()
            } else {
                format!(" Then drop them from {}.", q(from)?)
            };
            section(
                &mut out,
                &format!(
                    "{step}: the {} of the {label} schema, created in {}.{moved}",
                    kind.plural(),
                    q(to)?
                ),
            );
            out.extend_from_slice(&recreate(to, final_coll, &defs)?);
        }
    }
    section(
        &mut out,
        "Step 11: events move with ALTER EVENT ... RENAME TO; a lost one can be created from its definition.",
    );
    for (catalog, to, from, enabled) in [(live, before, db, false), (restored, db, temp, true)] {
        for def in catalog.of(Kind::Event) {
            let name = q(&def.name)?;
            let after = if enabled && def.enabled {
                "ENABLE"
            } else {
                "DISABLE"
            };
            out.extend_from_slice(
                format!(
                    "-- ALTER EVENT {}.{name} RENAME TO {}.{name}; ALTER EVENT {}.{name} {after};\n",
                    q(from)?,
                    q(to)?,
                    q(to)?
                )
                .as_bytes(),
            );
            for line in def.stmt.split(|&b| b == b'\n') {
                out.extend_from_slice(b"--   ");
                out.extend_from_slice(line);
                out.push(b'\n');
            }
        }
    }
    section(
        &mut out,
        "Step 12: DROP DATABASE of the schema that held the restored objects once it is empty.",
    );
    out.extend_from_slice(format!("-- DROP DATABASE {qtemp};\n").as_bytes());
    if out.len() > MAX_JOURNAL_BYTES {
        return Err("the journal of the replacement would be larger than it may be".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn def(kind: Kind, schema: &str, name: &str, stmt: &[u8]) -> Def {
        Def {
            kind,
            schema: schema.into(),
            name: name.into(),
            table: "t".into(),
            sql_mode: Some("STRICT_TRANS_TABLES,NO_ENGINE_SUBSTITUTION".into()),
            cs_client: "latin1".into(),
            coll_conn: "latin1_swedish_ci".into(),
            db_coll: Some("utf8mb4_general_ci".into()),
            enabled: false,
            stmt: stmt.to_vec(),
        }
    }

    #[test]
    fn the_delimiter_is_never_in_the_text_and_never_touches_its_end() {
        for stmt in [
            &b"CREATE PROCEDURE p() SELECT 1"[..],
            b"x$$y",
            b"x$$$$",
            b"end$",
        ] {
            let end = delimiter(stmt);
            assert!(!stmt.windows(end.len()).any(|w| w == end.as_slice()));
            let def = def(Kind::Procedure, "s", "p", stmt);
            let script = recreate("s", "utf8mb4_general_ci", &[&def]).unwrap();
            let text = script.windows(stmt.len() + 1 + end.len());
            assert!(
                text.into_iter().any(|w| {
                    w.starts_with(stmt) && w[stmt.len()] == b'\n' && w.ends_with(&end)
                }),
                "{}",
                String::from_utf8_lossy(&script)
            );
        }
    }

    #[test]
    fn a_script_sets_each_object_up_as_it_was_and_puts_the_schema_back() {
        let mut one = def(
            Kind::Trigger,
            "shop",
            "t_ai",
            "CREATE TRIGGER t_ai é".as_bytes(),
        );
        one.stmt[20] = 0xe9;
        let script = recreate("shop", "latin1_swedish_ci", &[&one]).unwrap();
        let text = String::from_utf8_lossy(&script).into_owned();
        let at = |needle: &str| {
            text.find(needle)
                .unwrap_or_else(|| panic!("{needle} in {text}"))
        };
        assert!(at("USE `shop`") < at("ALTER DATABASE `shop` COLLATE utf8mb4_general_ci"));
        assert!(
            at("ALTER DATABASE `shop` COLLATE utf8mb4_general_ci") < at("SET SESSION sql_mode")
        );
        assert!(at("SET SESSION character_set_client") < at("DELIMITER $$"));
        assert!(
            at("SET NAMES utf8mb4")
                < text
                    .rfind("ALTER DATABASE `shop` COLLATE latin1_swedish_ci")
                    .unwrap()
        );
        assert!(script.contains(&0xe9));
        assert!(
            !text.contains("STRICT_TRANS_TABLES"),
            "the mode goes in as hex"
        );
    }

    #[test]
    fn the_definer_is_taken_whole_or_not_at_all() {
        let clause = |stmt: &str| definer_clause(stmt.as_bytes());
        assert_eq!(
            clause("CREATE DEFINER=`root`@`localhost` EVENT `e` ON SCHEDULE"),
            "DEFINER = `root`@`localhost` "
        );
        assert_eq!(
            clause("CREATE DEFINER=`a``b`@`h@st; DROP` EVENT `e`"),
            "DEFINER = `a``b`@`h@st; DROP` "
        );
        for odd in [
            "CREATE EVENT `e`",
            "CREATE DEFINER=`root` EVENT `e`",
            "CREATE DEFINER=root@localhost EVENT `e`",
            "CREATE DEFINER=`root`@`unclosed",
            "CREATE DEFINER=`root`@localhost EVENT",
        ] {
            assert_eq!(clause(odd), "", "{odd}");
        }
    }

    #[test]
    fn a_schema_name_cannot_leave_its_quotes() {
        let one = def(
            Kind::View,
            "we`ird; DROP DATABASE x",
            "v",
            b"CREATE VIEW v AS SELECT 1",
        );
        let script = recreate(&one.schema, "utf8mb4_general_ci", &[&one]).unwrap();
        assert!(
            String::from_utf8_lossy(&script).contains("USE `we``ird; DROP DATABASE x`;"),
            "{}",
            String::from_utf8_lossy(&script)
        );
    }

    #[test]
    fn the_object_list_keeps_the_bytes_of_a_definition() {
        let mut trigger = def(
            Kind::Trigger,
            "shop",
            "t_ai",
            b"CREATE TRIGGER t_ai \xe9\xff",
        );
        trigger.db_coll = None;
        let live = Catalog {
            tables: vec!["a".into(), "b".into()],
            defs: vec![trigger.clone()],
        };
        let restored = Catalog {
            tables: vec!["c".into()],
            defs: Vec::new(),
        };
        let objects = Objects::new(("shop", "shop_tmp", "shop_before"), &live, &restored);
        let back = Objects::from_bytes(&objects.to_bytes().unwrap()).unwrap();
        assert_eq!(back, objects);
        let entry = &back.triggers[0];
        assert_eq!(entry.side, Side::Live);
        let again = entry.def("shop_before").unwrap();
        assert_eq!(again.stmt, trigger.stmt);
        assert_eq!(again.schema, "shop_before");
        assert_eq!(back.schema_of(Side::Live, true), "shop_before");
        assert_eq!(back.schema_of(Side::Temp, false), "shop_tmp");
        assert!(Objects::from_bytes(b"{").is_err());
    }

    #[test]
    fn an_entry_that_is_not_what_the_agent_wrote_is_refused() {
        let mut entry = TriggerEntry::new(
            Side::Live,
            &def(Kind::Trigger, "s", "t", b"CREATE TRIGGER t"),
        );
        assert!(entry.def("s").is_ok());
        entry.character_set_client = "x'; DROP DATABASE s; --".into();
        assert!(entry.def("s").is_err());
        let mut entry = TriggerEntry::new(
            Side::Live,
            &def(Kind::Trigger, "s", "t", b"DROP DATABASE s"),
        );
        assert!(entry.def("s").is_err());
        entry.definition = "zz".into();
        assert!(entry.def("s").is_err());
    }

    #[test]
    fn rows_of_show_create_are_read_by_kind_and_a_hidden_definition_is_refused() {
        let listed = Listed {
            name: "e".into(),
            extra: "ENABLED".into(),
        };
        let row: Vec<Vec<u8>> = [
            "e",
            "STRICT_TRANS_TABLES",
            "SYSTEM",
            "CREATE EVENT e ON SCHEDULE EVERY 1 SECOND DO SELECT 1",
            "utf8mb4",
            "utf8mb4_general_ci",
            "latin1_swedish_ci",
        ]
        .iter()
        .map(|f| f.as_bytes().to_vec())
        .collect();
        let event = parse_row(Kind::Event, "shop", &listed, &row).unwrap();
        assert!(event.enabled);
        assert_eq!(event.db_coll.as_deref(), Some("latin1_swedish_ci"));
        let mut hidden = row.clone();
        hidden[3] = b"NULL".to_vec();
        let why = parse_row(Kind::Event, "shop", &listed, &hidden).unwrap_err();
        assert!(why.contains("right to read"), "{why}");
        let short = &row[..3];
        assert!(parse_row(Kind::Event, "shop", &listed, short).is_err());
        let mut odd = row.clone();
        odd[1] = b"A'; DROP".to_vec();
        assert!(parse_row(Kind::Event, "shop", &listed, &odd).is_err());
    }

    #[test]
    fn the_journal_names_every_step_and_every_object() {
        let trigger = def(
            Kind::Trigger,
            "shop",
            "t_ai",
            b"CREATE TRIGGER t_ai AFTER INSERT ON t FOR EACH ROW SET @a = 1",
        );
        let view = def(Kind::View, "tmp", "v", b"CREATE VIEW v AS SELECT 1");
        let event = def(
            Kind::Event,
            "shop",
            "e",
            b"CREATE EVENT e ON SCHEDULE EVERY 1 DAY DO SELECT 1",
        );
        let live = Catalog {
            tables: vec!["t".into()],
            defs: vec![trigger, event],
        };
        let restored = Catalog {
            tables: vec!["t".into()],
            defs: vec![view],
        };
        let text = String::from_utf8(
            journal(
                "job-1",
                ("shop", "tmp", "bef"),
                ("c1", "c2"),
                &live,
                &restored,
            )
            .unwrap(),
        )
        .unwrap();
        for needle in [
            "RENAME TABLE `shop`.`t` TO `bef`.`t`, `tmp`.`t` TO `shop`.`t`",
            "CREATE TRIGGER t_ai",
            "CREATE VIEW v AS SELECT 1",
            "ALTER EVENT `shop`.`e` RENAME TO `bef`.`e`",
            "DROP DATABASE `tmp`",
            "Step 12",
        ] {
            assert!(text.contains(needle), "{needle} in {text}");
        }
    }
}
