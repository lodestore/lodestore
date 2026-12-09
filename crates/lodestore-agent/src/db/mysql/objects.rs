//! The objects of a MySQL or MariaDB schema as a replacement moves them: what
//! a schema holds, the definitions the server prints for them and the scripts
//! that create them again. Definitions are bytes: an object keeps the text it
//! was created with in the character set of the session that created it.

use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

use data_encoding::HEXLOWER;
use serde::{Deserialize, Serialize};

use super::account::{HOST, is_load_account};
use super::filter::{Definer, DefinerEntry, create_digest, recreate_view_sql, session_charset_ok};
use super::restore::safe_property;
use super::trigger;
use super::{MyServer, QueryError, query, query_raw};
use crate::db::clients::MyClients;
use crate::db::quote::{mysql_account, mysql_ident, mysql_text};

pub(super) const MAX_OBJECTS: usize = 10_000;
pub(super) const MAX_JOURNAL_BYTES: usize = 16 << 20;
const OBJECTS_VERSION: u32 = 1;
const BATCH: usize = 20;
const MAX_SQL_MODE: usize = 1024;
const RECREATE_TIMEOUT: Duration = Duration::from_secs(120);
const ER_TOO_MANY_USER_CONNECTIONS: u32 = 1226;
/// How long the account of the load waits for its one session to be free.
const BUSY_WAIT: Duration = Duration::from_secs(2);
const BUSY_STEP: Duration = Duration::from_millis(100);
pub(super) const SCRIPT_OPTIONS: [&str; 2] = ["--default-character-set=utf8mb4", "--binary-mode"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Kind {
    Trigger,
    View,
    Procedure,
    Function,
    Event,
}

impl Kind {
    pub(super) fn show(self) -> &'static str {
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
    /// The place of a trigger among those of its table that fire at the same
    /// time for the same statement.
    pub order: u64,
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
        order: listed.order,
        stmt: definition(field(stmt)?, &what)?,
    })
}

#[derive(Default)]
pub(super) struct Listed {
    pub name: String,
    /// The table of a trigger, the status of an event.
    pub extra: String,
    /// The time and the statement of a trigger.
    pub timing: String,
    pub event: String,
    /// `ACTION_ORDER` of a trigger.
    pub order: u64,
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
        "SELECT 'table', {t}, '', '', '', 0 FROM information_schema.TABLES WHERE BINARY TABLE_SCHEMA = BINARY {s} AND TABLE_TYPE <> 'VIEW' \
         UNION ALL SELECT 'trigger', {tn}, {tt}, {ti}, {te}, ACTION_ORDER FROM information_schema.TRIGGERS WHERE BINARY TRIGGER_SCHEMA = BINARY {s} \
         UNION ALL SELECT 'view', {t}, '', '', '', 0 FROM information_schema.VIEWS WHERE BINARY TABLE_SCHEMA = BINARY {s} \
         UNION ALL SELECT LOWER({rt}), {rn}, '', '', '', 0 FROM information_schema.ROUTINES WHERE BINARY ROUTINE_SCHEMA = BINARY {s} \
         UNION ALL SELECT 'event', {en}, {es}, '', '', 0 FROM information_schema.EVENTS WHERE BINARY EVENT_SCHEMA = BINARY {s};\n",
        t = text("TABLE_NAME"),
        tn = text("TRIGGER_NAME"),
        tt = text("EVENT_OBJECT_TABLE"),
        ti = text("ACTION_TIMING"),
        te = text("EVENT_MANIPULATION"),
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
        let [kind, name, extra, timing, event, order] = row.as_slice() else {
            return Err("the server listed an object in a form the agent does not know".into());
        };
        let name = utf8(name)?;
        let extra = utf8(extra)?;
        let (timing, event) = (utf8(timing)?, utf8(event)?);
        let order = utf8(order)?
            .parse()
            .map_err(|_| "the server listed a trigger with an order the agent does not know")?;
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
        listed.push((
            kind,
            Listed {
                name,
                extra,
                timing,
                event,
                order,
            },
        ));
        if listed.len() + catalog.tables.len() > MAX_OBJECTS {
            return Err(format!(
                "The schema {schema} has more than {MAX_OBJECTS} objects; the agent does not replace a schema that large"
            ));
        }
    }
    catalog.tables.sort();
    // Triggers are created again in the order they fire in.
    let key = |l: &(Kind, Listed)| {
        let (kind, one) = l;
        let table = if *kind == Kind::Trigger {
            one.extra.as_str()
        } else {
            ""
        };
        (
            *kind,
            table.to_string(),
            one.timing.clone(),
            one.event.clone(),
            one.order,
            one.name.clone(),
        )
    };
    listed.sort_by_key(key);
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
            if def.kind == Kind::Trigger {
                trigger::requalify(&def.stmt, schema, schema, true)
                    .map_err(|why| format!("trigger {} of {schema}: {why}", def.name))?;
            }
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

/// Where the definer a definition names stands in it: `` `user`@`host` `` or,
/// for a role of MariaDB, `` `role` ``. Taken from what the server printed
/// and nothing else.
fn definer_span(stmt: &[u8]) -> Option<std::ops::Range<usize>> {
    let mut rest = stmt.strip_prefix(b"CREATE ")?;
    if let Some(after) = rest.strip_prefix(b"ALGORITHM=") {
        let word = after.iter().position(|&b| b == b' ')?;
        rest = &after[word + 1..];
    }
    let rest = rest.strip_prefix(b"DEFINER=")?;
    let user = quoted_end(rest)?;
    let end = match rest.get(user) {
        Some(b'@') => user + 1 + quoted_end(&rest[user + 1..])?,
        Some(b' ') => user,
        _ => return None,
    };
    let start = stmt.len() - rest.len();
    Some(start..start + end)
}

/// The definer a definition names, as the text of it.
fn definer_text(stmt: &[u8]) -> Option<&str> {
    std::str::from_utf8(&stmt[definer_span(stmt)?]).ok()
}

/// `DEFINER = \`user\`@\`host\` ` for a definition that names its definer,
/// as an account or as a role. A definition that does not, or one in another
/// form, is an error: the object would get the account of the agent.
pub(super) fn definer_clause(stmt: &[u8]) -> Result<String, String> {
    definer_text(stmt)
        .map(|definer| format!("DEFINER = {definer} "))
        .ok_or_else(|| "the definer of an object is not in a form the agent knows".to_string())
}

/// The account of a definer, if it has the form `` `user`@`host` ``.
fn account_of(stmt: &[u8]) -> Option<(String, String)> {
    let text = definer_text(stmt)?;
    let user = quoted_end(text.as_bytes())?;
    let host = text[user..].strip_prefix('@')?;
    let unquote = |name: &str| {
        name.strip_prefix('`')
            .and_then(|n| n.strip_suffix('`'))
            .map(|n| n.replace("``", "`"))
    };
    Some((unquote(&text[..user])?, unquote(host)?))
}

/// What the server knows of definers and what the account of the agent is
/// allowed to do about them.
#[derive(Debug, Default)]
pub(super) struct DefinerFacts {
    pub current: (String, String),
    pub accounts: HashSet<(String, String)>,
    pub privileges: HashSet<String>,
}

fn version_of(version: &str) -> Option<(u32, u32)> {
    let mut parts = version.split(|c: char| !c.is_ascii_digit());
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

/// Whether the account of the agent may create `objects` with the definers
/// they have: MySQL 8.2 asks for `SET_ANY_DEFINER` for a definer that is not
/// the account itself and `ALLOW_NONEXISTENT_DEFINER` for one that does not
/// exist, before that `SET_USER_ID` or `SUPER` is enough for the first.
fn judge_definers(
    version: (u32, u32),
    objects: &[(String, (String, String))],
    facts: &DefinerFacts,
) -> Result<(), String> {
    let modern = version >= (8, 2);
    let has = |privilege: &str| facts.privileges.contains(privilege);
    let may_set = if modern {
        has("SET_ANY_DEFINER")
    } else {
        has("SET_USER_ID") || has("SUPER")
    };
    let mut problems = Vec::new();
    for (what, account) in objects {
        if *account == facts.current {
            continue;
        }
        let mut needs = Vec::new();
        if !may_set {
            needs.push(if modern {
                "SET_ANY_DEFINER"
            } else {
                "SET_USER_ID or SUPER"
            });
        }
        let missing = !facts.accounts.contains(account);
        if modern && missing && !has("ALLOW_NONEXISTENT_DEFINER") {
            needs.push("ALLOW_NONEXISTENT_DEFINER");
        }
        if !needs.is_empty() {
            problems.push(format!(
                "{what} has the definer `{}`@`{}`{}, which the account of the agent may only use with {}",
                account.0,
                account.1,
                if missing { " (not on the server)" } else { "" },
                needs.join(" and ")
            ));
        }
    }
    if problems.is_empty() {
        return Ok(());
    }
    let more = problems.len().saturating_sub(5);
    problems.truncate(5);
    let mut text = problems.join("; ");
    if more > 0 {
        text.push_str(&format!("; and {more} more"));
    }
    Err(format!(
        "The replacement would have to create objects with definers the account of the agent is not allowed to give: {text}."
    ))
}

pub(super) async fn definer_facts(
    server: &MyServer,
    clients: &MyClients,
    timeout: Duration,
) -> Result<DefinerFacts, String> {
    let hex = |column: &str| format!("LOWER(HEX({column}))");
    let sql = format!(
        "SELECT 'cur', {u}, {h} \
         UNION ALL SELECT 'user', {mu}, {mh} FROM mysql.user \
         UNION ALL SELECT 'priv', PRIVILEGE_TYPE, '' FROM information_schema.USER_PRIVILEGES \
           WHERE GRANTEE = CONCAT('''', SUBSTRING_INDEX(CURRENT_USER(), '@', 1), '''@''', SUBSTRING_INDEX(CURRENT_USER(), '@', -1), '''');\n",
        u = hex("SUBSTRING_INDEX(CURRENT_USER(), '@', 1)"),
        h = hex("SUBSTRING_INDEX(CURRENT_USER(), '@', -1)"),
        mu = hex("User"),
        mh = hex("Host"),
    );
    let rows = query(server, clients, &sql, timeout).await.map_err(|e| {
        failed(
            "cannot read the accounts and the privileges of the agent",
            e,
        )
    })?;
    let odd = || "the server showed its accounts in a form the agent does not know".to_string();
    let decode = |field: &[u8]| -> Result<String, String> {
        let bytes = HEXLOWER.decode(field).map_err(|_| odd())?;
        String::from_utf8(bytes).map_err(|_| odd())
    };
    let mut facts = DefinerFacts::default();
    for row in &rows {
        let [kind, first, second] = row.as_slice() else {
            return Err(odd());
        };
        match kind.as_slice() {
            b"cur" => facts.current = (decode(first)?, decode(second)?),
            b"user" => {
                facts.accounts.insert((decode(first)?, decode(second)?));
            }
            b"priv" => {
                facts.privileges.insert(utf8(first)?);
            }
            _ => return Err(odd()),
        }
    }
    Ok(facts)
}

/// Whether the definers of every object of both schemas can be kept by the
/// replacement, before it changes anything: an event needs a definer the agent
/// can read, and on MySQL the account of the agent needs the privileges that
/// create an object for another or for a missing account.
pub(super) async fn check_definers(
    server: &MyServer,
    clients: &MyClients,
    catalogs: [&Catalog; 2],
    timeout: Duration,
) -> Result<(), String> {
    let mut objects = Vec::new();
    for def in catalogs.iter().flat_map(|c| &c.defs) {
        let what = format!(
            "{} {} of {}",
            def.kind.show().to_lowercase(),
            def.name,
            def.schema
        );
        if def.kind == Kind::Event && definer_clause(&def.stmt).is_err() {
            return Err(format!(
                "The definer of {what} is not in a form the agent knows, so the replacement could not keep it."
            ));
        }
        if let Some(account) = account_of(&def.stmt) {
            objects.push((what, account));
        }
    }
    if server.mariadb || objects.is_empty() {
        return Ok(());
    }
    let version = version_of(&server.version)
        .ok_or_else(|| "the version of the server is not one the agent knows".to_string())?;
    let facts = definer_facts(server, clients, timeout).await?;
    judge_definers(version, &objects, &facts)
}

/// The text of `def` as `build` writes it into the script that creates it in
/// `schema`: a trigger names the schema it is created in.
pub(super) fn script_text(def: &Def, schema: &str) -> Result<Vec<u8>, String> {
    if def.kind == Kind::Trigger {
        trigger::requalify(&def.stmt, &def.schema, schema, true)
            .map_err(|why| format!("trigger {} of {}: {why}", def.name, def.schema))
    } else {
        Ok(def.stmt.clone())
    }
}

/// Refuses a text the `mysql` client could read differently from the server:
/// a script is run through the client with `--binary-mode`, which still
/// obeys `\d` and `\C`, and the client does not take `--` and a control byte,
/// or a byte past ASCII that the object's own charset counts as a space, for
/// a comment as the server does. Coarse on purpose, with no regard to
/// quotes or comments; an honest object that trips it is created by hand.
pub(super) fn refuse_client_commands(stmt: &[u8]) -> Result<(), String> {
    if stmt
        .windows(2)
        .any(|w| w[0] == b'\\' && matches!(w[1], b'd' | b'C'))
    {
        return Err("the text has a command of the mysql client (a backslash and d or C)".into());
    }
    if stmt
        .windows(3)
        .any(|w| w[..2] == *b"--" && (w[2] < 0x20 && !matches!(w[2], 9..=13) || w[2] >= 0x7f))
    {
        return Err(
            "the text has two dashes followed by a control character or a byte past ASCII".into(),
        );
    }
    let blank = |b: &u8| matches!(b, b' ' | 9..=13);
    for line in stmt.split(|&b| b == b'\n') {
        let start = line.iter().position(|b| !blank(b)).unwrap_or(line.len());
        if line[start..]
            .get(..9)
            .is_some_and(|word| word.eq_ignore_ascii_case(b"delimiter"))
        {
            return Err("the text has a line that starts with the word delimiter".into());
        }
    }
    Ok(())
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
    // A trigger names its schema before a dot if it was created so.
    build_with(schema, switch_to, defs, &|def| {
        Ok(vec![script_text(def, schema)?])
    })
}

type Statements = Vec<Vec<u8>>;

/// `build` with the statements each object is made by given by `shape`.
fn build_with(
    schema: &str,
    switch_to: Option<&str>,
    defs: &[&Def],
    shape: &dyn Fn(&Def) -> Result<Statements, String>,
) -> Result<Vec<u8>, String> {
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
        for stmt in shape(def)? {
            push_statement(&mut out, def, &stmt)?;
        }
        out.extend_from_slice(b"SET NAMES utf8mb4;\nSET SESSION sql_mode = @lodestore_mode;\n");
    }
    if switch_to.is_some() && current != final_coll {
        out.extend_from_slice(format!("ALTER DATABASE {ident} COLLATE {final_coll};\n").as_bytes());
    }
    Ok(out)
}

/// One statement of a script under a delimiter that is not in it. The only
/// place a text reaches the `mysql` client of a script: it goes through
/// `refuse_client_commands` first.
fn push_statement(out: &mut Vec<u8>, def: &Def, stmt: &[u8]) -> Result<(), String> {
    refuse_client_commands(stmt).map_err(|e| {
        format!(
            "{} {} of {}: {e}",
            def.kind.show().to_lowercase(),
            def.name,
            def.schema
        )
    })?;
    let end = delimiter(stmt);
    out.extend_from_slice(b"DELIMITER ");
    out.extend_from_slice(&end);
    out.push(b'\n');
    out.extend_from_slice(stmt);
    out.push(b'\n');
    out.extend_from_slice(&end);
    out.extend_from_slice(b"\nDELIMITER ;\n");
    Ok(())
}

/// `stmt` with the definer the dump had in place of the account that loaded
/// it. The new definer is built from the filter's report, never from bytes of
/// the statement; the old one must be the account of the load.
pub(super) fn with_definer(stmt: &[u8], load: &str, definer: &Definer) -> Result<Vec<u8>, String> {
    let span = definer_span(stmt)
        .ok_or_else(|| "the definer of an object is not in a form the agent knows".to_string())?;
    let own = mysql_account(load, HOST).map_err(|e| e.to_string())?;
    if stmt[span.clone()] != *own.as_bytes() {
        return Err("the definer of the object is not the account that loaded the dump".into());
    }
    let new = match definer {
        Definer::Account { user, host } => mysql_account(user, host),
        Definer::Role(role) => mysql_ident(role),
    }
    .map_err(|e| e.to_string())?;
    let mut out = stmt[..span.start].to_vec();
    out.extend_from_slice(new.as_bytes());
    out.extend_from_slice(&stmt[span.end..]);
    Ok(out)
}

/// What the dump filter recorded of `def`: the name as it stands, or, if no
/// entry has it, the one entry that has it but for ASCII case.
fn entry_for<'a>(def: &Def, definers: &'a [DefinerEntry]) -> Option<&'a DefinerEntry> {
    let of_kind = || definers.iter().filter(|e| e.kind == def.kind);
    if let Some(exact) = of_kind().find(|e| e.name == def.name) {
        return Some(exact);
    }
    let mut same = of_kind().filter(|e| e.name.eq_ignore_ascii_case(&def.name));
    let first = same.next()?;
    same.next().is_none().then_some(first)
}

fn what_of(def: &Def) -> String {
    format!(
        "{} {} of {}",
        def.kind.show().to_lowercase(),
        def.name,
        def.schema
    )
}

/// Makes the views of `schema` whose `SHOW CREATE VIEW` does not hash like
/// the statement the filter passed again from that statement, under the
/// account that loaded the dump (D-19). Returns what each of them showed
/// before. Root never runs this text.
pub(super) async fn recreate_views(
    server: &MyServer,
    load: &MyServer,
    clients: &MyClients,
    schema: &str,
    definers: &[DefinerEntry],
) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let mut before = BTreeMap::new();
    if !definers.iter().any(|e| e.kind == Kind::View) {
        return Ok(before);
    }
    let catalog = read(server, clients, schema, RECREATE_TIMEOUT).await?;
    for def in catalog.of(Kind::View) {
        let Some(entry) = entry_for(def, definers) else {
            continue;
        };
        if create_digest(def.kind, &def.stmt).is_ok_and(|digest| digest == entry.digest) {
            continue;
        }
        let sql = recreate_view_sql(schema, entry, &def.cs_client, &def.coll_conn)?;
        while_busy(|| query_raw(load, clients, &sql, &SCRIPT_OPTIONS, RECREATE_TIMEOUT))
            .await
            .map_err(|e| {
                format!(
                    "view {} could not be re-created from the statement the dump filter passed: {}",
                    def.name,
                    e.text()
                )
            })?;
        before.insert(def.name.clone(), def.stmt.clone());
    }
    Ok(before)
}

/// Runs `attempt` again while the account of the load is at its one session
/// (`MAX_USER_CONNECTIONS 1`): the session of the client that loaded the
/// dump may still be closing on the server. Gives up after `BUSY_WAIT`.
async fn while_busy<T, F, Fut>(mut attempt: F) -> Result<T, QueryError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, QueryError>>,
{
    let started = tokio::time::Instant::now();
    loop {
        match attempt().await {
            Err(e)
                if e.code() == Some(ER_TOO_MANY_USER_CONNECTIONS)
                    && started.elapsed() < BUSY_WAIT =>
            {
                tokio::time::sleep(BUSY_STEP).await;
            }
            done => return done,
        }
    }
}

/// Gives `defs`, as the server shows them after the load, the definers the
/// dump had. Everything is judged before any of it is changed: an object
/// the filter did not pass, one whose text is not the one it hashed, an
/// enabled event or a definer that is an account of a restore is an error.
/// A view that was made again from the text the filter passed must show the
/// same after as before (`views_before`), whether or not it then hashes
/// alike; one that does not hash alike and was not made again is an error.
pub(super) fn restore_definers(
    defs: &mut [Def],
    definers: &[DefinerEntry],
    load: &str,
    views_before: &BTreeMap<String, Vec<u8>>,
) -> Result<(), String> {
    let mut given = Vec::with_capacity(defs.len());
    for def in defs.iter() {
        let what = what_of(def);
        if !session_charset_ok(&def.cs_client) {
            return Err(format!(
                "{what} was created in the character set {}, which the restore cannot run it in (big5, cp932, gbk, sjis, gb18030 or one it does not know)",
                def.cs_client
            ));
        }
        let entry = entry_for(def, definers)
            .ok_or_else(|| format!("{what} is not one the dump filter passed"))?;
        let name = match &entry.definer {
            Definer::Account { user, .. } => user,
            Definer::Role(role) => role,
        };
        if is_load_account(name) {
            return Err(format!(
                "{what} names an account that loads a restore as its definer"
            ));
        }
        let same = create_digest(def.kind, &def.stmt).is_ok_and(|digest| digest == entry.digest);
        let again = views_before
            .get(&def.name)
            .filter(|_| def.kind == Kind::View);
        if again.is_some_and(|shown| *shown != def.stmt) {
            return Err(format!(
                "{what} differs after it was re-created from the statement the dump filter passed"
            ));
        }
        if !same {
            if def.kind != Kind::View {
                return Err(format!(
                    "{what} differs from the statement the dump filter passed"
                ));
            }
            if again.is_none() {
                return Err(format!(
                    "{what} differs from the statement the dump filter passed and was not re-created"
                ));
            }
        }
        if def.kind == Kind::Event && def.enabled {
            return Err(format!(
                "{what} is enabled; the dump filter makes events disabled"
            ));
        }
        given.push(
            with_definer(&def.stmt, load, &entry.definer).map_err(|e| format!("{what}: {e}"))?,
        );
    }
    for (def, stmt) in defs.iter_mut().zip(given) {
        def.stmt = stmt;
    }
    Ok(())
}

/// The script that makes `defs` of a restored schema again with the
/// definers they now name. Views are replaced, routines are dropped and made,
/// triggers are all dropped before any is made, and an event only gets its
/// definer and stays disabled: its body does not go through the client.
pub(super) fn redefine(schema: &str, final_coll: &str, defs: &[&Def]) -> Result<Vec<u8>, String> {
    let ident = mysql_ident(schema).map_err(|e| e.to_string())?;
    let name_of = |def: &Def| mysql_ident(&def.name).map_err(|e| e.to_string());
    let mut out = Vec::new();
    for def in defs.iter().filter(|d| d.kind == Kind::Trigger) {
        let drop = format!("DROP TRIGGER {ident}.{};", name_of(def)?);
        push_statement(&mut out, def, drop.as_bytes())?;
    }
    let made = build_with(schema, Some(final_coll), defs, &|def| {
        let word = def.kind.show();
        Ok(match def.kind {
            Kind::View => {
                let mut stmt = b"CREATE OR REPLACE ".to_vec();
                stmt.extend_from_slice(&def.stmt["CREATE ".len()..]);
                vec![stmt]
            }
            Kind::Procedure | Kind::Function => vec![
                format!("DROP {word} {ident}.{};", name_of(def)?).into_bytes(),
                def.stmt.clone(),
            ],
            Kind::Trigger => vec![script_text(def, schema)?],
            Kind::Event => vec![
                format!(
                    "ALTER {}EVENT {ident}.{} DISABLE;",
                    definer_clause(&def.stmt)?,
                    name_of(def)?
                )
                .into_bytes(),
            ],
        })
    })?;
    out.extend_from_slice(&made);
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
    /// The place among the triggers of the table that fire together.
    #[serde(default)]
    pub action_order: u64,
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
            action_order: def.order,
        }
    }

    /// The trigger as the schema it was read from has it.
    pub(super) fn def(&self) -> Result<Def, String> {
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
            schema: self.schema.clone(),
            name: self.name.clone(),
            table: self.table.clone(),
            sql_mode: Some(self.sql_mode.clone()),
            cs_client: self.character_set_client.clone(),
            coll_conn: self.collation_connection.clone(),
            db_coll: (!self.database_collation.is_empty()).then(|| self.database_collation.clone()),
            enabled: false,
            order: self.action_order,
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
            // Only comment lines: the client skips each whole, commands and all.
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
            order: 0,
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
    fn refuse_client_commands_catches_each_form() {
        for stmt in [
            &b"CREATE PROCEDURE p() SELECT 1 \\d ;"[..],
            b"CREATE PROCEDURE p() SELECT 1 \\C latin1",
            b"CREATE PROCEDURE p() SELECT 1 --\x01 x",
            b"CREATE PROCEDURE p() SELECT 1 --\x1f",
            b"CREATE PROCEDURE p() SELECT 1 --\xa0 x",
            b"CREATE PROCEDURE p() SELECT 1 --\xc2\xa0 x",
            b"CREATE PROCEDURE p() SELECT 1 --\x7f",
            b"CREATE PROCEDURE p()\nBEGIN\n   DELIMITER //\nEND",
            b"CREATE PROCEDURE p()\nBEGIN\n\t delimiter //\nEND",
            b"CREATE PROCEDURE p()\nBEGIN\nDeLiMiTeR //\nEND",
            b"delimiter",
        ] {
            let why = refuse_client_commands(stmt).unwrap_err();
            assert!(!why.is_empty(), "{}", String::from_utf8_lossy(stmt));
            assert!(!why.contains('\\') && !why.contains('\x01'), "{why}");
        }
    }

    #[test]
    fn refuse_client_commands_passes_honest_bodies() {
        for stmt in [
            &b""[..],
            b"CREATE PROCEDURE p() SELECT 1",
            b"CREATE TRIGGER t AFTER INSERT ON `REPLACE_SCHEMA` FOR EACH ROW SET @a = 1",
            b"CREATE PROCEDURE p()\nBEGIN\n-- a comment\n\tSELECT 1; -- another\nEND",
            b"CREATE PROCEDURE p() SELECT 'a\tb' -- \tx",
            b"CREATE PROCEDURE p() SELECT '--' , '-', 'd' , 'C', '\\n'",
            b"CREATE PROCEDURE p()\nBEGIN\n  SELECT 'delim';\nEND",
            b"CREATE PROCEDURE p()\nBEGIN\n  SELECT 1 /* delimiter */;\nEND",
            b"CREATE PROCEDURE p() SELECT 1 --\n--\r\n--\x0b x",
        ] {
            assert_eq!(
                refuse_client_commands(stmt),
                Ok(()),
                "{}",
                String::from_utf8_lossy(stmt)
            );
        }
    }

    #[test]
    fn build_propagates_the_refusal() {
        let hostile = def(
            Kind::Procedure,
            "s",
            "evil",
            b"CREATE PROCEDURE evil() SELECT 1 \\d ;",
        );
        let why = recreate("s", "utf8mb4_general_ci", &[&hostile]).unwrap_err();
        assert!(why.contains("procedure evil of s"), "{why}");
        let why = recreate_locked("s", &[&hostile]).unwrap_err();
        assert!(why.contains("procedure evil of s"), "{why}");
        let honest = def(Kind::Procedure, "s", "p", b"CREATE PROCEDURE p() SELECT 1");
        assert!(recreate("s", "utf8mb4_general_ci", &[&honest]).is_ok());
    }

    #[test]
    fn journal_keeps_the_text_of_an_event_in_comment_lines() {
        let hostile = Catalog {
            tables: Vec::new(),
            defs: vec![def(
                Kind::Event,
                "s",
                "ev",
                b"CREATE EVENT ev ON SCHEDULE EVERY 1 DAY DO SELECT 'a\nDELIMITER ;\n\\d ;\nb'",
            )],
        };
        let empty = Catalog {
            tables: Vec::new(),
            defs: Vec::new(),
        };
        let text = journal(
            "job",
            ("s", "s_tmp", "s_before"),
            ("utf8mb4_general_ci", "utf8mb4_general_ci"),
            &hostile,
            &empty,
        )
        .unwrap();
        let text = String::from_utf8(text).unwrap();
        for needle in ["DELIMITER ;", "\\d ;", "b'"] {
            let line = text.lines().find(|l| l.contains(needle)).unwrap();
            assert!(line.starts_with("--   "), "{line}");
        }
    }

    #[test]
    fn a_script_sets_each_object_up_as_it_was_and_puts_the_schema_back() {
        let one = def(
            Kind::Trigger,
            "shop",
            "t_ai",
            b"CREATE TRIGGER t_ai AFTER INSERT ON t FOR EACH ROW SET @a = '\xe9'",
        );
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
    fn definer_clause_reads_users_and_roles() {
        let clause = |stmt: &str| definer_clause(stmt.as_bytes());
        assert_eq!(
            clause("CREATE DEFINER=`u`@`h` EVENT `e` ON SCHEDULE").as_deref(),
            Ok("DEFINER = `u`@`h` ")
        );
        assert_eq!(
            clause("CREATE DEFINER=`app_role` EVENT `e` ON SCHEDULE").as_deref(),
            Ok("DEFINER = `app_role` ")
        );
        assert_eq!(
            clause("CREATE DEFINER=`a``b`@`h@st; DROP` EVENT `e`").as_deref(),
            Ok("DEFINER = `a``b`@`h@st; DROP` ")
        );
        assert_eq!(
            clause("CREATE ALGORITHM=UNDEFINED DEFINER=`gone`@`%` SQL SECURITY DEFINER VIEW `v`")
                .as_deref(),
            Ok("DEFINER = `gone`@`%` ")
        );
        for odd in [
            "CREATE EVENT `e`",
            "CREATE DEFINER=root@localhost EVENT `e`",
            "CREATE DEFINER=`root`@`unclosed",
            "CREATE DEFINER=`root`@localhost EVENT",
            "CREATE DEFINER=`root`@ EVENT",
            "CREATE DEFINER=`root`;DROP EVENT `e`",
        ] {
            assert!(definer_clause(odd.as_bytes()).is_err(), "{odd}");
        }
        assert_eq!(
            account_of(b"CREATE DEFINER=`a``b`@`h` PROCEDURE p"),
            Some(("a`b".to_string(), "h".to_string()))
        );
        assert_eq!(account_of(b"CREATE DEFINER=`role` EVENT e"), None);
    }

    fn account(user: &str, host: &str) -> (String, String) {
        (user.to_string(), host.to_string())
    }

    #[test]
    fn definer_privileges_decide_before_the_point_of_no_return() {
        let view = |who: (String, String)| vec![("view v of shop".to_string(), who)];
        let facts = |privileges: &[&str]| DefinerFacts {
            current: account("root", "localhost"),
            accounts: [account("root", "localhost"), account("app", "%")]
                .into_iter()
                .collect(),
            privileges: privileges.iter().map(ToString::to_string).collect(),
        };
        let gone = view(account("gone", "%"));
        let why = judge_definers((8, 4), &gone, &facts(&[])).unwrap_err();
        assert!(why.contains("view v of shop"), "{why}");
        assert!(why.contains("ALLOW_NONEXISTENT_DEFINER"), "{why}");
        assert!(why.contains("SET_ANY_DEFINER"), "{why}");
        assert!(
            judge_definers((8, 4), &gone, &facts(&["SET_ANY_DEFINER"]))
                .unwrap_err()
                .contains("ALLOW_NONEXISTENT_DEFINER")
        );
        judge_definers(
            (8, 4),
            &gone,
            &facts(&["SET_ANY_DEFINER", "ALLOW_NONEXISTENT_DEFINER"]),
        )
        .unwrap();

        let other = view(account("app", "%"));
        assert!(judge_definers((8, 4), &other, &facts(&["SET_USER_ID", "SUPER"])).is_err());
        judge_definers((8, 4), &other, &facts(&["SET_ANY_DEFINER"])).unwrap();
        judge_definers((8, 0), &other, &facts(&["SET_USER_ID"])).unwrap();
        judge_definers((8, 0), &other, &facts(&["SUPER"])).unwrap();
        assert!(judge_definers((8, 0), &other, &facts(&[])).is_err());
        judge_definers((8, 0), &gone, &facts(&["SUPER"])).unwrap();

        let own = view(account("root", "localhost"));
        judge_definers((8, 4), &own, &facts(&[])).unwrap();
        judge_definers((8, 4), &[], &facts(&[])).unwrap();

        let many: Vec<_> = (0..8)
            .map(|n| (format!("view v{n} of shop"), account("app", "%")))
            .collect();
        let why = judge_definers((8, 4), &many, &facts(&[])).unwrap_err();
        assert!(why.contains("v4") && !why.contains("v5"), "{why}");
        assert!(why.contains("and 3 more"), "{why}");
        assert_eq!(version_of("8.4.3-log"), Some((8, 4)));
        assert_eq!(version_of("x"), None);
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
        let again = entry.def().unwrap();
        assert_eq!(again.stmt, trigger.stmt);
        assert_eq!(again.schema, "shop");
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
        assert!(entry.def().is_ok());
        entry.character_set_client = "x'; DROP DATABASE s; --".into();
        assert!(entry.def().is_err());
        let mut entry = TriggerEntry::new(
            Side::Live,
            &def(Kind::Trigger, "s", "t", b"DROP DATABASE s"),
        );
        assert!(entry.def().is_err());
        entry.definition = "zz".into();
        assert!(entry.def().is_err());
    }

    #[test]
    fn rows_of_show_create_are_read_by_kind_and_a_hidden_definition_is_refused() {
        let listed = Listed {
            name: "e".into(),
            extra: "ENABLED".into(),
            ..Listed::default()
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

    const LOAD: &str = "lodestore_r_0123456789abcdef0123";

    fn show(kind: Kind, name: &str, rest: &str) -> Def {
        let head = match kind {
            Kind::View => "CREATE ALGORITHM=UNDEFINED DEFINER=",
            _ => "CREATE DEFINER=",
        };
        let mut d = def(
            kind,
            "s",
            name,
            format!("{head}`{LOAD}`@`localhost` {rest}").as_bytes(),
        );
        d.enabled = false;
        d
    }

    fn routine(name: &str) -> Def {
        show(
            Kind::Procedure,
            name,
            &format!("PROCEDURE `{name}`() SELECT 1"),
        )
    }

    fn entry_of(def: &Def, definer: Definer) -> DefinerEntry {
        DefinerEntry {
            kind: def.kind,
            name: def.name.clone(),
            definer,
            digest: create_digest(def.kind, &def.stmt).unwrap(),
            text: None,
        }
    }

    fn app() -> Definer {
        Definer::Account {
            user: "app".into(),
            host: "%".into(),
        }
    }

    #[test]
    fn with_definer_puts_the_definer_of_the_dump_in_the_same_place() {
        let p = routine("p");
        let out = with_definer(&p.stmt, LOAD, &app()).unwrap();
        assert_eq!(out, b"CREATE DEFINER=`app`@`%` PROCEDURE `p`() SELECT 1");
        let v = show(Kind::View, "v", "SQL SECURITY DEFINER VIEW `v` AS select 1");
        let out = with_definer(&v.stmt, LOAD, &app()).unwrap();
        assert_eq!(
            out,
            b"CREATE ALGORITHM=UNDEFINED DEFINER=`app`@`%` SQL SECURITY DEFINER VIEW `v` AS select 1"
        );
        let out = with_definer(&p.stmt, LOAD, &Definer::Role("app_role".into())).unwrap();
        assert_eq!(out, b"CREATE DEFINER=`app_role` PROCEDURE `p`() SELECT 1");
    }

    #[test]
    fn with_definer_takes_only_the_account_of_the_load() {
        let other = b"CREATE DEFINER=`root`@`localhost` PROCEDURE `p`() SELECT 1";
        assert!(with_definer(other, LOAD, &app()).is_err());
        let other = b"CREATE PROCEDURE `p`() SELECT 1";
        assert!(with_definer(other, LOAD, &app()).is_err());
        let p = routine("p");
        let odd = Definer::Account {
            user: "a`b".into(),
            host: "h".into(),
        };
        let out = with_definer(&p.stmt, LOAD, &odd).unwrap();
        assert!(out.starts_with(b"CREATE DEFINER=`a``b`@`h` PROCEDURE"));
    }

    #[test]
    fn restore_definers_gives_every_object_its_definer() {
        let mut defs = vec![routine("p"), routine("q")];
        let entries: Vec<_> = defs.iter().map(|d| entry_of(d, app())).collect();
        restore_definers(&mut defs, &entries, LOAD, &BTreeMap::new()).unwrap();
        assert!(
            defs.iter()
                .all(|d| d.stmt.starts_with(b"CREATE DEFINER=`app`@`%` "))
        );
    }

    #[test]
    fn restore_definers_matches_a_name_by_case_only_when_one_entry_has_it() {
        let mut defs = vec![routine("Pp")];
        let mut entry = entry_of(&defs[0], app());
        entry.name = "pp".into();
        restore_definers(
            &mut defs,
            std::slice::from_ref(&entry),
            LOAD,
            &BTreeMap::new(),
        )
        .unwrap();
        let mut defs = vec![routine("Pp")];
        let mut second = entry.clone();
        second.name = "pP".into();
        let why =
            restore_definers(&mut defs, &[entry, second], LOAD, &BTreeMap::new()).unwrap_err();
        assert!(why.contains("procedure Pp of s"), "{why}");
    }

    #[test]
    fn restore_definers_refuses_an_object_the_filter_did_not_pass() {
        let mut defs = vec![routine("p")];
        let why = restore_definers(&mut defs, &[], LOAD, &BTreeMap::new()).unwrap_err();
        assert!(why.contains("procedure p of s"), "{why}");
    }

    #[test]
    fn restore_definers_refuses_the_account_of_a_restore_as_a_definer() {
        let mut defs = vec![routine("p")];
        let hidden = Definer::Account {
            user: "lodestore_r_ffffffffffffffffffff".into(),
            host: "localhost".into(),
        };
        let entries = [entry_of(&defs[0], hidden)];
        let why = restore_definers(&mut defs, &entries, LOAD, &BTreeMap::new()).unwrap_err();
        assert!(why.contains("procedure p of s"), "{why}");
    }

    #[test]
    fn restore_definers_refuses_a_changed_body() {
        let mut defs = vec![routine("p")];
        let entries = [entry_of(&defs[0], app())];
        defs[0].stmt = b"CREATE DEFINER=`lodestore_r_0123456789abcdef0123`@`localhost` PROCEDURE `p`() SELECT 2".to_vec();
        let why = restore_definers(&mut defs, &entries, LOAD, &BTreeMap::new()).unwrap_err();
        assert!(
            why.contains("procedure p of s differs from the statement the dump filter passed"),
            "{why}"
        );
    }

    #[test]
    fn restore_definers_refuses_an_enabled_event() {
        let mut ev = show(
            Kind::Event,
            "e",
            "EVENT `e` ON SCHEDULE EVERY 1 DAY ON COMPLETION NOT PRESERVE DISABLE DO SELECT 1",
        );
        let entries = [entry_of(&ev, app())];
        ev.enabled = true;
        let mut defs = vec![ev];
        let why = restore_definers(&mut defs, &entries, LOAD, &BTreeMap::new()).unwrap_err();
        assert!(why.contains("event e of s is enabled"), "{why}");
    }

    #[tokio::test(start_paused = true)]
    async fn the_load_account_waits_briefly_for_its_one_session() {
        let busy = || QueryError::Failed {
            code: Some(ER_TOO_MANY_USER_CONNECTIONS),
            text: "busy".into(),
        };
        let tries = std::cell::Cell::new(0);
        let done = while_busy(|| {
            tries.set(tries.get() + 1);
            let n = tries.get();
            async move { if n < 3 { Err(busy()) } else { Ok(n) } }
        })
        .await;
        assert_eq!(done.ok(), Some(3));

        let started = tokio::time::Instant::now();
        let tries = std::cell::Cell::new(0);
        let done: Result<(), _> = while_busy(|| {
            tries.set(tries.get() + 1);
            async { Err(busy()) }
        })
        .await;
        assert_eq!(
            done.err().and_then(|e| e.code()),
            Some(ER_TOO_MANY_USER_CONNECTIONS)
        );
        assert!(started.elapsed() >= BUSY_WAIT && started.elapsed() < BUSY_WAIT + BUSY_STEP * 2);

        let tries = std::cell::Cell::new(0);
        let done: Result<(), _> = while_busy(|| {
            tries.set(tries.get() + 1);
            async {
                Err(QueryError::Failed {
                    code: Some(1064),
                    text: "x".into(),
                })
            }
        })
        .await;
        assert!(done.is_err());
        assert_eq!(tries.get(), 1, "only a busy account is tried again");
    }

    #[test]
    fn restore_definers_refuses_an_object_made_in_a_foreign_charset() {
        for charset in ["gbk", "sjis", "nonesuch"] {
            let mut p = routine("p");
            p.cs_client = charset.into();
            let entries = [entry_of(&p, app())];
            let mut defs = vec![p];
            let why = restore_definers(&mut defs, &entries, LOAD, &BTreeMap::new()).unwrap_err();
            assert!(
                why.contains("procedure p of s") && why.contains(charset),
                "{why}"
            );
        }
    }

    #[test]
    fn restore_definers_changes_nothing_on_refusal() {
        let mut defs = vec![routine("p"), routine("q")];
        let entries = [entry_of(&defs[0], app())];
        let before = defs.clone();
        assert!(restore_definers(&mut defs, &entries, LOAD, &BTreeMap::new()).is_err());
        assert_eq!(defs, before);
    }

    fn view_pair() -> (Def, DefinerEntry) {
        let text = show(Kind::View, "v", "SQL SECURITY DEFINER VIEW `v` AS select 1");
        let mut entry = entry_of(&text, app());
        // The server prints the view with the schema before its tables.
        entry.digest = create_digest(Kind::View, b"CREATE ALGORITHM=UNDEFINED DEFINER=CURRENT_USER SQL SECURITY DEFINER VIEW `v` AS select 2").unwrap();
        (text, entry)
    }

    #[test]
    fn restore_definers_takes_a_view_equal_after_recreation() {
        let (view, entry) = view_pair();
        let before = BTreeMap::from([("v".to_string(), view.stmt.clone())]);
        let mut defs = vec![view];
        restore_definers(&mut defs, &[entry], LOAD, &before).unwrap();
        assert!(
            defs[0]
                .stmt
                .starts_with(b"CREATE ALGORITHM=UNDEFINED DEFINER=`app`@`%` ")
        );
    }

    #[test]
    fn restore_definers_refuses_a_view_changed_by_recreation() {
        let (view, entry) = view_pair();
        let before = BTreeMap::from([("v".to_string(), b"CREATE VIEW other".to_vec())]);
        let mut defs = vec![view];
        let why = restore_definers(&mut defs, &[entry], LOAD, &before).unwrap_err();
        assert!(
            why.contains("view v of s differs after it was re-created from the statement the dump filter passed"),
            "{why}"
        );
    }

    #[test]
    fn restore_definers_refuses_a_view_that_hashes_alike_but_was_changed_by_recreation() {
        let text = show(Kind::View, "v", "SQL SECURITY DEFINER VIEW `v` AS select 1");
        let entry = entry_of(&text, app());
        let before = BTreeMap::from([("v".to_string(), b"CREATE VIEW smuggled".to_vec())]);
        let mut defs = vec![text];
        let why = restore_definers(&mut defs, &[entry], LOAD, &before).unwrap_err();
        assert!(why.contains("differs after it was re-created"), "{why}");
    }

    #[test]
    fn restore_definers_refuses_a_view_not_recreated() {
        let (view, entry) = view_pair();
        let mut defs = vec![view];
        let why = restore_definers(&mut defs, &[entry], LOAD, &BTreeMap::new()).unwrap_err();
        assert!(why.contains("view v of s"), "{why}");
    }

    fn given(kind: Kind, name: &str, rest: &str) -> Def {
        let mut d = show(kind, name, rest);
        d.stmt = with_definer(&d.stmt, LOAD, &app()).unwrap();
        d
    }

    #[test]
    fn redefine_makes_each_kind_by_its_own_statements() {
        let view = given(Kind::View, "v", "SQL SECURITY DEFINER VIEW `v` AS select 1");
        let func = given(Kind::Function, "f", "FUNCTION `f`() RETURNS int RETURN 1");
        let event = given(
            Kind::Event,
            "e",
            "EVENT `e` ON SCHEDULE EVERY 1 DAY DISABLE DO SELECT 1",
        );
        let mut t1 = given(
            Kind::Trigger,
            "t1",
            "TRIGGER `t1` BEFORE INSERT ON `t` FOR EACH ROW SET @a = 1",
        );
        t1.table = "t".into();
        let mut t2 = given(
            Kind::Trigger,
            "t2",
            "TRIGGER `t2` BEFORE INSERT ON `t` FOR EACH ROW SET @a = 2",
        );
        t2.table = "t".into();
        let text = String::from_utf8(
            redefine("s", "utf8mb4_general_ci", &[&t1, &t2, &view, &func, &event]).unwrap(),
        )
        .unwrap();
        let at = |needle: &str| {
            text.find(needle)
                .unwrap_or_else(|| panic!("{needle} in {text}"))
        };
        assert!(at("DROP TRIGGER `s`.`t2`;") < at("CREATE DEFINER=`app`@`%` TRIGGER `t1`"));
        assert!(at("DROP TRIGGER `s`.`t1`;") < at("CREATE DEFINER=`app`@`%` TRIGGER `t1`"));
        assert!(
            at("CREATE DEFINER=`app`@`%` TRIGGER `t1`")
                < at("CREATE DEFINER=`app`@`%` TRIGGER `t2`")
        );
        assert!(text.contains(
            "CREATE OR REPLACE ALGORITHM=UNDEFINED DEFINER=`app`@`%` SQL SECURITY DEFINER VIEW `v`"
        ));
        assert!(at("DROP FUNCTION `s`.`f`;") < at("CREATE DEFINER=`app`@`%` FUNCTION `f`"));
        assert!(text.contains("ALTER DEFINER = `app`@`%` EVENT `s`.`e` DISABLE;"));
        assert!(
            !text.contains("ON SCHEDULE"),
            "the body of an event does not go in: {text}"
        );
    }

    #[test]
    fn redefine_refuses_client_commands() {
        let forms = [
            "SELECT 'a\\d'",
            "SELECT 'a\\C x'",
            "SELECT 'a--\u{1}'",
            "SELECT '\ndelimiter //\n'",
        ];
        for form in forms {
            let rest = format!("PROCEDURE `p`() {form}");
            let p = given(Kind::Procedure, "p", &rest);
            let guard = refuse_client_commands(&p.stmt).unwrap_err();
            let why = redefine("s", "utf8mb4_general_ci", &[&p]).unwrap_err();
            assert!(
                why.contains("procedure p of s") && why.contains(&guard),
                "{form}: {why}"
            );
        }
        let view = given(
            Kind::View,
            "v",
            "SQL SECURITY DEFINER VIEW `v` AS select 'a\\d'",
        );
        assert!(redefine("s", "utf8mb4_general_ci", &[&view]).is_err());
        let trigger = given(
            Kind::Trigger,
            "t",
            "TRIGGER `t` BEFORE INSERT ON `t` FOR EACH ROW SET @a = 'a\\d'",
        );
        assert!(redefine("s", "utf8mb4_general_ci", &[&trigger]).is_err());
        let honest = given(Kind::Procedure, "p", "PROCEDURE `p`() SELECT 'a'");
        assert!(redefine("s", "utf8mb4_general_ci", &[&honest]).is_ok());
        let event = given(
            Kind::Event,
            "e",
            "EVENT `e` ON SCHEDULE EVERY 1 DAY DISABLE DO SELECT '\nDELIMITER ;\n\\d'",
        );
        assert!(redefine("s", "utf8mb4_general_ci", &[&event]).is_ok());
    }
}
