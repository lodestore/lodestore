//! The configuration of a restored copy: it replays up to the target and
//! touches nothing of the cluster it was copied from.

use lodestore_format::pg_physical::valid_seg_size;
use lodestore_proto::agent::v1::{PgPitrAction, PgPitrTarget, PgPitrTargetKind};

use super::layout::Place;

/// What `pg_controldata` says about the source. A standby in recovery needs
/// at least these limits, and the segment size bounds its WAL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlData {
    pub max_connections: u32,
    pub max_worker_processes: u32,
    pub max_wal_senders: u32,
    pub max_prepared_xacts: u32,
    pub max_locks_per_xact: u32,
    pub wal_segment_size: u64,
}

/// A value that no line of a configuration file can hold.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("a setting holds a line break or a NUL byte")]
pub struct BadValue;

/// `max_wal_size` of the copy: what its `pg_wal` may grow to.
pub fn max_wal_bytes(segment: u64) -> u64 {
    (4 * segment).max(1 << 30)
}

/// Reads the output of `pg_controldata` run with `LC_ALL=C`.
pub fn parse_controldata(text: &str) -> Option<ControlData> {
    let value = |label: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(label)?.strip_prefix(':'))
            .map(str::trim)
    };
    let number = |label: &str| value(label)?.parse::<u32>().ok();
    let wal_segment_size = value("Bytes per WAL segment")?.parse().ok()?;
    Some(ControlData {
        max_connections: number("max_connections setting")?,
        max_worker_processes: number("max_worker_processes setting")?,
        max_wal_senders: number("max_wal_senders setting")?,
        max_prepared_xacts: number("max_prepared_xacts setting")?,
        max_locks_per_xact: number("max_locks_per_xact setting")?,
        wal_segment_size: valid_seg_size(wal_segment_size).then_some(wal_segment_size)?,
    })
}

/// The settings of the copy, in the order they are applied. PostgreSQL refuses
/// a second kind of recovery target, the empty one included, after a real one,
/// so the real target comes after every empty one.
pub fn settings(
    target: &PgPitrTarget,
    place: &Place,
    control: &ControlData,
) -> Vec<(String, String)> {
    let kind = target.kind();
    let dir = place.dir.display();
    let path = |name: &str| format!("{dir}/{name}");
    // The end of the archive is no target to pause at.
    let pause = kind != PgPitrTargetKind::Latest && target.action() == PgPitrAction::Pause;
    let megabytes = |bytes: u64| format!("{}MB", bytes >> 20);

    let mut all: Vec<(&str, String)> = vec![
        ("data_directory", path("data")),
        ("hba_file", path("hba.conf")),
        ("ident_file", path("ident.conf")),
        ("external_pid_file", String::new()),
        ("cluster_name", "lodestore-pitr".into()),
        ("port", place.port.to_string()),
        ("listen_addresses", "localhost".into()),
        ("unix_socket_directories", path("run")),
        ("unix_socket_permissions", "0700".into()),
        ("unix_socket_group", String::new()),
        ("archive_mode", "off".into()),
        ("archive_command", String::new()),
        ("archive_library", String::new()),
        ("archive_cleanup_command", String::new()),
        ("recovery_end_command", String::new()),
        ("primary_conninfo", String::new()),
        ("primary_slot_name", String::new()),
        ("synchronous_standby_names", String::new()),
        ("ssl", "off".into()),
        ("max_logical_replication_workers", "0".into()),
        ("recovery_min_apply_delay", "0".into()),
        ("max_standby_archive_delay", "30s".into()),
        // A failed copy must not look like the end of the archive: PostgreSQL
        // stops for good on an exit code above 125.
        (
            "restore_command",
            format!("test -e {dir}/wal/%f || exit 1; cp {dir}/wal/%f %p || exit 200"),
        ),
        ("hot_standby", if pause { "on" } else { "off" }.into()),
        ("max_connections", control.max_connections.to_string()),
        (
            "max_worker_processes",
            control.max_worker_processes.to_string(),
        ),
        ("max_wal_senders", control.max_wal_senders.to_string()),
        (
            "max_prepared_transactions",
            control.max_prepared_xacts.to_string(),
        ),
        (
            "max_locks_per_transaction",
            control.max_locks_per_xact.to_string(),
        ),
        ("min_dynamic_shared_memory", "0".into()),
        ("wal_buffers", "-1".into()),
        ("autovacuum_work_mem", "-1".into()),
        ("maintenance_work_mem", "64MB".into()),
        (
            "max_wal_size",
            megabytes(max_wal_bytes(control.wal_segment_size)),
        ),
        (
            "min_wal_size",
            megabytes((2 * control.wal_segment_size).max(80 << 20)),
        ),
        ("checkpoint_timeout", "5min".into()),
        ("wal_keep_size", "0".into()),
        ("ignore_invalid_pages", "off".into()),
        ("zero_damaged_pages", "off".into()),
        ("log_destination", "stderr".into()),
        ("logging_collector", "off".into()),
        ("lc_messages", "C".into()),
        ("log_min_messages", "warning".into()),
        ("log_error_verbosity", "default".into()),
        ("log_timezone", "UTC".into()),
        ("log_line_prefix", "%m [%p] %b: ".into()),
        ("log_startup_progress_interval", "10s".into()),
        // Names the checkpointer, whose work counts as progress.
        ("log_checkpoints", "on".into()),
        ("log_statement", "none".into()),
        ("log_min_duration_statement", "-1".into()),
        ("log_min_error_statement", "panic".into()),
        ("log_parameter_max_length_on_error", "0".into()),
        ("recovery_target", String::new()),
        ("recovery_target_time", String::new()),
        ("recovery_target_lsn", String::new()),
        ("recovery_target_name", String::new()),
        ("recovery_target_xid", String::new()),
    ];
    match kind {
        PgPitrTargetKind::Immediate => all.push(("recovery_target", "immediate".into())),
        PgPitrTargetKind::Time => all.push(("recovery_target_time", target.time.clone())),
        PgPitrTargetKind::Lsn => all.push(("recovery_target_lsn", target.lsn.clone())),
        PgPitrTargetKind::Name => all.push(("recovery_target_name", target.name.clone())),
        PgPitrTargetKind::Latest | PgPitrTargetKind::Unspecified => {}
    }
    all.push(("recovery_target_inclusive", "on".into()));
    all.push(("recovery_target_timeline", target.timeline.to_string()));
    all.push((
        "recovery_target_action",
        if pause { "pause" } else { "promote" }.into(),
    ));
    all.into_iter()
        .map(|(name, value)| (name.to_string(), value))
        .collect()
}

/// What goes on the command line: everything, plus the memory limits of this
/// run. A name is text of the user, so for it the recovery target lives in
/// the file alone; some of its settings on the line and the rest in the file
/// would put an empty target after the real one.
pub fn argv_settings(
    settings: &[(String, String)],
    kind: PgPitrTargetKind,
) -> Vec<(String, String)> {
    let memory = [("shared_buffers", "128MB"), ("huge_pages", "off")];
    settings
        .iter()
        .filter(|(name, _)| kind != PgPitrTargetKind::Name || !name.starts_with("recovery_target"))
        .cloned()
        .chain(memory.map(|(n, v)| (n.to_string(), v.to_string())))
        .collect()
}

/// A value as a configuration file of PostgreSQL holds it.
pub fn quote_conf(value: &str) -> Result<String, BadValue> {
    if value.contains(['\0', '\n', '\r']) {
        return Err(BadValue);
    }
    Ok(format!(
        "'{}'",
        value.replace('\\', r"\\").replace('\'', "''")
    ))
}

/// `postgresql.auto.conf` of the copy: what the source had, then `settings`.
/// The last line of a name wins.
pub fn render_auto_conf(
    existing: &[u8],
    settings: &[(String, String)],
) -> Result<Vec<u8>, BadValue> {
    let mut text = strip_includes(existing);
    if !text.is_empty() && !text.ends_with(b"\n") {
        text.push(b'\n');
    }
    for (name, value) in settings {
        text.extend_from_slice(format!("{name} = {}\n", quote_conf(value)?).as_bytes());
    }
    Ok(text)
}

/// `pg_hba.conf` of the copy. Only its own account reaches the socket.
pub fn render_hba() -> &'static str {
    "local all all trust\n\
     host all all 127.0.0.1/32 scram-sha-256\n\
     host all all ::1/128 scram-sha-256\n"
}

/// Removes the lines that would make the copy read files outside its
/// directory: the `include` directives, and `data_directory`, which a restart
/// by hand would follow back to the source.
pub fn strip_includes(conf: &[u8]) -> Vec<u8> {
    const OUTSIDE: [&[u8]; 4] = [
        b"include",
        b"include_dir",
        b"include_if_exists",
        b"data_directory",
    ];
    conf.split_inclusive(|b| *b == b'\n')
        .filter(|line| {
            let start = line
                .iter()
                .position(|b| !b" \t\r".contains(b))
                .unwrap_or(line.len());
            let name: Vec<u8> = line[start..]
                .iter()
                .take_while(|b| b.is_ascii_alphanumeric() || **b == b'_' || !b.is_ascii())
                .map(u8::to_ascii_lowercase)
                .collect();
            !OUTSIDE.contains(&name.as_slice())
        })
        .flatten()
        .copied()
        .collect()
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use proptest::prelude::*;

    use super::super::layout::Account;
    use super::*;

    const DIR: &str = "/var/lib/lodestore-pitr/0123456789ab";

    fn place() -> Place {
        Place {
            dir: PathBuf::from(DIR),
            port: 15432,
            account: Account {
                name: "postgres".into(),
                uid: 26,
                gid: 26,
            },
            bin: PathBuf::from("/usr/lib/postgresql/16/bin"),
        }
    }

    const CONTROL: ControlData = ControlData {
        max_connections: 200,
        max_worker_processes: 9,
        max_wal_senders: 11,
        max_prepared_xacts: 7,
        max_locks_per_xact: 65,
        wal_segment_size: 16 << 20,
    };

    fn target(kind: PgPitrTargetKind, action: PgPitrAction) -> PgPitrTarget {
        PgPitrTarget {
            timeline: 3,
            kind: kind as i32,
            action: action as i32,
            time: "2026-12-18 09:39:00.000000+00:00".into(),
            lsn: "0/3000060".into(),
            name: "before 'deploy'".into(),
            ..Default::default()
        }
    }

    fn expected(
        hot_standby: &str,
        real: Option<(&str, &str)>,
        action: &str,
    ) -> Vec<(String, String)> {
        let text = |name: &str, value: &str| (name.to_string(), value.to_string());
        let mut all: Vec<(String, String)> = [
            (
                "data_directory",
                "/var/lib/lodestore-pitr/0123456789ab/data",
            ),
            ("hba_file", "/var/lib/lodestore-pitr/0123456789ab/hba.conf"),
            (
                "ident_file",
                "/var/lib/lodestore-pitr/0123456789ab/ident.conf",
            ),
            ("external_pid_file", ""),
            ("cluster_name", "lodestore-pitr"),
            ("port", "15432"),
            ("listen_addresses", "localhost"),
            (
                "unix_socket_directories",
                "/var/lib/lodestore-pitr/0123456789ab/run",
            ),
            ("unix_socket_permissions", "0700"),
            ("unix_socket_group", ""),
            ("archive_mode", "off"),
            ("archive_command", ""),
            ("archive_library", ""),
            ("archive_cleanup_command", ""),
            ("recovery_end_command", ""),
            ("primary_conninfo", ""),
            ("primary_slot_name", ""),
            ("synchronous_standby_names", ""),
            ("ssl", "off"),
            ("max_logical_replication_workers", "0"),
            ("recovery_min_apply_delay", "0"),
            ("max_standby_archive_delay", "30s"),
            (
                "restore_command",
                "test -e /var/lib/lodestore-pitr/0123456789ab/wal/%f || exit 1; \
                 cp /var/lib/lodestore-pitr/0123456789ab/wal/%f %p || exit 200",
            ),
            ("hot_standby", hot_standby),
            ("max_connections", "200"),
            ("max_worker_processes", "9"),
            ("max_wal_senders", "11"),
            ("max_prepared_transactions", "7"),
            ("max_locks_per_transaction", "65"),
            ("min_dynamic_shared_memory", "0"),
            ("wal_buffers", "-1"),
            ("autovacuum_work_mem", "-1"),
            ("maintenance_work_mem", "64MB"),
            ("max_wal_size", "1024MB"),
            ("min_wal_size", "80MB"),
            ("checkpoint_timeout", "5min"),
            ("wal_keep_size", "0"),
            ("ignore_invalid_pages", "off"),
            ("zero_damaged_pages", "off"),
            ("log_destination", "stderr"),
            ("logging_collector", "off"),
            ("lc_messages", "C"),
            ("log_min_messages", "warning"),
            ("log_error_verbosity", "default"),
            ("log_timezone", "UTC"),
            ("log_line_prefix", "%m [%p] %b: "),
            ("log_startup_progress_interval", "10s"),
            ("log_checkpoints", "on"),
            ("log_statement", "none"),
            ("log_min_duration_statement", "-1"),
            ("log_min_error_statement", "panic"),
            ("log_parameter_max_length_on_error", "0"),
            ("recovery_target", ""),
            ("recovery_target_time", ""),
            ("recovery_target_lsn", ""),
            ("recovery_target_name", ""),
            ("recovery_target_xid", ""),
        ]
        .map(|(n, v)| text(n, v))
        .into();
        all.extend(real.map(|(n, v)| text(n, v)));
        all.push(text("recovery_target_inclusive", "on"));
        all.push(text("recovery_target_timeline", "3"));
        all.push(text("recovery_target_action", action));
        all
    }

    #[test]
    fn settings_for_an_lsn_a_name_and_the_latest() {
        use PgPitrAction::{Pause, Promote};
        use PgPitrTargetKind::{Latest, Lsn, Name};
        for (kind, action, want) in [
            (
                Lsn,
                Pause,
                expected("on", Some(("recovery_target_lsn", "0/3000060")), "pause"),
            ),
            (
                Name,
                Pause,
                expected(
                    "on",
                    Some(("recovery_target_name", "before 'deploy'")),
                    "pause",
                ),
            ),
            // The end of the archive has no target and no pause.
            (Latest, Pause, expected("off", None, "promote")),
            (Latest, Promote, expected("off", None, "promote")),
        ] {
            let got = settings(&target(kind, action), &place(), &CONTROL);
            assert_eq!(got, want, "{kind:?} {action:?}");
        }
    }

    #[test]
    fn the_real_target_comes_after_every_empty_one() {
        for (kind, name, value) in [
            (PgPitrTargetKind::Immediate, "recovery_target", "immediate"),
            (
                PgPitrTargetKind::Time,
                "recovery_target_time",
                "2026-12-18 09:39:00.000000+00:00",
            ),
            (PgPitrTargetKind::Lsn, "recovery_target_lsn", "0/3000060"),
            (
                PgPitrTargetKind::Name,
                "recovery_target_name",
                "before 'deploy'",
            ),
        ] {
            let got = settings(&target(kind, PgPitrAction::Promote), &place(), &CONTROL);
            let real = got
                .iter()
                .position(|(n, v)| n == name && v == value)
                .unwrap_or_else(|| panic!("{kind:?}"));
            let last_empty = got
                .iter()
                .rposition(|(n, v)| n.starts_with("recovery_target") && v.is_empty())
                .unwrap();
            assert!(real > last_empty, "{kind:?}");
            assert!(
                got.contains(&("hot_standby".into(), "off".into())),
                "{kind:?}"
            );
        }
    }

    #[test]
    fn large_segments_raise_the_wal_limits() {
        let control = ControlData {
            wal_segment_size: 1 << 30,
            ..CONTROL
        };
        let got = settings(
            &target(PgPitrTargetKind::Lsn, PgPitrAction::Pause),
            &place(),
            &control,
        );
        assert!(got.contains(&("min_wal_size".into(), "2048MB".into())));
        assert!(got.contains(&("max_wal_size".into(), "4096MB".into())));
        assert_eq!(max_wal_bytes(16 << 20), 1 << 30);
    }

    #[test]
    fn argv_leaves_the_name_to_the_file() {
        let shared = [("shared_buffers", "128MB"), ("huge_pages", "off")];
        let full = settings(
            &target(PgPitrTargetKind::Name, PgPitrAction::Pause),
            &place(),
            &CONTROL,
        );
        let argv = argv_settings(&full, PgPitrTargetKind::Name);
        assert!(!argv.iter().any(|(n, _)| n.starts_with("recovery_target")));
        assert!(!argv.iter().any(|(_, v)| v.contains("deploy")));
        assert!(argv.contains(&("archive_mode".into(), "off".into())));

        let full = settings(
            &target(PgPitrTargetKind::Lsn, PgPitrAction::Pause),
            &place(),
            &CONTROL,
        );
        let argv = argv_settings(&full, PgPitrTargetKind::Lsn);
        assert_eq!(argv[..full.len()], full[..]);
        for (name, value) in shared {
            assert!(argv.contains(&(name.into(), value.into())));
            assert!(!full.iter().any(|(n, _)| n == name));
        }
    }

    #[test]
    fn controldata_is_read_by_its_labels() {
        let text = "\
pg_control version number:            1300
max_connections setting:              200
max_worker_processes setting:         9
max_wal_senders setting:              11
max_prepared_xacts setting:           7
max_locks_per_xact setting:           65
Bytes per WAL segment:                16777216
";
        assert_eq!(parse_controldata(text), Some(CONTROL));
        assert_eq!(
            parse_controldata(&text.replace("Bytes per WAL", "Bytes per")),
            None
        );
        assert_eq!(parse_controldata(&text.replace("16777216", "1000")), None);
    }

    /// As `DeescapeQuotedString` of PostgreSQL reads a quoted value.
    fn unquote(text: &str) -> String {
        let inner = &text[1..text.len() - 1];
        let mut chars = inner.chars();
        let mut out = String::new();
        while let Some(c) = chars.next() {
            match c {
                '\\' => out.push(chars.next().unwrap()),
                '\'' => {
                    assert_eq!(chars.next(), Some('\''), "a lone quote ends the value");
                    out.push('\'');
                }
                c => out.push(c),
            }
        }
        out
    }

    #[test]
    fn quote_conf_doubles_quotes_and_backslashes() {
        assert_eq!(quote_conf("a'b\\c").unwrap(), "'a''b\\\\c'");
        for bad in ["a\0", "a\nb", "a\rb"] {
            assert_eq!(quote_conf(bad), Err(BadValue));
        }
        assert_eq!(
            render_auto_conf(b"", &[("x".into(), "a\n".into())]),
            Err(BadValue)
        );
    }

    proptest! {
        #[test]
        fn quote_conf_reads_back(value in "[^\\x00-\\x1f]{0,80}") {
            let quoted = quote_conf(&value).unwrap();
            prop_assert!(!quoted.contains(['\n', '\r']));
            prop_assert_eq!(unquote(&quoted), value);
        }
    }

    #[test]
    fn includes_and_the_data_directory_are_removed() {
        let conf = b"a = 1\n\
            include '/etc/x.conf'\n  INCLUDE_DIR 'conf.d'\r\n\tInclude_If_Exists='y'\n\
            include'z'\ndata_directory = '/var/lib/postgresql/16/main'\n\
            # include 'kept, it is a comment'\nincluded = 1\nb = 'include'\n\xff = 2";
        assert_eq!(
            strip_includes(conf),
            b"a = 1\n# include 'kept, it is a comment'\nincluded = 1\nb = 'include'\n\xff = 2"
        );
    }

    #[test]
    fn auto_conf_ends_with_the_settings_of_the_copy() {
        let text = render_auto_conf(
            b"include 'x'\narchive_mode = 'on'",
            &[("archive_mode".into(), "off".into())],
        )
        .unwrap();
        assert_eq!(text, b"archive_mode = 'on'\narchive_mode = 'off'\n");
    }

    #[test]
    fn hba_trusts_only_the_socket() {
        assert_eq!(
            render_hba(),
            "local all all trust\n\
             host all all 127.0.0.1/32 scram-sha-256\n\
             host all all ::1/128 scram-sha-256\n"
        );
    }
}
