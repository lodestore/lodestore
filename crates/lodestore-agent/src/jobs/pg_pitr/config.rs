//! The configuration of a restored copy: it replays up to the target and
//! touches nothing of the cluster it was copied from.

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

pub fn max_wal_bytes(_segment: u64) -> u64 {
    todo!()
}

pub fn parse_controldata(_text: &str) -> Option<ControlData> {
    todo!()
}

pub fn settings(
    _target: &PgPitrTarget,
    _place: &Place,
    _control: &ControlData,
) -> Vec<(String, String)> {
    todo!()
}

pub fn argv_settings(
    _settings: &[(String, String)],
    _kind: PgPitrTargetKind,
) -> Vec<(String, String)> {
    todo!()
}

pub fn quote_conf(_value: &str) -> Result<String, BadValue> {
    todo!()
}

pub fn render_auto_conf(
    _existing: &[u8],
    _settings: &[(String, String)],
) -> Result<Vec<u8>, BadValue> {
    todo!()
}

pub fn render_hba() -> &'static str {
    todo!()
}

pub fn strip_includes(_conf: &[u8]) -> Vec<u8> {
    todo!()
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

    fn expected(hot_standby: &str, real: Option<(&str, &str)>, action: &str) -> Vec<(String, String)> {
        let text = |name: &str, value: &str| (name.to_string(), value.to_string());
        let mut all: Vec<(String, String)> = [
            ("data_directory", "/var/lib/lodestore-pitr/0123456789ab/data"),
            ("hba_file", "/var/lib/lodestore-pitr/0123456789ab/hba.conf"),
            ("ident_file", "/var/lib/lodestore-pitr/0123456789ab/ident.conf"),
            ("external_pid_file", ""),
            ("cluster_name", "lodestore-pitr"),
            ("port", "15432"),
            ("listen_addresses", "localhost"),
            ("unix_socket_directories", "/var/lib/lodestore-pitr/0123456789ab/run"),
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
            (Lsn, Pause, expected("on", Some(("recovery_target_lsn", "0/3000060")), "pause")),
            (Name, Pause, expected("on", Some(("recovery_target_name", "before 'deploy'")), "pause")),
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
            (PgPitrTargetKind::Time, "recovery_target_time", "2026-12-18 09:39:00.000000+00:00"),
            (PgPitrTargetKind::Lsn, "recovery_target_lsn", "0/3000060"),
            (PgPitrTargetKind::Name, "recovery_target_name", "before 'deploy'"),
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
            assert!(got.contains(&("hot_standby".into(), "off".into())), "{kind:?}");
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
        assert_eq!(parse_controldata(&text.replace("Bytes per WAL", "Bytes per")), None);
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
        assert_eq!(render_auto_conf(b"", &[("x".into(), "a\n".into())]), Err(BadValue));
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
