//! The restored PostgreSQL cluster runs in a transient systemd unit of its
//! own, so it outlives the agent and cannot write outside its directory.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// The programs and the marker of a running systemd. Only tests use others.
#[derive(Debug, Clone)]
pub struct Systemd {
    pub run: PathBuf,
    pub ctl: PathBuf,
    pub booted: PathBuf,
}

impl Default for Systemd {
    fn default() -> Self {
        Systemd {
            run: "systemd-run".into(),
            ctl: "systemctl".into(),
            booted: "/run/systemd/system".into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Launch {
    pub unit: String,
    pub dir: PathBuf,
    pub bin_dir: PathBuf,
    /// The name of the operating system account `postgres` runs as.
    pub account: String,
    /// The state directory of the agent, which the cluster must not see.
    pub hidden: PathBuf,
    pub settings: Vec<(String, String)>,
    pub systemd: Systemd,
}

pub fn unit_name(_job_id: &str) -> Option<String> {
    todo!()
}

pub fn confinement_args(_dir: &Path, _hidden: &Path) -> Vec<OsString> {
    todo!()
}

pub fn unit_args(_launch: &Launch) -> Vec<OsString> {
    todo!()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example() -> Launch {
        Launch {
            unit: "lodestore-pitr-0123456789ab".into(),
            dir: "/var/lib/lodestore-pitr/0123456789ab".into(),
            bin_dir: "/usr/lib/postgresql/16/bin".into(),
            account: "postgres".into(),
            hidden: "/var/lib/lodestore".into(),
            settings: vec![
                ("port".into(), "5499".into()),
                (
                    "restore_command".into(),
                    "cp /var/lib/lodestore-pitr/0123456789ab/wal/%f %p".into(),
                ),
            ],
            systemd: Systemd::default(),
        }
    }

    #[test]
    fn unit_args_is_the_expected_argv() {
        let expected = [
            "--unit=lodestore-pitr-0123456789ab",
            "--uid=postgres",
            "--quiet",
            "--property=KillMode=mixed",
            "--property=KillSignal=SIGINT",
            "--property=TimeoutStopSec=15s",
            "--property=ProtectSystem=strict",
            "--property=ProtectHome=read-only",
            "--property=ReadWritePaths=/var/lib/lodestore-pitr/0123456789ab",
            "--property=TemporaryFileSystem=/var/lib/lodestore:ro",
            "--property=PrivateTmp=yes",
            "--property=NoNewPrivileges=yes",
            "--property=MountFlags=private",
            "--property=OOMScoreAdjust=500",
            "--property=IOSchedulingPriority=7",
            "--property=StandardOutput=file:/var/lib/lodestore-pitr/0123456789ab/postgres.log",
            "--property=StandardError=inherit",
            "--",
            "/usr/lib/postgresql/16/bin/postgres",
            "-D",
            "/var/lib/lodestore-pitr/0123456789ab/data",
            "-c",
            "port=5499",
            "-c",
            "restore_command=cp /var/lib/lodestore-pitr/0123456789ab/wal/%f %p",
        ]
        .map(OsString::from);
        let launch = example();
        let args = unit_args(&launch);
        assert_eq!(args, expected);
        for arg in confinement_args(&launch.dir, &launch.hidden) {
            assert!(args.contains(&arg), "{arg:?}");
        }
        assert!(args.iter().all(|a| !a.as_encoded_bytes().contains(&b'$')));
    }

    #[test]
    fn unit_name_takes_the_random_end_of_the_job_id() {
        assert_eq!(
            unit_name("0190f0c2-1111-7abc-8def-0123456789ab").as_deref(),
            Some("lodestore-pitr-0123456789ab")
        );
        for bad in [
            "",
            "0123456789a",
            "0190f0c2-not-hex-at-all",
            "../0123456789ab",
        ] {
            assert_eq!(unit_name(bad), None, "{bad}");
        }
    }
}
