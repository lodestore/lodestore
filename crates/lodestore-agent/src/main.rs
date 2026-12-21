use std::ffi::OsString;
use std::io::BufRead;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};
use lodestore_agent::update::switch::Systemd;
use lodestore_agent::{AgentError, EnrollArgs, NetOptions, Paths, RunArgs};
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(name = "lodestore-agent", about = "Lodestore host agent")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct DirArgs {
    #[arg(long, default_value = "/etc/lodestore")]
    config_dir: PathBuf,
    #[arg(long, default_value = "/var/lib/lodestore")]
    state_dir: PathBuf,
}

impl DirArgs {
    fn paths(self) -> Paths {
        Paths {
            config_dir: self.config_dir,
            state_dir: self.state_dir,
        }
    }
}

#[derive(Subcommand)]
enum Command {
    Enroll {
        #[command(flatten)]
        dirs: DirArgs,
        #[arg(long)]
        hostname: Option<String>,
        #[arg(long = "ca-bundle")]
        ca_bundle: Option<PathBuf>,
        #[arg(long = "previous-agent-id", env = "LODESTORE_PREVIOUS_AGENT_ID")]
        previous_agent_id: Option<String>,
    },
    Run {
        #[command(flatten)]
        dirs: DirArgs,
    },
    Version,
    UpdateRollback {
        #[command(flatten)]
        dirs: DirArgs,
        #[arg(long)]
        exe: PathBuf,
    },
    /// The `archive_command` of a PostgreSQL cluster: hands one WAL file to the
    /// agent.
    WalArchive {
        #[arg(long, hide = true)]
        socket: Option<PathBuf>,
        /// `%p` of `archive_command`.
        path: OsString,
        /// `%f` of `archive_command`.
        name: OsString,
    },
    /// Proxmox VE node setup.
    Pve {
        #[command(subcommand)]
        command: PveCommand,
    },
}

#[derive(Subcommand)]
enum PveCommand {
    /// Install the Lodestore storage plugin and backup provider on this node
    /// and add the `lodestore` storage once every node of the cluster has them.
    Install {
        #[arg(long, default_value = "/etc/lodestore")]
        config_dir: PathBuf,
        /// Allow restoring a container over an existing one on this node.
        #[arg(long)]
        allow_guest_in_place: bool,
        /// The storage fleecing of virtual machine backups uses on this node;
        /// it must have the content type images.
        #[arg(long, value_name = "STORAGE")]
        fleecing_storage: Option<String>,
        /// How long to wait for the other nodes of the cluster.
        #[arg(long, default_value_t = 600)]
        wait_seconds: u64,
    },
}

fn pve(command: PveCommand) -> ExitCode {
    use lodestore_agent::pve::install::{InstallOptions, InstallRoots, System, install};
    let PveCommand::Install {
        config_dir,
        allow_guest_in_place,
        fleecing_storage,
        wait_seconds,
    } = command;
    if !rustix::process::geteuid().is_root() {
        eprintln!("lodestore-agent pve install must run as root");
        return ExitCode::from(2);
    }
    let roots = InstallRoots {
        agent_yaml: Paths {
            config_dir,
            ..Paths::default()
        }
        .agent_yaml(),
        ..InstallRoots::default()
    };
    let options = InstallOptions {
        allow_guest_in_place,
        fleecing_storage,
        wait: Duration::from_secs(wait_seconds),
    };
    match install(&roots, &options, &System, &mut std::io::stdout()) {
        Ok(_) => {
            println!("the lodestore storage is ready on every node");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(e.exit_code())
        }
    }
}

fn read_token() -> Result<String, AgentError> {
    if let Ok(token) = std::env::var("LODESTORE_JOIN_TOKEN") {
        return Ok(token);
    }
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    if line.trim().is_empty() {
        return Err(AgentError::InvalidToken(
            "set LODESTORE_JOIN_TOKEN or pass the token on the first line of stdin".into(),
        ));
    }
    Ok(line)
}

async fn shutdown_on_signal(token: CancellationToken) {
    use tokio::signal::unix::{SignalKind, signal};
    let Ok(mut term) = signal(SignalKind::terminate()) else {
        return;
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
    token.cancel();
}

async fn execute(command: Command) -> Result<(), AgentError> {
    match command {
        Command::Version => {
            println!("lodestore-agent {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Command::Enroll {
            dirs,
            hostname,
            ca_bundle,
            previous_agent_id,
        } => {
            let args = EnrollArgs {
                token: read_token()?,
                paths: dirs.paths(),
                hostname,
                net: NetOptions {
                    ca_bundle,
                    ..NetOptions::from_env()
                },
            };
            let enrolled = match previous_agent_id.filter(|id| !id.is_empty()) {
                Some(id) => lodestore_agent::enroll_with_previous(args, &id).await?,
                None => lodestore_agent::enroll(args).await?,
            };
            println!("registered as {}", enrolled.agent_id);
            Ok(())
        }
        Command::UpdateRollback { dirs, exe } => {
            let paths = dirs.paths();
            let rolled = lodestore_agent::update::guard::rollback(&paths, &exe, &Systemd, |p| {
                format!(
                    "The new version did not connect within 2 min. Running {} again.",
                    p.previous_version
                )
            })?;
            if rolled {
                println!("rolled back");
            }
            Ok(())
        }
        Command::Pve { .. } | Command::WalArchive { .. } => {
            unreachable!("handled before the runtime starts")
        }
        Command::Run { dirs } => {
            let shutdown = CancellationToken::new();
            tokio::spawn(shutdown_on_signal(shutdown.clone()));
            lodestore_agent::run(RunArgs {
                paths: dirs.paths(),
                net: NetOptions::from_env(),
                heartbeat: Duration::from_secs(15),
                shutdown,
            })
            .await
        }
    }
}

const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
}

/// A blocking thread stuck in a hung FUSE read cannot be stopped; waiting for
/// it would keep a stopping agent alive until systemd kills it.
fn finish(runtime: tokio::runtime::Runtime, grace: Duration) {
    runtime.shutdown_timeout(grace);
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    // The archive helper runs under the database's account on every segment:
    // no logger, no configuration, no runtime.
    if let Command::WalArchive { socket, path, name } = cli.command {
        let socket = socket.unwrap_or_else(|| PathBuf::from(lodestore_agent::wal::WAL_SOCKET));
        return lodestore_agent::wal::helper::run(&socket, &path, &name);
    }
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    if let Command::Pve { command } = cli.command {
        return pve(command);
    }
    let runtime = match runtime() {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(execute(cli.command));
    finish(runtime, SHUTDOWN_GRACE);
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(e.exit_code())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::{finish, runtime};

    #[test]
    fn runtime_shutdown_does_not_wait_for_a_hung_blocking_task() {
        let runtime = runtime().unwrap();
        runtime.spawn_blocking(|| std::thread::sleep(Duration::from_secs(30)));
        let started = Instant::now();
        finish(runtime, Duration::from_millis(200));
        assert!(started.elapsed() < Duration::from_secs(2));
    }
}
