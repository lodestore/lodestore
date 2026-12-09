//! A MySQL or MariaDB server in a Docker container, from an image pinned by
//! digest, with the clients of that image: tests run the real `mysql` or
//! `mariadb` client and dump client against it. The container has no network
//! and no published port; everything goes through `docker exec`.

use std::io::Write as _;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

pub const IMAGE_MYSQL_8_4: &str =
    "mysql:8.4@sha256:8c233bad33d520a7aae1c1e619c3a9775f4a1ba2d463d692fada04ec7f40be00";
pub const IMAGE_MARIADB_10_11: &str =
    "mariadb:10.11@sha256:aed943ea1f5904cc600bc1459fb25fe09b1a4cf76b6c1ef9a65af57a8b9f1738";
pub const IMAGE_MARIADB_11_4: &str =
    "mariadb:11.4@sha256:221c31c85c2243416cd7067326bc803694243bcf1d1edd3e655bee3e3124a476";
pub const IMAGE_MARIADB_11_8: &str =
    "mariadb:11.8@sha256:f9c8e1499321d4fef75cd16828bfa6e64a108710ab50c27a27e27812f22afc24";

/// The four images of the end-to-end matrix.
pub const MATRIX: [&str; 4] = [
    IMAGE_MYSQL_8_4,
    IMAGE_MARIADB_10_11,
    IMAGE_MARIADB_11_4,
    IMAGE_MARIADB_11_8,
];

fn docker(args: &[&str]) -> Output {
    Command::new("docker")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("database tests need Docker: `docker` was not found")
}

fn pipe_through(mut command: Command, stdin: &[u8]) -> Output {
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().expect("run docker exec");
    let mut pipe = child.stdin.take().expect("client stdin");
    let script = stdin.to_vec();
    let feeder = std::thread::spawn(move || {
        let _ = pipe.write_all(&script);
    });
    let out = child.wait_with_output().expect("wait for the client");
    let _ = feeder.join();
    out
}

pub struct Engine {
    container: String,
    mariadb: bool,
}

impl Engine {
    /// Starts the image with `server_args` after its entrypoint and waits
    /// until the server that stays up answers.
    pub fn start(image: &str, server_args: &[&str]) -> Engine {
        let mariadb = image.starts_with("mariadb");
        let mut suffix = [0u8; 4];
        getrandom::fill(&mut suffix).expect("random container suffix");
        let container = format!(
            "lodestore-db-{}-{}",
            std::process::id(),
            data_encoding::HEXLOWER.encode(&suffix)
        );
        let password = if mariadb {
            "MARIADB_ALLOW_EMPTY_ROOT_PASSWORD=1"
        } else {
            "MYSQL_ALLOW_EMPTY_PASSWORD=1"
        };
        let mut args = vec![
            "run",
            "-d",
            "--network",
            "none",
            "--name",
            &container,
            "-e",
            password,
            image,
        ];
        args.extend_from_slice(server_args);
        let started = docker(&args);
        assert!(
            started.status.success(),
            "docker run {image}: {}",
            String::from_utf8_lossy(&started.stderr)
        );
        let engine = Engine { container, mariadb };
        engine.wait_ready();
        engine
    }

    fn wait_ready(&self) {
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            // The entrypoint starts a server without a port first and then
            // restarts it; only the second one listens on 3306.
            let logs = docker(&["logs", &self.container]);
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&logs.stdout),
                String::from_utf8_lossy(&logs.stderr)
            );
            if text.contains("ready for connections") && text.contains("port: 3306") {
                let answered = self.client(b"select 1", &["--batch"]);
                if answered.status.success() {
                    return;
                }
            }
            assert!(
                Instant::now() < deadline,
                "the database server did not come up:\n{text}"
            );
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    /// The server is MariaDB; its clients are `mariadb` and `mariadb-dump`.
    pub fn mariadb(&self) -> bool {
        self.mariadb
    }

    fn tool(&self, mysql: &str, mariadb: &str) -> String {
        (if self.mariadb { mariadb } else { mysql }).to_string()
    }

    /// The client of the image as root over the socket, `stdin` as its script.
    pub fn client(&self, stdin: &[u8], args: &[&str]) -> Output {
        let client = self.tool("mysql", "mariadb");
        let mut command = Command::new("docker");
        command
            .args(["exec", "-i", &self.container, &client, "-uroot"])
            .args(args);
        pipe_through(command, stdin)
    }

    /// The client of the image as `user` over the socket, `stdin` as its
    /// script. The password goes into an option file made inside the
    /// container from the first two lines of the input, never into an
    /// argument of a process of the host; the file is gone when the client is.
    pub fn client_as(&self, user: &str, password: &str, stdin: &[u8], args: &[&str]) -> Output {
        let client = self.tool("mysql", "mariadb");
        let script = "umask 077; f=$(mktemp) || exit 125; IFS= read -r a; IFS= read -r b; printf '%s\\n%s\\n' \"$a\" \"$b\" > \"$f\"; c=$1; shift; \"$c\" --defaults-file=\"$f\" \"$@\"; rc=$?; rm -f \"$f\"; exit $rc";
        let mut command = Command::new("docker");
        command
            .args([
                "exec",
                "-i",
                &self.container,
                "sh",
                "-c",
                script,
                "sh",
                &client,
            ])
            .arg("--protocol=socket")
            .arg(format!("--user={user}"))
            .args(args);
        let mut input = format!("[client]\npassword={password}\n").into_bytes();
        input.extend_from_slice(stdin);
        pipe_through(command, &input)
    }

    /// The dump client of the image with `args` after the login.
    pub fn dump(&self, args: &[&str]) -> Vec<u8> {
        let tool = self.tool("mysqldump", "mariadb-dump");
        let out = docker(
            &["exec", &self.container, &tool, "-uroot"]
                .into_iter()
                .chain(args.iter().copied())
                .collect::<Vec<_>>(),
        );
        assert!(
            out.status.success(),
            "{tool}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    }

    /// The rows of `query`, tab separated, without a header; a failing query
    /// panics.
    pub fn sql(&self, query: &str) -> String {
        let out = self.client(
            query.as_bytes(),
            &[
                "--batch",
                "--skip-column-names",
                "--default-character-set=utf8mb4",
            ],
        );
        assert!(
            out.status.success(),
            "{query}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-fv", &self.container])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pins_env_matches_constants() {
        crate::assert_pinned("DB_E2E_IMAGE_MYSQL_8_4", IMAGE_MYSQL_8_4);
        crate::assert_pinned("DB_E2E_IMAGE_MARIADB_10_11", IMAGE_MARIADB_10_11);
        crate::assert_pinned("DB_E2E_IMAGE_MARIADB_11_4", IMAGE_MARIADB_11_4);
        crate::assert_pinned("DB_E2E_IMAGE_MARIADB_11_8", IMAGE_MARIADB_11_8);
    }
}
