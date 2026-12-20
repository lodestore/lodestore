#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# End-to-end test of database backups and restores on a real database server.
#
#   scripts/db/e2e.sh --engine postgres:15|postgres:16|postgres:17|postgres:18|mysql:8.4|mariadb:10.11|mariadb:11.4|mariadb:11.8
#                     [--bin-dir DIR]
#
# Runs MinIO and the server on this machine and the agent as root inside the
# container of the database server, reaching it over the local socket like the
# agent on a real host. The images come from scripts/pins.env, by digest. With
# --bin-dir the binaries lodestore-server, lode and lodestore-agent (a static
# musl build) are taken from DIR; without it they are built here.
#
# For one engine it checks, in order:
#   - the policy of every database of the server gives one snapshot per database,
#     among them a database with a name full of quotes, and the facts of the snapshot;
#   - a restore into a new database leaves a copy equal to the source (PostgreSQL:
#     the schema as pg_dump writes it, a checksum of every table, sequences, large
#     objects, the owner and what PUBLIC may do; MySQL and MariaDB: SHOW CREATE of
#     every object, CHECKSUM TABLE, the default character set and collation);
#   - a restore under another name leaves the source untouched, the events of the
#     copy off, and the binary log with the events of the restore;
#   - the replacement of the live database: refused until agent.yaml allows it,
#     then equal to the source at the time of the snapshot, the changes made since
#     kept in _before_restore_*, a second replacement from the same snapshot, a
#     writer during the swap, a real kill -9 of the agent in the middle of it and a
#     SIGTERM that waits for the end of it; on MySQL also the two refusals that come before
#     any change (a schema with a MyISAM table under GTIDs, triggers of two collations);
#   - on MySQL and MariaDB, after every restore and replacement, also after the kill -9 and its
#     repair: no account lodestore_r_* is left, log_bin_trust_function_creators is what it was
#     before the first restore, no option file is left in db-restore, every command line of a
#     client under a load account names --defaults-file and no password, and the copy keeps the
#     DEFINER of every object of the source;
#   - the unfinished-restore record that keeps the next replacement away until
#     it is removed;
#   - the recovery from the bucket alone: server and agent stopped, `lode restore`,
#     then pg_restore or mysql as the guides say;
#   - the password of the credentials file is nowhere: not in /proc/*/cmdline of
#     the container while the jobs run, not in the logs, the job events and the
#     answers of the API; also with damaged credentials files.
# The first failed check stops the run with a message; containers and processes
# are always removed.
#
# Needs docker, curl, jq, sha256sum and, without --bin-dir, cargo with zig.
# Logs go to E2E_LOG_DIR (default target/db-e2e).
# shellcheck disable=SC2016
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
logs=${E2E_LOG_DIR:-$root/target/db-e2e}
work=$(mktemp -d)
bucket='db-e2e'
repo_name='db-e2e'
repo_password='db-e2e-repository-password'
admin_password='db-e2e-admin-password'
host=$(hostname -I | awk '{print $1}')
base=http://$host:8080
jar=$work/cookies
csrf=
engine=
bin_dir=
minio_pid=
server_pid=
sampler_pid=
writer_pid=
hold_pid=
trust_before=
ctr=db-e2e-$$
canary=lodestore-e2e-canary-$(head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n')
host_id=
repo_id=
declare -A snap

while [ $# -gt 0 ]; do
  case $1 in
    --engine) engine=${2:-}; shift 2 ;;
    --bin-dir) bin_dir=${2:-}; shift 2 ;;
    *) echo "usage: $0 --engine IMAGE [--bin-dir DIR]" >&2; exit 2 ;;
  esac
done
case $engine in
  postgres:*) kind=pg; flavor=postgres; dbs=3 ;;
  mysql:*) kind=my; flavor=mysql; dbs=2 ;;
  mariadb:*) kind=my; flavor=mariadb; dbs=2 ;;
  *) echo "usage: $0 --engine postgres:N|mysql:8.4|mariadb:N [--bin-dir DIR]" >&2; exit 2 ;;
esac
# shellcheck source=/dev/null
. "$root/scripts/pins.env"
pin=DB_E2E_IMAGE_$(printf '%s' "$engine" | tr 'a-z:.' 'A-Z__')
image=${!pin:-}
[ -n "$image" ] || { echo "no image for $engine in scripts/pins.env ($pin)" >&2; exit 2; }
arch=$(uname -m)
mkdir -p "$logs"
: >"$logs/cmdline.sample"

weird_pg="we\"ird 'db' =x"
weird_my='we`ird db'
if [ "$kind" = pg ]; then weird=$weird_pg; else weird=$weird_my; fi

cleanup() {
  local status=$?
  set +e
  if [ "$status" -ne 0 ]; then
    tail -n 60 "$logs/server.log" >&2 2>/dev/null
    docker exec "$ctr" cat /var/log/lodestore-agent.log >"$logs/agent.log" 2>&1
    tail -n 60 "$logs/agent.log" >&2
    docker logs "$ctr" >"$logs/db.log" 2>&1
  fi
  [ -z "$writer_pid" ] || kill "$writer_pid" 2>/dev/null
  [ -z "$hold_pid" ] || kill "$hold_pid" 2>/dev/null
  [ -z "$sampler_pid" ] || kill "$sampler_pid" 2>/dev/null
  [ -z "$server_pid" ] || kill "$server_pid" 2>/dev/null
  [ -z "$minio_pid" ] || kill "$minio_pid" 2>/dev/null
  docker rm -f -v "$ctr" >/dev/null 2>&1
  rm -rf "$work"
  exit "$status"
}
trap cleanup EXIT

fail() {
  echo "db e2e failed: $*" >&2
  exit 1
}

wait_for() {
  local what=$1
  shift
  for _ in $(seq "${WAIT:-60}"); do
    if "$@" >/dev/null 2>&1; then
      return 0
    fi
    sleep 2
  done
  fail "timed out waiting for $what"
}

random_hex() {
  head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'
}

api() {
  local method=$1 path=$2 body=${3:-}
  local args=(-sS --fail-with-body -X "$method" -b "$jar" -c "$jar" -H "x-csrf-token: $csrf")
  [ -z "$body" ] || args+=(-H 'content-type: application/json' --data "$body")
  curl "${args[@]}" "$base$path"
}

# Prints the status code and leaves the body in $work/resp.
http() {
  local args=(-sS -o "$work/resp" -w '%{http_code}' -X "$1" -b "$jar" -c "$jar" -H "x-csrf-token: $csrf")
  [ -z "${3:-}" ] || args+=(-H 'content-type: application/json' --data "$3")
  curl "${args[@]}" "$base$2"
}

step() {
  local started=$SECONDS
  echo "== $1 (at ${SECONDS}s)"
  "$@"
  echo "== $1 done in $((SECONDS - started))s"
}

build() {
  if [ -z "$bin_dir" ]; then
    (cd "$root" && cargo build --release --locked -p lodestore-server -p lode-cli)
    (cd "$root" && scripts/build-musl.sh "$work/dist" "$arch-unknown-linux-musl")
    bin_dir=$work/bin
    mkdir -p "$bin_dir"
    cp "$root/target/release/lodestore-server" "$root/target/release/lode" "$bin_dir/"
    cp "$work/dist/lodestore-agent-linux-$arch" "$bin_dir/lodestore-agent"
  fi
  bin_dir=$(cd "$bin_dir" && pwd)
  for f in lodestore-server lode lodestore-agent; do
    [ -x "$bin_dir/$f" ] || fail "$bin_dir/$f is missing"
  done
}

fetch_pinned() {
  local file=$1 url=$2 sha=$3 dir=$root/target/test-bin
  mkdir -p "$dir"
  [ -f "$dir/$file" ] || { curl -fsSL -o "$dir/$file.tmp" "$url" && mv "$dir/$file.tmp" "$dir/$file"; }
  echo "$sha  $dir/$file" | sha256sum --check --status || { rm -f "$dir/$file"; fail "sha256 mismatch for $file"; }
  chmod 0755 "$dir/$file"
}

start_storage() {
  local suffix=amd64 sha_minio=$MINIO_SHA256_LINUX_AMD64 sha_mc=$MC_SHA256_LINUX_AMD64
  if [ "$arch" = aarch64 ]; then
    suffix=arm64
    sha_minio=$MINIO_SHA256_LINUX_ARM64
    sha_mc=$MC_SHA256_LINUX_ARM64
  fi
  local minio=minio.linux-$suffix.$MINIO_RELEASE mc=mc.linux-$suffix.$MC_RELEASE
  fetch_pinned "$minio" "https://github.com/minio/minio/releases/download/$MINIO_RELEASE/$minio" "$sha_minio"
  fetch_pinned "$mc" "https://github.com/minio/mc/releases/download/$MC_RELEASE/$mc" "$sha_mc"
  minio_user=$(random_hex 8)
  minio_password=$(random_hex 16)
  mkdir -p "$work/minio" "$work/mc"
  MINIO_ROOT_USER=$minio_user MINIO_ROOT_PASSWORD=$minio_password \
    "$root/target/test-bin/$minio" server "$work/minio" --address 0.0.0.0:9000 \
    --console-address 127.0.0.1:9001 >"$logs/minio.log" 2>&1 &
  minio_pid=$!
  wait_for minio curl -fsS http://127.0.0.1:9000/minio/health/ready
  mc_bin=$work/mc-run
  printf '#!/bin/sh\nexec %s --config-dir %s --no-color "$@"\n' "$root/target/test-bin/$mc" "$work/mc" >"$mc_bin"
  chmod 0755 "$mc_bin"
  wait_for "mc alias" "$mc_bin" alias set e2e http://127.0.0.1:9000 "$minio_user" "$minio_password"
  "$mc_bin" mb "e2e/$bucket" >/dev/null
  "$mc_bin" version enable "e2e/$bucket" >/dev/null
}

start_server() {
  mkdir -p "$work/agents" "$work/server"
  install -m 0755 "$bin_dir/lodestore-agent" "$work/agents/lodestore-agent-linux-$arch"
  LODESTORE_DATA_DIR=$work/server LODESTORE_PUBLIC_URL=$base \
    LODESTORE_GRPC_PUBLIC_ADDRESS=$host:8443 LODESTORE_AGENT_DIR=$work/agents \
    LODESTORE_ADMIN_USERNAME=admin LODESTORE_ADMIN_PASSWORD=$admin_password \
    "$bin_dir/lodestore-server" >>"$logs/server.log" 2>&1 &
  server_pid=$!
  wait_for /healthz curl -fsS "$base/healthz"
  api POST /api/v1/auth/login "$(jq -n --arg p "$admin_password" '{username: "admin", password: $p}')" >/dev/null
  csrf=$(api GET /api/v1/auth/session | jq -r .csrf_token)
  [ -n "$csrf" ] && [ "$csrf" != null ] || fail "no csrf token"
}

create_repository() {
  local access secret commands draft started wizard key
  access=$(random_hex 8)
  secret=$(random_hex 16)
  commands=$(api GET "/api/v1/agent-policy?bucket=$bucket" | jq -r .minio_commands)
  commands=$(printf '%s\n' "$commands" | sed -e "s/ALIAS/e2e/g" -e "s/AGENT_ACCESS_KEY/$access/g" \
    -e "s/AGENT_SECRET_KEY/$secret/g" -e "s|^mc |$mc_bin |")
  (cd "$work" && bash -c "$commands") >/dev/null
  draft=$(jq -n --arg name "$repo_name" --arg bucket "$bucket" --arg endpoint "http://$host:9000" \
    --arg su "$minio_user" --arg sp "$minio_password" --arg au "$access" --arg ap "$secret" \
    '{name: $name,
      location: {backend: "s3", options: {bucket: $bucket, endpoint: $endpoint, path_style: "true"}},
      server_credentials: {access_key_id: $su, secret_access_key: $sp},
      agent_credentials: {access_key_id: $au, secret_access_key: $ap}}')
  started=$(api POST /api/v1/repositories/wizard "$draft")
  wizard=$(jq -r .wizard_id <<<"$started")
  key=$(jq -r .recovery_key <<<"$started")
  repo_id=$(api POST "/api/v1/repositories/wizard/$wizard/commit" \
    "$(jq -n --arg p "$repo_password" --arg k "${key##*-}" '{password: $p, recovery_key_last_group: $k}')" | jq -r .id)
  [ -n "$repo_id" ] && [ "$repo_id" != null ] || fail "the wizard did not return a repository id"
}

# ---- the container ----------------------------------------------------------

cx() {
  docker exec "$ctr" "$@"
}

cxi() {
  docker exec -i "$ctr" "$@"
}

# put_file PATH MODE: stdin becomes the file, owned by root.
put_file() {
  cxi sh -c 'umask 077; cat >"$1" && chown root:root "$1" && chmod "$2" "$1"' _ "$1" "$2"
}

# The conninfo that names the database whatever its name holds.
pgconn() {
  local name=${1//\\/\\\\}
  name=${name//\'/\\\'}
  printf "dbname='%s'" "$name"
}

# psql DB [args]: SQL on stdin, as the superuser of the cluster.
psqlx() {
  local db=$1
  shift
  cxi env PGOPTIONS='-c timezone=UTC' psql -X -qAt -v ON_ERROR_STOP=1 -U postgres -d "$(pgconn "$db")" "$@"
}

qid() {
  printf '`%s`' "${1//\`/\`\`}"
}

qstr() {
  printf "'%s'" "${1//\'/\'\'}"
}

# my_sql [mysql args]: SQL on stdin or in -e, as the administrator, tab separated without a header.
my_sql() {
  if [ "$flavor" = mysql ]; then
    cxi mysql --defaults-extra-file=/etc/lodestore/my.cnf --default-character-set=utf8mb4 -N -B "$@"
  else
    cxi mariadb -uroot --comments --default-character-set=utf8mb4 -N -B "$@"
  fi
}

sql() {
  if [ "$kind" = pg ]; then psqlx "$1" -c "$2"; else my_sql -e "$2"; fi
}

fixture() {
  awk -v want="$2" '/^-- @@@ /{on = ($3 == want); next} on' "$root/scripts/db/fixtures/$1"
}

start_database() {
  case $flavor in
    postgres)
      docker run -d --name "$ctr" -e POSTGRES_PASSWORD="$(random_hex 12)" "$image" >/dev/null
      wait_for postgres cx pg_isready -h 127.0.0.1 -U postgres
      ;;
    mysql)
      docker run -d --name "$ctr" -e MYSQL_ROOT_PASSWORD="$canary" "$image" \
        --log-bin --gtid-mode=ON --enforce-gtid-consistency=ON --event-scheduler=ON >/dev/null
      wait_for mysql docker exec -e MYSQL_PWD="$canary" "$ctr" mysqladmin --protocol=tcp -h127.0.0.1 -uroot ping
      ;;
    mariadb)
      docker run -d --name "$ctr" -e MARIADB_ALLOW_EMPTY_ROOT_PASSWORD=1 "$image" \
        --log-bin --event-scheduler=ON >/dev/null
      wait_for mariadb docker exec "$ctr" mariadb-admin --protocol=tcp -h127.0.0.1 -uroot ping
      ;;
  esac
  cx sh -c 'mkdir -p /etc/lodestore /var/lib/lodestore && chmod 0700 /etc/lodestore /var/lib/lodestore'
  mysql_socket=/run/mysqld/mysqld.sock
}

# agent.yaml for the engine; $1 = true allows the replacement of a live database.
write_agent_yaml() {
  {
    [ "${1:-false}" != true ] || printf 'restore:\n  allow_db_in_place: true\n'
    if [ "$kind" = pg ]; then
      printf 'databases:\n  postgres:\n    - {port: 5432, user: backup, password_file: /etc/lodestore/pgpass}\n'
    elif [ "$flavor" = mysql ]; then
      printf 'databases:\n  mysql:\n    - {socket: %s, options_file: /etc/lodestore/my.cnf}\n' "$mysql_socket"
    fi
  } | put_file /etc/lodestore/agent.yaml 0600
}

# The credentials file the agent signs in with, in its good state.
write_credentials() {
  if [ "$kind" = pg ]; then
    printf '*:*:*:backup:%s\n' "$canary" | put_file /etc/lodestore/pgpass 0600
  elif [ "$flavor" = mysql ]; then
    printf '[client]\nuser=root\npassword=%s\n' "$canary" | put_file /etc/lodestore/my.cnf 0600
  fi
}

shop_log_has_rows() {
  [ "$(my_sql -e 'SELECT COUNT(*) FROM shop.log')" -ge 1 ]
}

load_fixtures() {
  if [ "$kind" = pg ]; then
    printf "CREATE ROLE backup SUPERUSER LOGIN PASSWORD '%s';\n" "$canary" | psqlx postgres
    local hba
    hba=$(psqlx postgres -c 'SHOW hba_file')
    cxi sh -c 'f=$1; { echo "local all backup scram-sha-256"; cat "$f"; } >"$f.new" && cat "$f.new" >"$f" && rm "$f.new"' _ "$hba"
    psqlx postgres -c 'SELECT pg_reload_conf()' >/dev/null
    fixture postgres.sql cluster | psqlx postgres
    fixture postgres.sql shop | psqlx shop
    fixture postgres.sql weird | psqlx "$weird"
  else
    write_credentials
    my_sql -e 'SELECT 1' >/dev/null || fail "the administrator cannot sign in to the server"
    fixture mysql.sql shop | my_sql
    [ "$flavor" != mysql ] || fixture mysql.sql shop8 | my_sql
    fixture mysql.sql "shop_$flavor" | my_sql
    fixture mysql.sql weird | my_sql
    wait_for "the event of shop to run" shop_log_has_rows
    trust_before=$(my_sql -e 'SELECT @@GLOBAL.log_bin_trust_function_creators')
  fi
}

# ---- the agent --------------------------------------------------------------

install_agent() {
  docker cp "$bin_dir/lodestore-agent" "$ctr:/usr/local/bin/lodestore-agent"
  cx chmod 0755 /usr/local/bin/lodestore-agent
  write_credentials
  write_agent_yaml false
  local token
  token=$(api POST /api/v1/join-tokens "$(jq -n --arg r "$repo_id" \
    '{repository_id: $r, labels: [{key: "agent", value: "db-e2e"}]}')" | jq -r .token)
  docker exec -e LODESTORE_JOIN_TOKEN="$token" "$ctr" lodestore-agent enroll
  start_agent
  wait_for "the host to be online" host_online
  host_id=$(api GET /api/v1/hosts | jq -r '[.[] | select(.status == "online")][0].id')
}

host_online() {
  api GET /api/v1/hosts | jq -e '[.[] | select(.status == "online")] | length > 0'
}

start_agent() {
  docker exec -d -e RUST_LOG=info,lodestore_agent=debug "$ctr" sh -c \
    'echo $$ >/run/lodestore-agent.pid; exec /usr/local/bin/lodestore-agent run >>/var/log/lodestore-agent.log 2>&1'
  wait_for "the agent to start" cx sh -c 'kill -0 "$(cat /run/lodestore-agent.pid)"'
}

agent_alive() {
  cx sh -c 'kill -0 "$(cat /run/lodestore-agent.pid)"' 2>/dev/null
}

stop_agent() {
  cx sh -c 'kill -TERM "$(cat /run/lodestore-agent.pid)"' 2>/dev/null || true
  for _ in $(seq 60); do
    agent_alive || return 0
    sleep 1
  done
  fail "the agent did not stop"
}

restart_agent() {
  stop_agent
  start_agent
}

start_sampler() {
  docker exec "$ctr" sh -c 'while :; do grep -a . /proc/[0-9]*/cmdline 2>/dev/null | tr "\0" " "; echo; sleep 0.05; done' >>"$logs/cmdline.sample" 2>/dev/null &
  sampler_pid=$!
}

# ---- policies and jobs ------------------------------------------------------

job_state() {
  api GET "/api/v1/jobs/$1" | jq -r .state
}

# Waits for the end of a job and prints its state.
wait_end() {
  local n=${2:-900} s=
  for _ in $(seq "$n"); do
    s=$(job_state "$1")
    case $s in
      succeeded | warnings | failed | cancelled | interrupted) echo "$s"; return 0 ;;
    esac
    sleep 1
  done
  fail "job $1 did not end in ${n}s (state $s)"
}

show_job() {
  api GET "/api/v1/jobs/$1" | jq -c '{state, error_code, error_message, error_detail, restore_result}' >&2
  api GET "/api/v1/jobs/$1/events" | jq -c '.events[] | {level, kind, message}' >&2
}

wait_ok() {
  local state
  state=$(wait_end "$@")
  case $state in
    succeeded | warnings) ;;
    *) show_job "$1"; fail "job $1 ended as $state" ;;
  esac
}

create_policy() {
  local name=$1 type yaml
  type=postgres
  [ "$kind" = pg ] || type=mysql
  yaml=$(printf 'apiVersion: lodestore.io/v1alpha2\nkind: BackupPolicy\nmetadata:\n  name: %s\nspec:\n  repository: %s\n  selector:\n    matchLabels:\n      agent: db-e2e\n  source:\n    type: %s\n' "$name" "$repo_name" "$type")
  api POST /api/v1/policies "$(jq -n --arg y "$yaml" '{yaml: $y}')" >/dev/null
}

# run_policy NAME WANT: creates and runs the policy (a new policy is queued at once), waits until WANT jobs of this run have ended
# and leaves them in $work/jobs.json.
run_policy() {
  local name=$1 want=$2 since jobs n active
  since=$(($(date +%s%3N) - 5000))
  create_policy "$name"
  api POST "/api/v1/policies/$name/run" '{}' >/dev/null
  restart_agent
  for i in $(seq 400); do
    [ $((i % 30)) -ne 0 ] || echo "waiting for the jobs of $name: since $since, have ${n:-0}, active ${active:-?}; all jobs: $(api GET "/api/v1/jobs" 2>&1 | jq -c '[.items[] | {policy_name, state, queued_at}]' 2>&1)" >&2
    jobs=$(api GET "/api/v1/jobs?policy=$name" 2>>"$logs/api-errors.log" | jq -c --argjson s "$since" '[.items[] | select(.queued_at >= $s)]') || jobs='[]'
    n=$(jq length <<<"$jobs")
    active=$(jq '[.[] | select(.state | IN("succeeded", "warnings", "failed", "cancelled", "interrupted") | not)] | length' <<<"$jobs")
    if [ "$n" -ge "$want" ] && [ "$active" = 0 ]; then
      printf '%s' "$jobs" >"$work/jobs.json"
      return 0
    fi
    sleep 1
  done
  jq . <<<"$jobs" >&2
  fail "the jobs of policy $name did not end (want $want, have $n)"
}

all_jobs_ok() {
  local bad
  bad=$(jq -r '.[] | select(.state | IN("succeeded", "warnings") | not) | .id' "$work/jobs.json")
  [ -z "$bad" ] || { for j in $bad; do show_job "$j"; done; fail "jobs of the policy failed: $bad"; }
}

# snap[DATABASE] = the newest snapshot of it.
load_snaps() {
  local type=postgres id db
  [ "$kind" = pg ] || type=mysql
  snap=()
  for id in $(api GET "/api/v1/restore/snapshots?host=$host_id&source_type=$type&limit=200" |
    jq -r '.items | sort_by(.time) | .[].id'); do
    db=$(api GET "/api/v1/restore/snapshots/$id/database" | jq -r .database)
    snap[$db]=$id
  done
}

backup_all() {
  run_policy db-e2e "$dbs"
  all_jobs_ok
  load_snaps
  [ -n "${snap[shop]:-}" ] || fail "no snapshot of shop"
  [ -n "${snap[$weird]:-}" ] || fail "no snapshot of the database with the strange name"
  [ "${#snap[@]}" = "$dbs" ] || fail "expected $dbs snapshots, have ${#snap[@]}"
  api GET "/api/v1/restore/snapshots/${snap[shop]}/database" | tee "$work/facts-shop.json" | jq -c .
  fingerprint shop full >"$work/source-shop.fp"
}

hold() {
  echo "holding; the logs are in $logs" >&2
  sleep 3600 &
  wait $!
}

# ---- fingerprints -----------------------------------------------------------

# pg_fingerprint DB [full|nodb]: what a copy of the database must keep.
pg_fingerprint() {
  local db=$1 mode=${2:-}
  echo "== schema"
  cxi pg_dump -U postgres -s "$(pgconn "$db")" | grep -Ev '^--|^\\(un)?restrict '
  echo "== data"
  psqlx "$db" <<'SQL'
SELECT format('SELECT %L, count(*), md5(coalesce(string_agg(x::text, E''|'' ORDER BY x::text), ''''))::text FROM %s x', c.oid::regclass, c.oid::regclass)
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE c.relkind IN ('r', 'p') AND n.nspname NOT IN ('pg_catalog', 'information_schema') ORDER BY c.oid::regclass::text \gexec
SELECT 'sequence', schemaname, sequencename, last_value FROM pg_sequences ORDER BY 2, 3;
SELECT 'large object', m.oid, pg_get_userbyid(m.lomowner), md5(lo_get(m.oid)) FROM pg_largeobject_metadata m ORDER BY m.oid;
SQL
  if [ "$mode" != nodb ]; then
    psqlx postgres <<SQL
SELECT 'database', pg_get_userbyid(d.datdba),
  (SELECT count(*) FROM aclexplode(coalesce(d.datacl, acldefault('d', d.datdba))) a WHERE a.grantee = 0 AND a.privilege_type = 'CONNECT')
  FROM pg_database d WHERE d.datname = $(qstr_pg "$db");
SQL
  fi
  if [ "$mode" = full ]; then
    psqlx postgres <<SQL
SELECT 'properties', d.datconnlimit, d.datacl::text, coalesce(shobj_description(d.oid, 'pg_database'), ''),
  coalesce((SELECT s.setconfig::text FROM pg_db_role_setting s WHERE s.setdatabase = d.oid AND s.setrole = 0), '')
  FROM pg_database d WHERE d.datname = $(qstr_pg "$db");
SQL
  fi
}

qstr_pg() {
  local s=${1//\'/\'\'}
  printf "'%s'" "$s"
}

# my_fingerprint SCHEMA [norm]: SHOW CREATE of every object without the name of the
# schema, CHECKSUM TABLE and the character set; norm leaves out whether events are on, full the
# character set in which events were created, byhand the collation of the triggers and routines.
my_fingerprint() {
  # the lists are read on fd 3: my_sql runs docker exec -i, which would drain them from stdin
  local s=$1 mode=${2:-} q ql out='' t ty type name
  q=$(qid "$s")
  ql=$(qstr "$s")
  out+="schemata: $(my_sql -e "SELECT default_character_set_name, default_collation_name FROM information_schema.schemata WHERE schema_name = $ql")"$'\n'
  out+="columns: $(my_sql -e "SELECT table_name, column_name, column_type, character_set_name, collation_name FROM information_schema.columns WHERE table_schema = $ql ORDER BY 1, 2")"$'\n'
  while IFS=$'\t' read -r t ty <&3; do
    [ -n "$t" ] || continue
    if [ "$ty" = VIEW ]; then
      out+="view $t: $(my_sql -e "SHOW CREATE VIEW $q.$(qid "$t")")"$'\n'
    else
      out+="table $t: $(my_sql -e "SHOW CREATE TABLE $q.$(qid "$t")" | sed -E 's/ CHARACTER SET [a-z0-9_]+ COLLATE / COLLATE /g')"$'\n'
      out+="checksum $t: $(my_sql -e "CHECKSUM TABLE $q.$(qid "$t")" | cut -f 2)"$'\n'
    fi
  done 3< <(my_sql -e "SELECT table_name, table_type FROM information_schema.tables WHERE table_schema = $ql ORDER BY 1")
  while IFS=$'\t' read -r type name <&3; do
    [ -n "$type" ] || continue
    local rt
    rt=$(my_sql -e "SHOW CREATE $type $q.$(qid "$name")")
    # a schema loaded by hand has no say in the collation a routine was created under
    [[ $mode != *byhand* ]] || rt=$(sed -E 's/\t[^\t]*$//' <<<"$rt")
    out+="$type $name: $rt"$'\n'
  done 3< <(my_sql -e "SELECT routine_type, routine_name FROM information_schema.routines WHERE routine_schema = $ql ORDER BY 1, 2")
  while IFS=$'\t' read -r name <&3; do
    [ -n "$name" ] || continue
    local trg
    trg=$(my_sql -e "SHOW CREATE TRIGGER $q.$(qid "$name")" | sed -E 's/\t[^\t]*$//')
    # a schema loaded by hand has no say in the collation a trigger was created under
    [[ $mode != *byhand* ]] || trg=$(sed -E 's/\t[^\t]*$//' <<<"$trg")
    out+="trigger $name: $trg"$'\n'
  done 3< <(my_sql -e "SELECT trigger_name FROM information_schema.triggers WHERE trigger_schema = $ql ORDER BY 1")
  out+="trigger order: $(my_sql -e "SELECT event_object_table, action_timing, event_manipulation, action_order, trigger_name FROM information_schema.triggers WHERE trigger_schema = $ql ORDER BY 1, 2, 3, 4")"$'\n'
  while IFS=$'\t' read -r name <&3; do
    [ -n "$name" ] || continue
    local ev
    ev=$(my_sql -e "SHOW CREATE EVENT $q.$(qid "$name")")
    if [[ $mode == *norm* ]]; then
      ev=$(sed -E 's/ (ENABLE|DISABLE ON SLAVE|DISABLE ON REPLICA|DISABLE) DO / DO /' <<<"$ev")
    fi
    if [[ $mode == *full* ]]; then
      # a replacement re-creates events with the character set of its own session, so the two columns that name it are left out
      ev=$(sed -E 's/\t[^\t]*\t[^\t]*\t[^\t]*$//' <<<"$ev")
    fi
    out+="event $name: $ev"$'\n'
  done 3< <(my_sql -e "SELECT event_name FROM information_schema.events WHERE event_schema = $ql ORDER BY 1")
  printf '%s' "${out//"$q."/}"
}

fingerprint() {
  if [ "$kind" = pg ]; then pg_fingerprint "$@"; else my_fingerprint "$@"; fi
}

same() {
  local what=$1 a=$2 b=$3
  if [ "$a" != "$b" ]; then
    diff <(printf '%s\n' "$a") <(printf '%s\n' "$b") >&2 || true
    fail "$what differs from the source"
  fi
  echo "ok: $what equals the source"
}

# ---- restores ---------------------------------------------------------------

server_id_of() {
  api GET "/api/v1/restore/snapshots/$1/database/targets" | jq -r '[.targets[] | select(.is_source)][0].server_id'
}

# replace_oid_of SNAPSHOT: the oid of the live database a replacement would overwrite, as the targets list it.
replace_oid_of() {
  api GET "/api/v1/restore/snapshots/$1/database/targets" | jq -r '[.targets[] | select(.is_source)][0].replace_database.oid'
}

# restore_db SNAPSHOT MODE [NAME]: queues the restore and prints the job id.
restore_db() {
  local snapshot=$1 mode=$2 name=${3:-} oid='' body
  if [ "$mode" = replace ] && [ "$kind" = pg ]; then
    oid=$(replace_oid_of "$snapshot")
  fi
  body=$(jq -n --arg s "$snapshot" --arg h "$host_id" --arg v "$(server_id_of "$snapshot")" --arg m "$mode" --arg n "$name" --arg o "$oid" \
    '{snapshot_id: $s, target_host_id: $h, server_id: $v, mode: $m} + (if $n == "" then {} else {name: $n} end) + (if $o == "" then {} else {expected_oid: ($o | tonumber)} end)')
  api POST /api/v1/restores/database "$body" | jq -r .job_id
}

restore_new() {
  local job
  job=$(restore_db "$1" new "$2")
  wait_ok "$job"
}

# ---- steps ------------------------------------------------------------------

# MySQL and MariaDB: nothing of the account that loads a dump is left on the server, the flag the
# load may raise is what it was, and no option file with a password is left.
load_account_left() {
  [ "$kind" = my ] || return 0
  local left trust files
  left=$(my_sql -e "SELECT CONCAT(User, '@', Host) FROM mysql.user WHERE User LIKE 'lodestore\\_r\\_%'")
  [ -z "$left" ] || fail "after $1 the account that loads a dump is left: $left"
  trust=$(my_sql -e 'SELECT @@GLOBAL.log_bin_trust_function_creators')
  [ "$trust" = "$trust_before" ] || fail "after $1 log_bin_trust_function_creators is $trust, it was $trust_before"
  files=$(cx sh -c 'ls /var/lib/lodestore/db-restore/*.cnf 2>/dev/null' || true)
  [ -z "$files" ] || fail "after $1 an option file is left: $files"
  echo "ok: after $1 no load account, no option file, log_bin_trust_function_creators is $trust"
}

restore_into_new() {
  local src ghost='`gone`@`%`'
  src=$(fingerprint shop norm)
  [ "$flavor" != mariadb ] || ghost='`shop_role`'
  [ "$kind" = pg ] || grep -qF "DEFINER=$ghost" <<<"$src" || fail "the fingerprint of the source has no DEFINER=$ghost, so it cannot show that the copy keeps it"
  restore_new "${snap[shop]}" shop_restored
  same "shop_restored" "$src" "$(fingerprint shop_restored norm)"
  src=$(fingerprint "$weird" norm)
  restore_new "${snap[$weird]}" weird_restored
  same "weird_restored" "$src" "$(fingerprint weird_restored norm)"
  load_account_left "the restores into new schemas"
}

# The password is nowhere: the samples of /proc/*/cmdline, the logs, the events of the jobs and the API.
scan_canary() {
  local dir=$logs/scan id page n=1
  rm -rf "$dir"
  mkdir -p "$dir"
  cx cat /var/log/lodestore-agent.log >"$logs/agent.log"
  while :; do
    page=$(api GET "/api/v1/jobs?page=$n")
    for id in $(jq -r '.items[].id' <<<"$page"); do
      api GET "/api/v1/jobs/$id" >"$dir/job-$id.json" 2>/dev/null || true
      api GET "/api/v1/jobs/$id/events" >"$dir/events-$id.json" 2>/dev/null || true
    done
    [ "$(jq '.items | length' <<<"$page")" -ge 50 ] || break
    n=$((n + 1))
  done
  for id in "${snap[@]}"; do
    api GET "/api/v1/restore/snapshots/$id/database" >"$dir/facts-$id.json"
    api GET "/api/v1/restore/snapshots/$id/database/targets" >"$dir/targets-$id.json"
  done
  api GET /api/v1/hosts >"$dir/hosts.json"
  api GET "/api/v1/hosts/$host_id/sources" >"$dir/sources.json"
  [ -s "$logs/cmdline.sample" ] || fail "the sampler of /proc/*/cmdline saw nothing"
  if [ "$kind" = my ]; then
    local loads
    loads=$(grep -F -e '--user=lodestore_r_' "$logs/cmdline.sample" || true)
    [ -n "$loads" ] || fail "no command line of a client under a load account was sampled: the restores did not load as one"
    ! grep -vF -e '--defaults-file=' <<<"$loads" || fail "a client under a load account has no --defaults-file (lines above)"
    ! grep -E -e '--password|(^| )-p' <<<"$loads" || fail "a client under a load account has a password in its command line (lines above)"
    echo "ok: $(wc -l <<<"$loads") command lines of a client under a load account, each with --defaults-file and no password"
  fi
  if grep -rlF -- "$canary" "$logs"; then
    fail "the password of the credentials file is in the files above"
  fi
  echo "ok: the password is not in $(find "$dir" -type f | wc -l) API answers, the logs and $(wc -l <"$logs/cmdline.sample") /proc samples"
}

step_up() {
  api POST /api/v1/auth/step-up "$(jq -n --arg p "$admin_password" '{password: $p}')" >/dev/null
}

replace_allowed() {
  api GET "/api/v1/restore/snapshots/${snap[shop]}/database/targets" |
    jq -e '[.targets[] | select(.is_source)][0].replace_allowed' >/dev/null
}

# change_source: what happens to shop after the snapshot.
change_source() {
  if [ "$kind" = pg ]; then
    psqlx shop -c "UPDATE customers SET name = name || ' (changed)'; CREATE TABLE after_backup (x int); INSERT INTO after_backup VALUES (1)"
  else
    my_sql -e "UPDATE shop.customers SET name = CONCAT(name, ' (changed)'); CREATE TABLE shop.after_backup (x INT); INSERT INTO shop.after_backup VALUES (1)"
  fi
}

# has_marker DATABASE: the table made after the snapshot is there.
has_marker() {
  if [ "$kind" = pg ]; then
    [ "$(psqlx "$1" -c "SELECT to_regclass('public.after_backup') IS NOT NULL")" = t ]
  else
    [ "$(my_sql -e "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = $(qstr "$1") AND table_name = 'after_backup'")" = 1 ]
  fi
}

live_id() {
  if [ "$kind" = pg ]; then
    psqlx postgres -c "SELECT oid FROM pg_database WHERE datname = 'shop'"
  else
    my_sql -e "SELECT create_time FROM information_schema.tables WHERE table_schema = 'shop' AND table_name = 'customers'"
  fi
}

# The agent lists its databases every 5 minutes; a replacement made before that leaves the
# server with the old oid and the next replacement stops with db_target_changed. A restart lists at once.
refresh_listing() {
  restart_agent
  if [ "$kind" = pg ]; then
    wait_for "the new oid of shop in the listing" listing_has_oid "$(live_id)"
  else
    sleep 5
  fi
}

listing_has_oid() {
  [ "$(api GET "/api/v1/restore/snapshots/${snap[shop]}/database/targets" | jq -r '[.targets[] | select(.is_source)][0].replace_database.oid')" = "$1" ]
}

# replace_job: the job that replaces shop, after the step-up.
replace_job() {
  step_up
  restore_db "${snap[shop]}" replace
}

before_name() {
  api GET "/api/v1/jobs/$1" | jq -r '.restore_result.database.before_name'
}

start_writer() {
  (
    while :; do
      my_sql -e "INSERT INTO shop.orders (customer_id, total, note) VALUES (1, 1.00, 'writer')" >/dev/null 2>&1
    done
  ) &
  writer_pid=$!
}

stop_writer() {
  kill "$writer_pid" 2>/dev/null || true
  wait "$writer_pid" 2>/dev/null || true
  writer_pid=
}

# signal_at_swap SIGNAL STEPS: in the container, as fast as a shell can loop, sends SIGNAL to the
# agent as soon as the record of a replacement says one of STEPS (an alternation for grep -E):
# "swapping" for PostgreSQL, for MySQL and MariaDB the steps of the critical section. Prints
# "sent", the step it saw and whether the agent still lives 50 ms later, or "timeout".
signal_at_swap() {
  docker exec "$ctr" sh -c "n=0; while [ \$n -lt 300000 ]; do if grep -qsE '\"step\":\"($2)\"' /var/lib/lodestore/db-restore/*.json; then p=\$(cat /run/lodestore-agent.pid); kill -$1 \$p; echo sent; grep -hoE '\"step\":\"($2)\"' /var/lib/lodestore/db-restore/*.json | head -n 1 | cut -d'\"' -f4; sleep 0.05; if kill -0 \$p 2>/dev/null; then echo alive; else echo exited; fi; exit 0; fi; n=\$((n + 1)); done; echo timeout"
}

# hold_swap SECONDS (MySQL and MariaDB): a transaction that has read shop.orders and stays open for
# SECONDS, so that a replacement of shop waits on the table instead of passing its critical section in
# a few milliseconds. Returns when the transaction is open; term_flow waits for it to end.
hold_swap() {
  my_sql -e "START TRANSACTION; SELECT COUNT(*) FROM shop.orders; DO SLEEP($1); COMMIT" >/dev/null &
  hold_pid=$!
  wait_for "the reading transaction on shop.orders" hold_open
}

hold_open() {
  [ "$(my_sql -e "SELECT COUNT(*) FROM information_schema.processlist WHERE info LIKE 'DO SLEEP%'")" -ge 1 ]
}

replace_flow() {
  local source job job2 oid before before2 body confirmed=
  source=$(cat "$work/source-shop.fp")
  change_source
  step_up
  if [ "$kind" = pg ]; then
    confirmed=$(replace_oid_of "${snap[shop]}")
  fi
  body=$(jq -n --arg s "${snap[shop]}" --arg h "$host_id" --arg v "$(server_id_of "${snap[shop]}")" --arg o "$confirmed" \
    '{snapshot_id: $s, target_host_id: $h, server_id: $v, mode: "replace"} + (if $o == "" then {} else {expected_oid: ($o | tonumber)} end)')
  [ "$(http POST /api/v1/restores/database "$body")" = 400 ] && [ "$(jq -r .code "$work/resp")" = db_in_place_disabled ] ||
    { cat "$work/resp" >&2; fail "a replacement is not refused with db_in_place_disabled while agent.yaml does not allow it"; }
  echo "ok: db_in_place_disabled"
  write_agent_yaml true
  restart_agent
  wait_for "the host to offer the replacement" replace_allowed

  job=$(replace_job)
  wait_ok "$job"
  same "shop after the replacement" "$source" "$(fingerprint shop full)"
  before=$(before_name "$job")
  if [ "$kind" = pg ]; then
    [ "$(psqlx postgres -c "SELECT datallowconn FROM pg_database WHERE datname = $(qstr_pg "$before")")" = f ] ||
      fail "$before accepts connections"
    psqlx postgres -c "ALTER DATABASE \"$before\" WITH ALLOW_CONNECTIONS true"
  fi
  has_marker "$before" || fail "$before does not hold what shop got after the snapshot"
  echo "ok: $before holds the changes made after the snapshot"

  oid=$(live_id)
  refresh_listing
  [ "$kind" != my ] || start_writer
  job2=$(replace_job)
  wait_ok "$job2"
  [ "$kind" != my ] || stop_writer
  before2=$(before_name "$job2")
  [ -n "$before2" ] && [ "$before2" != "$before" ] || fail "the second replacement did not make a database of its own to keep ($before, $before2)"
  [ "$(live_id)" != "$oid" ] || fail "the second replacement left the same shop in place"
  echo "ok: the second replacement from the same snapshot replaced the current shop, kept as $before2"
  if [ "$kind" = pg ]; then
    same "shop after the second replacement" "$source" "$(fingerprint shop full)"
  else
    local untraced
    untraced=$(my_sql -e "SELECT (SELECT COUNT(*) FROM shop.orders WHERE note = 'writer' AND touched = 0) + (SELECT COUNT(*) FROM $(qid "$before2").orders WHERE note = 'writer' AND touched = 0)")
    echo "rows written during the swap: $(my_sql -e "SELECT COUNT(*) FROM $(qid "$before2").orders WHERE note = 'writer'") in $before2, $(my_sql -e "SELECT COUNT(*) FROM shop.orders WHERE note = 'writer'") in shop, $untraced without the trace of the trigger"
    if [ "$flavor" = mysql ]; then
      [ "$untraced" = 0 ] || fail "$untraced rows written during the swap have no trace of the trigger"
      echo "ok: every row written during the swap carries the trace of the trigger"
    fi
  fi
  load_account_left "the replacements"
}

# schema_names: every schema of the server by name.
schema_names() {
  my_sql -e "SELECT schema_name FROM information_schema.schemata ORDER BY 1"
}

# MySQL with GTIDs on: a schema with a MyISAM table cannot be replaced, and the replacement says
# so before it changes anything.
gtid_myisam_flow() {
  [ "$flavor" = mysql ] || return 0
  local job state code message fp schemata schemas
  refresh_listing
  fp=$(fingerprint "$weird" norm)
  schemata=$(my_sql -e "SELECT * FROM information_schema.schemata WHERE schema_name = $(qstr "$weird")")
  schemas=$(schema_names)
  for _ in 1 2; do
    step_up
    job=$(restore_db "${snap[$weird]}" replace)
    state=$(wait_end "$job" 300)
    api GET "/api/v1/jobs/$job" >"$work/gtid.json"
    code=$(jq -r '.error_code // ""' "$work/gtid.json")
    message=$(jq -r '.error_message // ""' "$work/gtid.json")
    [ "$state" = failed ] && [ "$code" = db_restore_failed ] || { show_job "$job"; fail "expected failed db_restore_failed, got $state $code"; }
    case $message in
      *1785*"is not touched"*) ;;
      *) fail "the refusal does not name error 1785 and say that the database is not touched: $message" ;;
    esac
    [ "$(my_sql -e "SELECT * FROM information_schema.schemata WHERE schema_name = $(qstr "$weird")")" = "$schemata" ] ||
      fail "the SCHEMATA row of the schema with the MyISAM table changed"
    same "the schema with the MyISAM table after the refused replacement" "$fp" "$(fingerprint "$weird" norm)"
    [ "$(schema_names)" = "$schemas" ] || fail "the refused replacement left a schema behind: $(schema_names)"
    [ -z "$(record_files)" ] || fail "the refused replacement left a record: $(record_files)"
  done
  echo "ok: the replacement of a schema with a MyISAM table stops before it changes anything ($(cut -c1-160 <<<"$message"))"
}

# MySQL: triggers of a schema made under two default collations cannot be put back while the tables
# are locked, so the replacement says so first and names them.
mixed_collation_flow() {
  [ "$flavor" = mysql ] || return 0
  local job state code message fp schemata schemas coll source
  source=$(cat "$work/source-shop.fp")
  refresh_listing
  coll=$(my_sql -e "SELECT default_collation_name FROM information_schema.schemata WHERE schema_name = 'shop'")
  my_sql -e "ALTER DATABASE shop COLLATE utf8mb4_0900_ai_ci; CREATE TRIGGER shop.mixed_extra BEFORE INSERT ON shop.log FOR EACH ROW SET @mixed = 1; ALTER DATABASE shop COLLATE $coll"
  fp=$(fingerprint shop full)
  schemata=$(my_sql -e "SELECT * FROM information_schema.schemata WHERE schema_name = 'shop'")
  schemas=$(schema_names)
  job=$(replace_job)
  state=$(wait_end "$job" 300)
  api GET "/api/v1/jobs/$job" >"$work/mixed.json"
  code=$(jq -r '.error_code // ""' "$work/mixed.json")
  message=$(jq -r '.error_message // ""' "$work/mixed.json")
  [ "$state" = failed ] && [ "$code" = db_restore_failed ] || { show_job "$job"; fail "expected failed db_restore_failed, got $state $code"; }
  case $message in
    *mixed_extra*orders_touch* | *orders_touch*mixed_extra*) ;;
    *) fail "the refusal does not name the two triggers: $message" ;;
  esac
  case $message in *"is not touched"*) ;; *) fail "the refusal does not say that shop is not touched: $message" ;; esac
  [ "$(my_sql -e "SELECT * FROM information_schema.schemata WHERE schema_name = 'shop'")" = "$schemata" ] || fail "the SCHEMATA row of shop changed"
  same "shop after the refused replacement" "$fp" "$(fingerprint shop full)"
  [ "$(schema_names)" = "$schemas" ] || fail "the refused replacement left a schema behind: $(schema_names)"
  [ -z "$(record_files)" ] || fail "the refused replacement left a record: $(record_files)"
  echo "ok: triggers of two collations stop the replacement before it changes anything ($(cut -c1-200 <<<"$message"))"
  my_sql -e "DROP TRIGGER shop.mixed_extra"
  job=$(replace_job)
  wait_ok "$job"
  same "shop after the replacement without the second collation" "$source" "$(fingerprint shop full)"
}

# interrupted_replace SIGNAL MYSQL_STEPS: starts a replacement of shop, signals the agent when the
# swap has reached one of the steps (an alternation for grep -E) and prints the job id; the agent is
# not started again.
interrupted_replace() {
  local watcher job out step=swapping
  [ "$kind" = pg ] || step=$2
  step_up
  signal_at_swap "$1" "$step" >"$work/signal.out" &
  watcher=$!
  job=$(restore_db "${snap[shop]}" replace)
  wait "$watcher"
  out=$(tr '\n' ' ' <"$work/signal.out")
  case $out in sent*) ;; *) fail "the swap of the replacement was not seen: $out" ;; esac
  echo "signal $1 sent to the agent ($out)" >&2
  printf '%s' "$job"
}

record_files() {
  cx sh -c 'ls /var/lib/lodestore/db-restore/ 2>/dev/null' || true
}

kill_flow() {
  local source job state code tables_before=0
  source=$(cat "$work/source-shop.fp")
  refresh_listing

  [ "$kind" = pg ] || tables_before=$(my_tables_total)
  job=$(interrupted_replace 9 triggers_dropped)
  start_agent
  state=$(wait_end "$job" 300)
  code=$(api GET "/api/v1/jobs/$job" | jq -r '.error_code // ""')
  echo "after kill -9: job $state $code; records: $(record_files | tr '\n' ' ')"
  show_job "$job"
  if [ "$kind" = pg ]; then
    case $state in
      succeeded) ;;
      interrupted) case $code in db_replace_interrupted | db_replace_incomplete) ;; *) fail "unexpected code $code" ;; esac ;;
      *) fail "the replacement ended as $state after kill -9" ;;
    esac
    wait_for "shop to accept connections" pg_shop_open
    local stray
    stray=$(psqlx postgres -c "SELECT datname FROM pg_database WHERE datname NOT IN ('postgres', 'shop', 'template0', 'template1', 'shop_restored', 'weird_restored', $(qstr_pg "$weird")) AND datname NOT LIKE 'shop\_before\_restore\_%'")
    [ -z "$stray" ] || fail "a temporary database is left: $stray"
    same "shop after kill -9" "$source" "$(fingerprint shop full)"
  else
    [ "$state" = interrupted ] && [ "$code" = db_replace_incomplete ] ||
      fail "expected the job to end interrupted with db_replace_incomplete, got $state $code"
    wait_for "the triggers to be put back" my_triggers_back
    [ "$(my_tables_total)" -ge "$tables_before" ] || fail "tables are gone: $(my_tables_total) of $tables_before are left"
    cx sh -c 'grep -l "\"keep\":true" /var/lib/lodestore/db-restore/*.json' >/dev/null || fail "the record of the unfinished replacement is not kept"
    cx sh -c 'ls /var/lib/lodestore/db-restore/*.sql' >/dev/null || fail "the journal is not kept"
    echo "ok: no table is lost, the triggers are back, the record and the journal are kept"
  fi
  load_account_left "kill -9 and the repair"
}

my_tables_total() {
  my_sql -e "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = 'shop' OR table_schema LIKE 'shop\\_%'"
}

# Every table orders of shop and of the newest shop_before_restore_* has its trigger.
my_triggers_back() {
  local newest missing
  newest=$(my_sql -e "SELECT MAX(schema_name) FROM information_schema.schemata WHERE schema_name LIKE 'shop\\_before\\_restore\\_%'")
  missing=$(my_sql -e "SELECT t.table_schema FROM information_schema.tables t WHERE t.table_name = 'orders' AND t.table_schema IN ('shop', '$newest') AND NOT EXISTS (SELECT 1 FROM information_schema.triggers g WHERE g.event_object_schema = t.table_schema AND g.event_object_table = 'orders')")
  [ -z "$missing" ]
}

pg_shop_open() {
  [ "$(psqlx postgres -c "SELECT datallowconn FROM pg_database WHERE datname = 'shop'")" = t ] &&
    [ "$(psqlx shop -c 'SELECT 1')" = 1 ]
}

# SIGTERM in the middle of the critical section of the replacement, which the agent has to finish.
# A release build has no test hooks, so the server itself makes the replacement wait: a transaction
# that has read shop.orders stays open for 20 seconds (less than the lock wait of the replacement),
# and the watcher takes any step of the critical section, not one short step. MySQL waits in the
# probe, a LOCK TABLES of the tables of both schemas that comes before the point of no return, and
# the record then says "locked". MariaDB takes no table lock before the point of no return (it has
# no probe and no LOCK TABLES), so its first wait is the DROP TRIGGER of "dropping_triggers", the
# point of no return itself, and the signal comes right after it. The checks are the same on both
# sides of the point. "moving" is no step to watch: it comes before the critical section, and a
# signal there cancels the replacement.
term_flow() {
  local source job state steps=swapping started
  source=$(cat "$work/source-shop.fp")
  refresh_listing
  if [ "$kind" = my ]; then
    steps='dropping_triggers|triggers_dropped|tables_renamed|triggers_created|tables_moved|objects_moved'
    [ "$flavor" = mariadb ] || steps="locked|probed|prepared|tables_locked|$steps"
    hold_swap 20
  fi
  started=$SECONDS
  job=$(interrupted_replace TERM "$steps")
  for _ in $(seq 120); do
    agent_alive || break
    sleep 1
  done
  ! agent_alive || fail "the agent did not exit after SIGTERM and the end of the replacement"
  echo "the agent exited $((SECONDS - started)) s after the replacement was queued"
  if [ -n "$hold_pid" ]; then
    wait "$hold_pid" 2>/dev/null || true
    hold_pid=
  fi
  sleep 5
  echo "the agent exited; five seconds later the server shows the job as $(job_state "$job")"
  start_agent
  state=$(wait_end "$job" 300)
  [ "$state" = succeeded ] || { show_job "$job"; fail "the replacement ended as $state after SIGTERM"; }
  same "shop after SIGTERM in the middle of the replacement" "$source" "$(fingerprint shop full)"
  load_account_left "SIGTERM in the middle of the replacement"
}

# A replacement that the agent could not finish leaves a record that keeps the next one away until
# somebody finishes it by hand and deletes the record.
pending_flow() {
  [ "$kind" = my ] || return 0
  local job state code message record temp
  job=$(replace_job)
  state=$(wait_end "$job" 120)
  api GET "/api/v1/jobs/$job" >"$work/pending.json"
  code=$(jq -r '.error_code // ""' "$work/pending.json")
  message=$(jq -r '.error_message // ""' "$work/pending.json")
  [ "$state" = failed ] && [ "$code" = db_restore_pending ] || { show_job "$job"; fail "expected failed db_restore_pending, got $state $code"; }
  case $message in *"/var/lib/lodestore/db-restore/"*.json*) ;; *) fail "the message does not name the record: $message" ;; esac
  echo "ok: db_restore_pending names the record"
  record=$(cx sh -c 'grep -l "\"keep\":true" /var/lib/lodestore/db-restore/*.json')
  temp=$(cx cat "$record" | jq -r .temp)
  my_sql -e "DROP DATABASE $(qid "$temp")"
  cx sh -c 'rm -f /var/lib/lodestore/db-restore/*'
  echo "ok: the record is finished by hand and deleted"
  load_account_left "the refused replacement"
}

# MySQL and MariaDB: the tables without transactions, the binary log of the server and the
# events and the character set of a schema that is restored under another name.
my_checks() {
  [ "$kind" = my ] || return 0
  local facts job schemata_before log_before gtid_before gtid_after last events state
  facts=$(api GET "/api/v1/restore/snapshots/${snap[$weird]}/database")
  jq -e '.non_transactional.total >= 1' <<<"$facts" >/dev/null || fail "the MyISAM table of the strange schema is not in its facts: $facts"
  state=$(jq -r --arg s "${snap[$weird]}" '.[] | select(.snapshot_id == $s) | .state' "$work/jobs.json")
  [ "$state" = warnings ] || fail "the backup of the schema with a MyISAM table ended as '$state', not warnings"
  echo "ok: the MyISAM table is in the facts of the snapshot and the job ends with warnings"
  jq -e '.binlog.state == "on" and (.binlog.file | length > 0) and (.binlog.pos > 0)' "$work/facts-shop.json" >/dev/null ||
    fail "the facts of the shop snapshot have no binary log position: $(cat "$work/facts-shop.json")"
  [ "$flavor" != mysql ] || jq -e '.binlog.gtid | length > 0' "$work/facts-shop.json" >/dev/null || fail "no GTID set in the facts of the MySQL snapshot"
  echo "ok: the facts carry the position of the binary log: $(jq -c .binlog "$work/facts-shop.json")"

  schemata_before=$(my_sql -e "SELECT * FROM information_schema.schemata WHERE schema_name = 'shop'")
  log_before=$(my_sql -e 'SELECT COUNT(*) FROM shop.log')
  [ "$flavor" != mysql ] || gtid_before=$(my_sql -e 'SELECT @@GLOBAL.gtid_executed')
  job=$(restore_db "${snap[shop]}" new shop_binlog)
  wait_ok "$job"
  load_account_left "the restore under another name"
  [ "$(my_sql -e "SELECT * FROM information_schema.schemata WHERE schema_name = 'shop'")" = "$schemata_before" ] ||
    fail "the SCHEMATA row of shop changed when it was restored under another name"
  [ "$(my_sql -e 'SELECT COUNT(*) FROM shop.log')" = "$log_before" ] || fail "the event of shop wrote while shop was restored under another name"
  events=$(my_sql -e "SELECT DISTINCT status FROM information_schema.events WHERE event_schema = 'shop_binlog'")
  case $events in DISABLED | *SLAVESIDE_DISABLED*) ;; *) fail "the events of the copy are '$events', not disabled" ;; esac
  echo "ok: the source schema and its event are untouched, the event of the copy is $events"
  if [ "$flavor" = mysql ]; then
    gtid_after=$(my_sql -e 'SELECT @@GLOBAL.gtid_executed')
    [ "$gtid_after" != "$gtid_before" ] || fail "gtid_executed did not grow with the restore ($gtid_after)"
    echo "ok: gtid_executed grew: $gtid_before -> $gtid_after"
  fi
  last=$(my_sql -e 'SHOW BINARY LOGS' | tail -n 1 | cut -f 1)
  [ "$(my_sql -e "SHOW BINLOG EVENTS IN '$last'" | grep -F shop_binlog | grep -c 'CREATE TABLE')" -ge 1 ] ||
    fail "the binary log $last has no CREATE TABLE of the restored schema: the restore did not write to the binary log"
  echo "ok: the binary log $last has the CREATE TABLE of the restored schema"
}

# The credentials file damaged in a way only the dump client trips over, so that the agent
# lists the server (and the job starts) and the dump then fails with the client's own message,
# which names the password in the file. The password must be nowhere afterwards.
write_bad_credentials() {
  case $1 in
    pgpass-wrong) printf '*:*:shop:backup:%s-wrong\n*:*:*:backup:%s\n' "$canary" "$canary" ;;
    pgpass-broken) printf 'this line is broken %s\n*:*:*:backup:%s\n' "$canary" "$canary" ;;
    pasword) printf '[client]\nuser=root\npassword=%s\n[mysqldump]\npasword=%s\n' "$canary" "$canary" ;;
    user) printf '[client]\nuser=root\npassword=%s\n[mysqldump]\nuser=%s\n' "$canary" "$canary" ;;
    ssl-mode) printf '[client]\nuser=root\npassword=%s\n[mysqldump]\nssl-mode=%s\n' "$canary" "$canary" ;;
  esac | put_file "$2" 0600
}

bad_credentials() {
  local variants file v jobs_failed
  if [ "$kind" = pg ]; then
    variants="pgpass-wrong pgpass-broken"
    file=/etc/lodestore/pgpass
  elif [ "$flavor" = mysql ]; then
    variants="pasword user ssl-mode"
    file=/etc/lodestore/my.cnf
  else
    return 0
  fi
  for v in $variants; do
    write_bad_credentials "$v" "$file"
    run_policy "db-e2e-bad-$v" "$dbs"
    jq -r '.[] | "\(.state) \(.error_code)"' "$work/jobs.json" | sort | uniq -c
    case $v in
      pgpass-broken) ;;
      *)
        jobs_failed=$(jq '[.[] | select(.state == "failed")] | length' "$work/jobs.json")
        [ "$jobs_failed" -ge 1 ] || fail "no backup job failed with the damaged credentials file ($v)"
        ;;
    esac
    for id in $(jq -r '.[] | select(.state == "failed") | .id' "$work/jobs.json"); do
      api GET "/api/v1/jobs/$id" | jq -r '.error_message // ""' | cut -c1-200
    done | sort | uniq -c | sed "s/^/  $v: /"
  done
  write_credentials
  restart_agent
}

# lode_by_hand ARGS: the command line of the guides, with the bucket and the password of the repository.
lode_by_hand() {
  AWS_ACCESS_KEY_ID=$minio_user AWS_SECRET_ACCESS_KEY=$minio_password AWS_REGION=us-east-1 \
    LODE_REPOSITORY="s3:http://$host:9000/$bucket" \
    "$bin_dir/lode" "$@" --password-file "$work/repository-key"
}

# The recovery from the bucket alone, by the commands of the guides: the server and the agent are
# stopped, `lode snapshots` names the snapshot of shop by its label and gives the key that `latest@`
# takes, `lode restore` reads the snapshot with the password of the repository, then pg_restore or
# mysql loads it into a new database, created with the character set and the collation that
# `lode snapshots --json` gives.
recover_by_hand() {
  local expect dir=$work/by-hand header charset collation target=shop_by_hand
  local type=postgres product=PostgreSQL line key label
  expect=$(if [ "$kind" = pg ]; then fingerprint shop nodb; else fingerprint shop "full norm byhand"; fi)
  stop_agent
  kill "$server_pid"
  wait "$server_pid" 2>/dev/null || true
  server_pid=
  printf '%s' "$repo_password" >"$work/repository-key"
  if [ "$kind" = my ]; then
    type=mysql
    product=MySQL
    [ "$flavor" != mariadb ] || product=MariaDB
  fi
  lode_by_hand snapshots --source-type "$type" | tee "$work/listing"
  line=$(grep "^${snap[shop]:0:8}  " "$work/listing") || fail "the listing of lode snapshots has no line for the snapshot of shop"
  label=${line##*  }
  case $label in
    "shop · $product "[0-9]*) ;;
    *) fail "the line of the snapshot of shop ends with the label \"$label\", not \"shop · $product N\": $line" ;;
  esac
  key=${line%  *}
  key=${key##*  }
  lode_by_hand ls "latest@$key" >/dev/null || fail "lode ls latest@$key failed"
  echo "ok: the listing names the snapshot of shop ($label) and the key $key, which latest@ takes"
  lode_by_hand restore "${snap[shop]}" --target "$dir"
  ls -l "$dir"
  docker cp "$dir" "$ctr:/root/by-hand"
  if [ "$kind" = pg ]; then
    cx createdb -U postgres shop_by_hand
    cx pg_restore -U postgres -d shop_by_hand /root/by-hand/database.dump
    same "shop_by_hand restored by hand" "$expect" "$(fingerprint shop_by_hand nodb)"
  else
    # database.sql carries no CREATE DATABASE: the default character set of the schema is named by
    # hand, from the signed record of the source that `lode snapshots --json` prints
    read -r charset collation < <(lode_by_hand snapshots --source-type mysql --json |
      jq -r --arg id "${snap[shop]:0:8}" '.snapshots[] | select(.short_id == $id) | .source_meta | [.charset, .collation] | @tsv')
    [ -n "$charset" ] && [ -n "$collation" ] || fail "source_meta of the snapshot of shop has no charset and collation"
    echo "ok: source_meta gives the schema $charset and $collation"
    # MariaDB keeps the schema in the names of a trigger that was made with it, so a dump with such a
    # trigger loads only where that schema is the one: shop is dropped and made again.
    if [ "$flavor" = mariadb ]; then
      my_sql -e "DROP DATABASE shop"
      target=shop
    fi
    my_sql -e "CREATE DATABASE $target CHARACTER SET $charset COLLATE $collation"
    my_sql "$target" <"$dir/database.sql"
    same "$target restored by hand" "$expect" "$(fingerprint "$target" "full norm byhand")"
    header=$(grep -m 1 -E '^-- CHANGE (REPLICATION SOURCE|MASTER) TO ' "$dir/database.sql")
    case $header in
      *"$(jq -r .binlog.file "$work/facts-shop.json")"*"$(jq -r .binlog.pos "$work/facts-shop.json")"*) ;;
      *) fail "the position in the header of database.sql ($header) is not the one in the facts ($(jq -c .binlog "$work/facts-shop.json"))" ;;
    esac
    echo "ok: the header of database.sql carries the position of the facts: $header"
  fi
}

# With E2E_LIB=1 the file only defines the functions and the settings of the engine, for a
# script that sources it with its own arguments and runs steps of its own.
[ -z "${E2E_LIB:-}" ] || return 0

steps=(build start_storage start_server create_repository start_database load_fixtures install_agent
  start_sampler backup_all restore_into_new my_checks replace_flow gtid_myisam_flow mixed_collation_flow kill_flow pending_flow term_flow bad_credentials scan_canary recover_by_hand)
[ -z "${E2E_STEPS:-}" ] || read -r -a steps <<<"$E2E_STEPS"
SECONDS=0
for name in "${steps[@]}"; do
  step "$name"
done
echo "db e2e ($engine) ok in ${SECONDS}s"
