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
#     SIGTERM that waits for the end of it;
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
  [ -z "$sampler_pid" ] || kill "$sampler_pid" 2>/dev/null
  [ -z "$server_pid" ] || kill "$server_pid" 2>/dev/null
  [ -z "$minio_pid" ] || kill "$minio_pid" 2>/dev/null
  docker rm -f "$ctr" >/dev/null 2>&1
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
    cxi mysql --defaults-extra-file=/etc/lodestore/my.cnf -N -B "$@"
  else
    cxi mariadb -uroot -N -B "$@"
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
  mysql_socket=/var/run/mysqld/mysqld.sock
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
    fixture mysql.sql weird | my_sql
    wait_for "the event of shop to run" shop_log_has_rows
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
  (
    while :; do
      docker exec "$ctr" sh -c 'cat /proc/[0-9]*/cmdline 2>/dev/null | tr "\0" " "; echo' >>"$logs/cmdline.sample" 2>/dev/null
      sleep 0.2
    done
  ) &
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

# run_policy NAME WANT: runs the policy, waits until WANT jobs of this run have ended
# and leaves them in $work/jobs.json.
run_policy() {
  local name=$1 want=$2 since jobs n active
  since=$(date +%s%3N)
  api POST "/api/v1/policies/$name/run" '{}' >/dev/null
  restart_agent
  for i in $(seq 900); do
    [ $((i % 30)) -ne 0 ] || echo "waiting for the jobs of $name: since $since, have ${n:-0}, active ${active:-?}" >&2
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
  create_policy db-e2e
  run_policy db-e2e "$dbs"
  all_jobs_ok
  load_snaps
  [ -n "${snap[shop]:-}" ] || fail "no snapshot of shop"
  [ -n "${snap[$weird]:-}" ] || fail "no snapshot of the database with the strange name"
  [ "${#snap[@]}" = "$dbs" ] || fail "expected $dbs snapshots, have ${#snap[@]}"
  api GET "/api/v1/restore/snapshots/${snap[shop]}/database" | tee "$work/facts-shop.json" | jq -c .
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
# schema, CHECKSUM TABLE and the character set; norm leaves out whether events are on.
my_fingerprint() {
  local s=$1 mode=${2:-} q ql out='' t ty type name
  q=$(qid "$s")
  ql=$(qstr "$s")
  out+="schemata: $(my_sql -e "SELECT default_character_set_name, default_collation_name FROM information_schema.schemata WHERE schema_name = $ql")"$'\n'
  while IFS=$'\t' read -r t ty; do
    [ -n "$t" ] || continue
    if [ "$ty" = VIEW ]; then
      out+="view $t: $(my_sql -e "SHOW CREATE VIEW $q.$(qid "$t")")"$'\n'
    else
      out+="table $t: $(my_sql -e "SHOW CREATE TABLE $q.$(qid "$t")")"$'\n'
      out+="checksum $t: $(my_sql -e "CHECKSUM TABLE $q.$(qid "$t")" | cut -f 2)"$'\n'
    fi
  done < <(my_sql -e "SELECT table_name, table_type FROM information_schema.tables WHERE table_schema = $ql ORDER BY 1")
  while IFS=$'\t' read -r type name; do
    [ -n "$type" ] || continue
    out+="$type $name: $(my_sql -e "SHOW CREATE $type $q.$(qid "$name")")"$'\n'
  done < <(my_sql -e "SELECT routine_type, routine_name FROM information_schema.routines WHERE routine_schema = $ql ORDER BY 1, 2")
  while IFS=$'\t' read -r name; do
    [ -n "$name" ] || continue
    out+="trigger $name: $(my_sql -e "SHOW CREATE TRIGGER $q.$(qid "$name")" | rev | cut -f 2- | rev)"$'\n'
  done < <(my_sql -e "SELECT trigger_name FROM information_schema.triggers WHERE trigger_schema = $ql ORDER BY 1")
  while IFS=$'\t' read -r name; do
    [ -n "$name" ] || continue
    local ev
    ev=$(my_sql -e "SHOW CREATE EVENT $q.$(qid "$name")")
    if [ "$mode" = norm ]; then
      ev=$(sed -E 's/ (ENABLE|DISABLE ON SLAVE|DISABLE ON REPLICA|DISABLE) DO / DO /' <<<"$ev")
    fi
    out+="event $name: $ev"$'\n'
  done < <(my_sql -e "SELECT event_name FROM information_schema.events WHERE event_schema = $ql ORDER BY 1")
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

# restore_db SNAPSHOT MODE [NAME]: queues the restore and prints the job id.
restore_db() {
  local snapshot=$1 mode=$2 name=${3:-} body
  body=$(jq -n --arg s "$snapshot" --arg h "$host_id" --arg v "$(server_id_of "$snapshot")" --arg m "$mode" --arg n "$name" \
    '{snapshot_id: $s, target_host_id: $h, server_id: $v, mode: $m} + (if $n == "" then {} else {name: $n} end)')
  api POST /api/v1/restores/database "$body" | jq -r .job_id
}

restore_new() {
  local job
  job=$(restore_db "$1" new "$2")
  wait_ok "$job"
}

# ---- steps ------------------------------------------------------------------

restore_into_new() {
  local src
  src=$(fingerprint shop)
  restore_new "${snap[shop]}" shop_restored
  same "shop_restored" "$src" "$(fingerprint shop_restored)"
  src=$(fingerprint "$weird")
  restore_new "${snap[$weird]}" weird_restored
  same "weird_restored" "$src" "$(fingerprint weird_restored)"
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
      api GET "/api/v1/jobs/$id" >"$dir/job-$id.json"
      api GET "/api/v1/jobs/$id/events" >"$dir/events-$id.json"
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
  if grep -rlF -- "$canary" "$logs"; then
    fail "the password of the credentials file is in the files above"
  fi
  echo "ok: the password is not in $(find "$dir" -type f | wc -l) API answers, the logs and $(wc -l <"$logs/cmdline.sample") /proc samples"
}

steps=(build start_storage start_server create_repository start_database load_fixtures install_agent
  start_sampler backup_all restore_into_new scan_canary)
[ -z "${E2E_STEPS:-}" ] || read -r -a steps <<<"$E2E_STEPS"
SECONDS=0
for name in "${steps[@]}"; do
  step "$name"
done
echo "db e2e ($engine) ok in ${SECONDS}s"
