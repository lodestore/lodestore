#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# End-to-end test of physical PostgreSQL backups and the WAL archive on a real server.
#
#   scripts/db/physical-e2e.sh --version 15|16|17|18 --part A|B|C|P|Q [--bin-dir DIR]
#
# Uses the functions of scripts/db/e2e.sh (sourced with E2E_LIB=1): MinIO and the server run
# on this machine, the agent runs as root inside the container of PostgreSQL. The image comes
# from scripts/pins.env, by digest. The cluster keeps its pg_wal outside the data directory
# (POSTGRES_INITDB_WALDIR, on a 512 MiB tmpfs in part B) and has a tablespace; archive_timeout
# is 10s. Parts A, B, P and Q (Q on 18 alone) run on every pull request; part C (waits more than
# five minutes) and Q on 15 to 17 only on a schedule.
#
# Part A:
#   1 the first base backup fails with pg_archive_not_configured; the ALTER SYSTEM lines of the
#     error are applied as they are and PostgreSQL restarted; the next base is green only after
#     the WAL batch with its end segment and .backup file is committed, its tree holds
#     data/backup_label, an empty data/pg_wal/ and the tablespace, and the recovery window
#     reaches past the last row, with max_target_lsn the start of the segment before its last;
#   2 the agent stopped for less than 90 s while WAL is written: no gap afterwards;
#   3 the server stopped while WAL is written: the spool grows, then drains without a gap;
#   4 the archive helper run by hand: the same file again exits 0, a changed byte exits 1 and
#     raises wal_archive_conflict;
#   5 retention keepLast: 1 keeps the WAL from the oldest base on, and deleting a batch of it
#     answers 409 wal_held_by_base;
#   6 a policy without a schedule (turned off) still takes WAL batches and starts no base.
# Part B:
#   7 the WAL socket closed by its mode while the agent runs: wal_archive_failing, resolved
#     once the socket opens again, and no gap;
#   8 pg_wal on the tmpfs filled while the socket is closed: pg_wal_size;
#   9 archive_command = '/bin/true' for a few segments: a missing_segment gap in the window,
#     wal_chain_gap after the grace, and a new base starts a new interval after the gap;
#  10 pg_hba.conf refuses the agent's login and the agent restarts: WAL is still taken, the
#     archive facts carry unavailable_reason and wal_archive_failing names the unreadable status.
# Part C:
#  11 the agent stopped longer than alerts.offline_after_s (300 s): agent_offline and no
#     wal_archive_failing; after the start the window has no gap.
# Part P runs the container privileged with systemd as its first process: the source cluster in
# a unit of its own and the agent put there by install.sh. Restores are asked of the API:
#  12 to an LSN (paused): the rows up to it and none after, in the tablespace too; the copy sees
#     everything read-only but its folder, outlives a restart of the agent with the same process,
#     and the commands of the job stop and remove it. Then to the end of the base backup and to
#     the end of the archive (open for writes). The source is the same after a restart of it, and
#     its archive grew by its own segments only;
#  13 across a CREATE TABLESPACE made after the base: refused with pitr_tablespace_outside, the
#     source and the files of that tablespace untouched; to a moment before it: restored.
# Part Q runs on the host of part P, autovacuum off, in this order:
#  18 the source moves to timeline 2: while the two timelines end in the same segment, a restore
#     without a timeline is refused; once timeline 2 goes on it is an ordinary failover, to the
#     latest position and to a position on either timeline;
#  14 the refusals of the server: the latest position before a hole (and the hole accepted by its
#     name), a position after what the window promises, in the hole, before the first base, a time
#     without offset; a .history file of a timeline with no WAL changes only the number the next
#     copy takes, until timeline 2 has WAL past that fork: then a restore needs the timeline;
#  15 two copies opened for writes from one base run side by side, on their own timelines, and
#     the source and its archive do not change;
#  16 a time after the last commit is red, and green once a later commit is archived;
#  17 of two restore points of one name the first is restored; an unknown name is red;
#  19 a file backup asked for during a restore waits in the queue and runs after it;
#  20 the recipe of the documentation for restoring without the server, its sh blocks run as they
#     are from the page with the server and the agent stopped, and four ways in which it must
#     start nothing: no pg_waldump, a damaged WAL file, CREATE TABLESPACE, no confinement.
#
# Each scenario prints its time against its budget, and its waits end at that budget. A part
# longer than 1500 s fails. The last line is "physical e2e (<version>, <part>) ok in <N>s".
# Logs go to E2E_LOG_DIR (default target/physical-e2e/<version>-<part>).
# shellcheck disable=SC2016,SC2154
set -euo pipefail

version=
part=
lib_args=()
while [ $# -gt 0 ]; do
  case $1 in
    --version) version=${2:-}; shift 2 ;;
    --part) part=${2:-}; shift 2 ;;
    --bin-dir) lib_args+=(--bin-dir "${2:-}"); shift 2 ;;
    *) echo "usage: $0 --version 15|16|17|18 --part A|B|C|P|Q [--bin-dir DIR]" >&2; exit 2 ;;
  esac
done
case $version in 15 | 16 | 17 | 18) ;; *) echo "usage: $0 --version 15|16|17|18 --part A|B|C|P|Q [--bin-dir DIR]" >&2; exit 2 ;; esac
case $part in A | B | C | P | Q) ;; *) echo "usage: $0 --version 15|16|17|18 --part A|B|C|P|Q [--bin-dir DIR]" >&2; exit 2 ;; esac

here=$(cd "$(dirname "$0")" && pwd)
export E2E_LOG_DIR=${E2E_LOG_DIR:-$here/../../target/physical-e2e/$version-$part}
# shellcheck disable=SC2034
E2E_LIB=1
# shellcheck source=scripts/db/e2e.sh disable=SC1091
. "$here/e2e.sh" --engine "postgres:$version" "${lib_args[@]}"

policy=physical
waldir=/var/lib/postgresql/waldir
[ "$part" != B ] || waldir=/pgwal/wal
# Parts P and Q: the container as a host, under systemd.
host_part=
case $part in P | Q) host_part=1 ;; esac
pgbin=/usr/lib/postgresql/$version/bin
guide=$here/../../docs/src/content/docs/docs/guides/postgresql-pitr.mdx
tsdir=/var/lib/postgresql/tablespace
spool=/var/lib/lodestore/wal-spool
wal_sock=/run/lodestore/wal.sock
part_budget=1500
sysid=
pgdata=
seg=
agent_command=
last_lsn=
pitr_job=
pitr_unit=
pitr_dir=
pitr_port=
# The timeline every restore asks for that names none, once the archive needs one.
pitr_line='{}'
pgsrc=
by_dir=
by_port=
# Holes of the archive the scenarios before have made on purpose.
known_gaps=0
first_base=
failover_lsn=
gap_name=
sc_n=
sc_start=0
sc_budget=0

# ---- time ---------------------------------------------------------------------

scenario() {
  local name=$2 budget=$3
  sc_n=$1
  shift 3
  echo "== scenario $sc_n $name (at $((SECONDS - part_start))s)"
  sc_start=$SECONDS
  sc_budget=$budget
  "$@"
  echo "scenario $sc_n $name: $((SECONDS - sc_start))s (budget ${budget}s)"
  [ $((SECONDS - part_start)) -le "$part_budget" ] || fail "part $part over budget: $((SECONDS - part_start))s"
}

# poll WHAT CMD...: runs CMD every 2 s until it succeeds, at most until the budget of the scenario.
poll() {
  local what=$1
  shift
  until "$@" >/dev/null 2>&1; do
    if [ $((SECONDS - sc_start)) -ge "$sc_budget" ]; then
      [ ! -f "$work/window.json" ] || jq -c '{timeline, intervals, gaps, pending_verification, last_segment}' "$work/window.json" >&2
      fail "scenario $sc_n: no $what within its budget of ${sc_budget}s"
    fi
    sleep 2
  done
}

now_ms() {
  date +%s%3N
}

# ---- positions ----------------------------------------------------------------

lsn() {
  local hi=${1%/*} lo=${1#*/}
  echo $(((16#$hi << 32) | 16#$lo))
}

# The start position of a segment file name.
seg_start() {
  local per=$((0x100000000 / seg))
  echo $(((16#${1:8:8} * per + 16#${1:16:8}) * seg))
}

seg_name() {
  local tli=$1 segno=$2 per=$((0x100000000 / seg))
  printf '%08X%08X%08X' "$tli" $((segno / per)) $((segno % per))
}

# ---- the cluster --------------------------------------------------------------

pg() {
  psqlx postgres -c "$1"
}

start_pg() {
  # The agent reads /proc/<pid>/cwd of the archiver, which root may do on a host; a container
  # takes that capability away unless it is given back.
  local args=(-d --name "$ctr" --cap-add SYS_PTRACE -e POSTGRES_PASSWORD="$(random_hex 12)" -e POSTGRES_INITDB_WALDIR="$waldir")
  local conf=(-c archive_timeout=10s)
  # Part B keeps pg_wal on a small tmpfs: no timed checkpoints there, each would close a segment
  # through archive_timeout and fill it while an alert is awaited.
  if [ "$part" = B ]; then
    args+=(--tmpfs '/pgwal:rw,size=512m,mode=0755')
    conf+=(-c min_wal_size=32MB -c max_wal_size=64MB)
  else
    conf+=(-c checkpoint_timeout=30s)
  fi
  # Part A configures the archive from scratch and restarts; B and C (the tmpfs would not survive
  # a restart) start with archive_mode on and take only the reloadable lines.
  [ "$part" = A ] || conf+=(-c archive_mode=on)
  docker run "${args[@]}" "$image" postgres "${conf[@]}" >/dev/null
  wait_for postgres cx pg_isready -h 127.0.0.1 -U postgres
  run_dir
  setup_cluster
}

# The login of the agent, the tablespace and the tables of a cluster that runs.
setup_cluster() {
  cx sh -c 'mkdir -p /etc/lodestore /var/lib/lodestore && chmod 0700 /etc/lodestore /var/lib/lodestore'
  cx sh -c 'mkdir -p "$1" && chown postgres:postgres "$1" && chmod 0700 "$1"' _ "$tsdir"
  printf "CREATE ROLE backup SUPERUSER LOGIN PASSWORD '%s';\n" "$canary" | psqlx postgres
  local hba
  hba=$(pg 'SHOW hba_file')
  cxi sh -c 'f=$1; { echo "local all backup scram-sha-256"; cat "$f"; } >"$f.new" && cat "$f.new" >"$f" && rm "$f.new"' _ "$hba"
  pg 'SELECT pg_reload_conf()' >/dev/null
  psqlx postgres <<SQL
CREATE TABLESPACE e2e_ts LOCATION '$tsdir';
CREATE TABLE marks (id bigserial PRIMARY KEY, label text NOT NULL, at timestamptz NOT NULL DEFAULT now());
CREATE TABLE ts_marks (id bigserial PRIMARY KEY, label text NOT NULL) TABLESPACE e2e_ts;
SQL
  sysid=$(pg 'SELECT system_identifier FROM pg_control_system()')
  pgdata=$(pg 'SHOW data_directory')
  seg=$(pg "SELECT setting::bigint * CASE unit WHEN '8kB' THEN 8192 WHEN 'MB' THEN 1048576 ELSE 1 END FROM pg_settings WHERE name = 'wal_segment_size'")
  [ "$(cx readlink "$pgdata/pg_wal")" = "$waldir" ] || fail "pg_wal of $pgdata does not point at $waldir"
  local first magic
  first=$(cx sh -c 'ls "$1" | grep -E "^[0-9A-F]{24}$" | head -n 1' _ "$waldir")
  magic=$(cx od -An -tx2 -N2 "$waldir/$first" | tr -d ' ')
  echo "PostgreSQL $version: sysid $sysid, data $pgdata, pg_wal $waldir, segment $seg bytes, xlp_magic of $first: 0x$magic" |
    tee -a "$logs/xlp_magic.txt"
}

# mark LABEL: a row in both tables, the segment closed; last_lsn is the position after the row.
mark() {
  last_lsn=$(psqlx postgres <<SQL
INSERT INTO marks (label) VALUES ('$1');
INSERT INTO ts_marks (label) VALUES ('$1');
SELECT pg_current_wal_lsn();
SQL
)
  pg 'SELECT pg_switch_wal()' >/dev/null
}

# What RuntimeDirectory= of the systemd unit makes on a host.
run_dir() {
  cx sh -c 'mkdir -p /run/lodestore && chmod 0755 /run/lodestore'
}

restart_pg() {
  stop_agent
  docker restart "$ctr" >/dev/null
  wait_for postgres cx pg_isready -h 127.0.0.1 -U postgres
  run_dir
  start_agent
}

last_archived() {
  pg "SELECT coalesce(last_archived_wal, '') FROM pg_stat_archiver"
}

# Waits until PostgreSQL has archived the segment NAME or a later one.
archived_past() {
  local got
  got=$(last_archived)
  [ -n "$got" ] && [[ ! "$got" < "$1" ]]
}

spool_bytes() {
  cx sh -c 'du -sb "$1" | cut -f1' _ "$spool"
}

# ---- the server ---------------------------------------------------------------

set_setting() {
  python3 - "$work/server/lodestore.db" "$1" "$2" <<'PY'
import sqlite3, sys
db = sqlite3.connect(sys.argv[1], timeout=30)
db.execute("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value", (sys.argv[2], sys.argv[3]))
db.commit()
PY
}

step_up() {
  api POST /api/v1/auth/step-up "$(jq -n --arg p "$admin_password" '{password: $p}')" >/dev/null
}

policy_yaml() {
  local schedule=$1 retention=${2:-}
  printf 'apiVersion: lodestore.io/v1alpha2\nkind: BackupPolicy\nmetadata:\n  name: %s\nspec:\n  repository: %s\n  selector:\n    matchLabels:\n      agent: db-e2e\n  source:\n    type: postgres\n    mode: physical\n' "$policy" "$repo_name"
  [ "$schedule" != on ] || printf '  schedule:\n    cron: "0 3 1 1 *"\n'
  [ -z "$retention" ] || printf '  retention:\n    keepLast: %s\n' "$retention"
}

put_policy() {
  local revision
  revision=$(api GET "/api/v1/policies/$policy" | jq -r .revision)
  api PUT "/api/v1/policies/$policy" "$(jq -n --argjson r "$revision" --arg y "$(policy_yaml "$@")" '{base_revision: $r, yaml: $y}')" >/dev/null
}

# All backup jobs of the host queued at or after SINCE (ms).
jobs_since() {
  local page=1 all='[]' items
  while :; do
    items=$(api GET "/api/v1/jobs?host_id=$host_id&kind=backup&page=$page" | jq -c .items)
    all=$(jq -c --argjson more "$items" '. + $more' <<<"$all")
    [ "$(jq length <<<"$items")" -ge 50 ] || break
    page=$((page + 1))
  done
  jq -c --argjson s "$1" '[.[] | select(.queued_at >= $s)]' <<<"$all"
}

job_ended() {
  case $(job_state "$1") in
    succeeded | warnings | failed | cancelled | interrupted) return 0 ;;
  esac
  return 1
}

# run_base: starts a base backup of the cluster and leaves the job id in $base_job.
run_base() {
  pg CHECKPOINT >/dev/null
  base_job=$(api POST "/api/v1/policies/$policy/run" '{}' | jq -r '.jobs[0].id')
  [ -n "$base_job" ] && [ "$base_job" != null ] || fail "the run of $policy made no job"
  restart_agent
  poll "end of the base job $base_job" job_ended "$base_job"
}

base_ok() {
  run_base
  case $(job_state "$base_job") in
    succeeded | warnings) ;;
    *) show_job "$base_job"; fail "the base job $base_job ended as $(job_state "$base_job")" ;;
  esac
  base_snap=$(api GET "/api/v1/jobs/$base_job" | jq -r .snapshot_id)
  [ -n "$base_snap" ] && [ "$base_snap" != null ] || fail "the base job $base_job has no snapshot"
}

# The first base fails with the statements that point the cluster at the agent; they are run
# as they are. Part A restarts PostgreSQL, the others only reload.
configure_archive() {
  run_base
  local detail code
  detail=$(api GET "/api/v1/jobs/$base_job")
  code=$(jq -r .error_code <<<"$detail")
  [ "$code" = pg_archive_not_configured ] || { show_job "$base_job"; fail "the first base ended with $code, not pg_archive_not_configured"; }
  jq -r '.error_detail.alter_system' <<<"$detail" >"$work/alter_system.sql"
  cat "$work/alter_system.sql"
  [ "$(grep -c '^ALTER SYSTEM SET ' "$work/alter_system.sql")" = 3 ] || fail "the error does not carry the three ALTER SYSTEM lines"
  agent_command=$(sed -n "s/^ALTER SYSTEM SET archive_command = '\(.*\)';$/\1/p" "$work/alter_system.sql")
  [ -n "$agent_command" ] || fail "no archive_command line in the error"
  psqlx postgres <"$work/alter_system.sql"
  pg 'SELECT pg_reload_conf()' >/dev/null
  [ "$part" != A ] || restart_pg
  [ "$(pg 'SHOW archive_command')" = "$agent_command" ] || fail "archive_command is not the agent's after the change"
  [ "$(pg 'SHOW archive_mode')" = on ] || fail "archive_mode is not on after the restart"
}

window() {
  api GET "/api/v1/hosts/$host_id/postgres/$sysid/recovery-window" >"$work/window.json"
}

# The largest end_lsn of the intervals of the window, as a number.
window_end() {
  local best=0 e
  for e in $(jq -r '.intervals[].end_lsn' "$work/window.json"); do
    [ "$(lsn "$e")" -le "$best" ] || best=$(lsn "$e")
  done
  echo "$best"
}

# The window has no gap, nothing waits for verification, and it reaches past $last_lsn.
covers() {
  window || return 1
  jq -e --argjson g "$known_gaps" '(.gaps | length) == $g and .pending_verification == 0 and .ambiguous_timeline == false' \
    "$work/window.json" >/dev/null || return 1
  [ "$(window_end)" -gt "$(lsn "$last_lsn")" ]
}

base_state() {
  window || return 1
  jq -e --arg s "$1" --arg want "$2" 'any(.bases[]; .snapshot_id == $s and .state == $want)' "$work/window.json"
}

alerts() {
  api GET "/api/v1/alerts?state=active&host_id=$host_id&limit=500" >"$work/alerts.json"
}

alert_on() {
  alerts || return 1
  jq -e --arg t "$1" 'any(.alerts[]; .type == $t)' "$work/alerts.json"
}

alert_off() {
  alerts || return 1
  jq -e --arg t "$1" 'all(.alerts[]; .type != $t)' "$work/alerts.json"
}

# alert_says TYPE PATTERN: the active alert of TYPE has PATTERN in its detail.
alert_says() {
  alerts || return 1
  jq -e --arg t "$1" --arg p "$2" 'any(.alerts[]; .type == $t and (.detail | test($p)))' "$work/alerts.json"
}

show_alert() {
  jq -c --arg t "$1" '.alerts[] | select(.type == $t) | {type, title, detail}' "$work/alerts.json"
}

# lode as the guides run it, from the bucket and the password alone.
lode_repo() {
  printf '%s' "$repo_password" >"$work/repository-key"
  lode_by_hand "$@"
}

# The WAL batches of the cluster in the catalog.
wal_snaps() {
  api GET "/api/v1/restore/snapshots?host=$host_id&source_type=postgres-wal&limit=200" | jq -r '.items[].id' | sort
}

# ---- preparation --------------------------------------------------------------

prepare() {
  start_storage
  start_server
  create_repository
  if [ -n "$host_part" ]; then
    prepare_systemd
    install_agent_systemd
  else
    start_pg
    install_agent
  fi
  if [ "$part" = B ]; then
    set_setting alerts.wal_archive_failing_s 60
    set_setting alerts.wal_chain_gap_grace_s 60
  fi
  api POST /api/v1/policies "$(jq -n --arg y "$(policy_yaml on)" '{yaml: $y}')" >/dev/null
  [ "$part" = A ] || configure_archive
  # A row the base holds: a restore to the end of the base must have it.
  [ -z "$host_part" ] || mark p-0
  [ "$part" = A ] || base_ok
  first_base=${base_snap:-}
}

# ---- part A -------------------------------------------------------------------

s1_first_base() {
  configure_archive
  mark before-base
  local before=$last_lsn
  base_ok
  echo "base $base_snap (job $base_job)"

  # SC1: the batch with the end segment and the .backup file was committed before the base.
  local label start_lsn start_file backup_name end_file finished names stop
  label=$(lode_repo dump "$base_snap" /data/backup_label)
  printf '%s\n' "$label" >"$logs/backup_label"
  start_lsn=$(sed -n 's/^START WAL LOCATION: \([0-9A-F]*\/[0-9A-F]*\) (file \([0-9A-F]\{24\}\))$/\1/p' <<<"$label")
  start_file=$(sed -n 's/^START WAL LOCATION: [0-9A-F]*\/[0-9A-F]* (file \([0-9A-F]\{24\}\))$/\1/p' <<<"$label")
  [ -n "$start_lsn" ] && [ -n "$start_file" ] || fail "data/backup_label has no START WAL LOCATION: $label"
  local start_pos stop_pos
  start_pos=$(lsn "$start_lsn")
  backup_name=$(printf '%s.%08X.backup' "$start_file" $((start_pos % seg)))
  poll "base $base_snap restorable in the window" base_state "$base_snap" restorable
  stop=$(jq -r --arg s "$base_snap" '.bases[] | select(.snapshot_id == $s) | .stop_lsn' "$work/window.json")
  [ "$(jq -r --arg s "$base_snap" '.bases[] | select(.snapshot_id == $s) | .start_lsn' "$work/window.json")" = "$start_lsn" ] ||
    fail "the window starts base $base_snap elsewhere than START of its backup_label ($start_lsn)"
  stop_pos=$(lsn "$stop")
  end_file=$(seg_name "$((16#${start_file:0:8}))" $(((stop_pos - 1) / seg)))
  finished=$(api GET "/api/v1/jobs/$base_job" | jq -r .finished_at)
  names=$(jobs_since 0 | jq -r --argjson f "$finished" '.[] | select(.source == "wal" and .state == "succeeded" and .finished_at < $f) | .snapshot_id' |
    while read -r s; do lode_repo ls "$s"; done)
  grep -q "/wal/$end_file\$" <<<"$names" || fail "no WAL batch finished before base $base_snap holds its end segment $end_file"
  grep -q "/wal/$backup_name\$" <<<"$names" || fail "no WAL batch finished before base $base_snap holds $backup_name"
  echo "ok: $end_file and $backup_name were committed before the base; START $start_lsn matches the window"

  # The tree of the base.
  local tree oid
  tree=$(lode_repo ls "$base_snap")
  printf '%s\n' "$tree" >"$logs/base-tree.txt"
  oid=$(pg "SELECT oid FROM pg_tablespace WHERE spcname = 'e2e_ts'")
  grep -qx '/data/backup_label' <<<"$tree" || fail "the base has no /data/backup_label"
  grep -qx '/data/pg_wal' <<<"$tree" || fail "the base has no /data/pg_wal"
  ! grep -q '^/data/pg_wal/.' <<<"$tree" || fail "/data/pg_wal of the base is not empty: $(grep '^/data/pg_wal/.' <<<"$tree" | head -n 3)"
  grep -q "^/tablespaces/$oid/" <<<"$tree" || fail "the base has nothing below /tablespaces/$oid/"
  ! grep -q 'postmaster\.pid$' <<<"$tree" || fail "the base holds postmaster.pid"
  echo "ok: the tree has data/backup_label, an empty data/pg_wal and tablespaces/$oid"

  # The window reaches past the last row; max_target_lsn is the start of the segment
  # before the last one, or the start of the interval when that is later.
  mark after-base
  [ "$(lsn "$last_lsn")" -gt "$(lsn "$before")" ] || fail "the position did not move"
  poll "window past $last_lsn" covers
  local end last iv max start expected
  end=$(window_end)
  last=$(jq -r '.last_segment.name' "$work/window.json")
  iv=$(jq -c --arg tl "$(jq -r .timeline "$work/window.json")" '[.intervals[] | select((.tli | tostring) == $tl)] | last' "$work/window.json")
  max=$(jq -r .max_target_lsn <<<"$iv")
  start=$(jq -r .start_lsn <<<"$iv")
  [ "$(lsn "$max")" -le "$end" ] || fail "max_target_lsn $max is beyond end_lsn"
  expected=$(($(seg_start "$last") - seg))
  [ "$(lsn "$start")" -le "$expected" ] || expected=$(lsn "$start")
  [ "$(lsn "$max")" = "$expected" ] || fail "max_target_lsn $max is neither the start of the segment before $last nor the start $start of the interval"
  jq -c '{timeline, ambiguous_timeline, intervals, gaps, last_segment, pending_verification}' "$work/window.json"
  echo "ok: the window ends past $last_lsn, max_target_lsn $max is the start of the segment before $last or of the interval"
}

failed_count() {
  pg 'SELECT failed_count FROM pg_stat_archiver'
}

s2_agent_stopped() {
  local stopped=$SECONDS i failed
  failed=$(failed_count)
  stop_agent
  for i in 1 2 3; do
    mark "agent-stopped-$i"
    sleep 5
  done
  [ $((SECONDS - stopped)) -lt 90 ] || fail "the agent was stopped $((SECONDS - stopped))s, more than 90 s"
  [ "$(failed_count)" -gt "$failed" ] || fail "PostgreSQL archived while the agent was stopped"
  start_agent
  echo "agent stopped for $((SECONDS - stopped))s; last row at $last_lsn"
  mark agent-back
  poll "window past $last_lsn without a gap" covers
  echo "ok: no gap, the window ends past $last_lsn"
}

s3_server_stopped() {
  local before i
  before=$(spool_bytes)
  kill "$server_pid"
  wait "$server_pid" 2>/dev/null || true
  server_pid=
  for i in 1 2 3; do
    mark "server-stopped-$i"
    sleep 3
  done
  poll "the spool to grow past $before bytes" test_gt spool_bytes "$before"
  echo "spool: $before -> $(spool_bytes) bytes"
  start_server
  mark server-back
  poll "window past $last_lsn without a gap" covers
  echo "ok: the spool drained into the window without a gap"
}

# test_gt CMD VALUE: the output of CMD is greater than VALUE.
test_gt() {
  [ "$("$1")" -gt "$2" ]
}

s4_conflict() {
  local name
  name=$(psqlx postgres <<'SQL'
INSERT INTO marks (label) VALUES ('conflict');
SELECT pg_walfile_name(pg_switch_wal());
SQL
)
  cx sh -c 'mkdir -p /tmp/same /tmp/diff && cp "$1/$2" /tmp/same/ && cp "$1/$2" /tmp/diff/ && chown -R postgres /tmp/same /tmp/diff' _ "$waldir" "$name"
  poll "PostgreSQL to archive $name" archived_past "$name"
  docker exec -u postgres -w "$pgdata" "$ctr" /usr/local/bin/lodestore-agent wal-archive "/tmp/same/$name" "$name" ||
    fail "the helper refused $name sent again with the same content"
  echo "ok: the same $name again exits 0"
  cx sh -c 'f=$1; b=$(od -An -tu1 -j 20000 -N1 "$f" | tr -d " "); printf "$(printf "\\%03o" $((b ^ 1)))" | dd of="$f" bs=1 seek=20000 conv=notrunc 2>/dev/null' _ "/tmp/diff/$name"
  ! cx cmp -s "/tmp/same/$name" "/tmp/diff/$name" || fail "the copy of $name did not change"
  if docker exec -u postgres -w "$pgdata" "$ctr" /usr/local/bin/lodestore-agent wal-archive "/tmp/diff/$name" "$name"; then
    fail "the helper took $name with a changed byte"
  fi
  echo "ok: $name with a changed byte exits 1"
  poll "wal_archive_conflict" alert_on wal_archive_conflict
  show_alert wal_archive_conflict
  cx rm -rf /tmp/same /tmp/diff
}

# preview_held_by BASE: the retention preview names BASE as what the WAL is kept from.
preview_held_by() {
  api POST "/api/v1/policies/$policy/retention-preview" '{"retention": {"keepLast": 1}}' |
    jq -e --arg b "$1" '.wal[0].held_by.id == $b'
}

# refused_as_held ID: deleting the WAL batch is refused because a base needs it.
refused_as_held() {
  [ "$(http DELETE "/api/v1/snapshots/$1")" = 409 ] && jq -e '.code == "wal_held_by_base"' "$work/resp"
}

s5_retention() {
  local oldest=$base_snap newest
  step_up
  put_policy on 1
  # the newest batch: its WAL lies after the start of the oldest base
  newest=$(api GET "/api/v1/restore/snapshots?host=$host_id&source_type=postgres-wal&limit=1" | jq -r '.items[0].id // empty')
  [ -n "$newest" ] || fail "no WAL batch in the catalog"
  poll "the preview to hold the WAL from base $oldest" preview_held_by "$oldest"
  base_ok
  poll "retention after base $base_job" retention_done "$base_job"
  api GET "/api/v1/jobs/$base_job" | jq -c .retention
  wal_snaps | grep -qx "$newest" || fail "retention forgot the WAL batch $newest that base $oldest needs"
  echo "ok: keepLast 1 kept the WAL after base $oldest"
  step_up
  poll "DELETE of the WAL batch $newest to answer 409 wal_held_by_base" refused_as_held "$newest"
  wal_snaps | grep -qx "$newest" || fail "the refused deletion removed the batch"
  echo "ok: DELETE of a WAL batch a base needs answers 409 wal_held_by_base"
}

retention_done() {
  api GET "/api/v1/jobs/$1" | jq -e '.retention.state == "done" or .retention.state == "skipped"'
}

s6_policy_off() {
  local since jobs
  step_up
  put_policy off 1
  since=$(now_ms)
  mark policy-off
  poll "a WAL batch taken while the policy is off" wal_taken_since "$since"
  poll "window past $last_lsn" covers
  jobs=$(jobs_since "$since" | jq -c '[.[] | select(.source != "wal")]')
  [ "$jobs" = '[]' ] || fail "a base started while the policy was off: $jobs"
  step_up
  put_policy on 1
  echo "ok: WAL was taken and no base started while the policy had no schedule"
}

wal_taken_since() {
  jobs_since "$1" | jq -e 'any(.[]; .source == "wal" and .state == "succeeded")'
}

# ---- part B -------------------------------------------------------------------

s7_socket_closed() {
  cx chmod 000 "$wal_sock"
  mark socket-closed
  poll "wal_archive_failing" alert_on wal_archive_failing
  show_alert wal_archive_failing
  agent_alive || fail "the agent is not running"
  cx chmod 0660 "$wal_sock"
  mark socket-open
  poll "wal_archive_failing to resolve" alert_off wal_archive_failing
  poll "window past $last_lsn without a gap" covers
  echo "ok: wal_archive_failing came with the agent running and went once the socket opened"
}

wal_free_pct() {
  cx df -P /pgwal | awk 'NR == 2 {print int($4 * 100 / $2)}'
}

below() {
  [ "$(wal_free_pct)" -lt "$1" ]
}

s8_pg_wal_full() {
  local i=0
  cx chmod 000 "$wal_sock"
  until below 20; do
    i=$((i + 1))
    [ "$i" -le 60 ] || fail "pg_wal did not fill after 60 segments ($(wal_free_pct)% free)"
    mark "fill-$i"
  done
  echo "pg_wal: $(wal_free_pct)% free after $i segments"
  poll "pg_wal_size" alert_on pg_wal_size
  show_alert pg_wal_size
  cx chmod 0660 "$wal_sock"
  local name
  name=$(pg 'SELECT pg_walfile_name(pg_current_wal_lsn())')
  mark drain
  poll "PostgreSQL to archive past $name" archived_past "$name"
  pg CHECKPOINT >/dev/null
  echo "ok: pg_wal_size came; the archive drained and pg_wal is $(wal_free_pct)% free again"
}

has_gap() {
  window || return 1
  jq -e 'any(.gaps[]; .reason == "missing_segment")' "$work/window.json"
}

# A few segments PostgreSQL hands to /bin/true: they are gone from the archive, then it goes on.
lose_segments() {
  local i name pos
  pg "ALTER SYSTEM SET archive_command = '/bin/true'" >/dev/null
  pg 'SELECT pg_reload_conf()' >/dev/null
  for i in 1 2 3; do
    mark "lost-$i"
  done
  name=$(pg 'SELECT pg_walfile_name(pg_current_wal_lsn())')
  pos=$(seg_start "$name")
  poll "/bin/true to take the lost segments" archived_past "$(seg_name "$((16#${name:0:8}))" $((pos / seg - 1)))"
  pg "ALTER SYSTEM SET archive_command = '${agent_command//\'/\'\'}'" >/dev/null
  pg 'SELECT pg_reload_conf()' >/dev/null
  [ "$(pg 'SHOW archive_command')" = "$agent_command" ] || fail "archive_command is not the agent's again"
  mark after-gap-1
  mark after-gap-2
  poll "a missing_segment gap in the window" has_gap
  jq -c '.gaps' "$work/window.json"
}

s9_gap() {
  lose_segments
  local before
  before=$(jq -r '[.gaps[] | select(.reason == "missing_segment")] | last | .before_lsn' "$work/window.json")
  poll "wal_chain_gap" alert_on wal_chain_gap
  show_alert wal_chain_gap
  base_ok
  poll "base $base_snap restorable after the gap" base_state "$base_snap" restorable
  local start
  start=$(jq -r --arg s "$base_snap" '.intervals[] | select(.base_snapshot_id == $s) | .start_lsn' "$work/window.json")
  [ -n "$start" ] || fail "the new base $base_snap starts no interval: $(jq -c .intervals "$work/window.json")"
  [ "$(lsn "$start")" -ge "$(lsn "$before")" ] || fail "the interval of the new base starts at $start, before the gap ends at $before"
  echo "ok: gap before $before, wal_chain_gap, and the new base starts an interval at $start"
}

unavailable() {
  window || return 1
  jq -e '.archive.unavailable_reason // "" | length > 0' "$work/window.json"
}

s10_login_refused() {
  local hba since
  hba=$(pg 'SHOW hba_file')
  cx sed -i '1i local all backup reject' "$hba"
  pg 'SELECT pg_reload_conf()' >/dev/null
  restart_agent
  since=$(now_ms)
  mark login-refused
  poll "a WAL batch taken while the login is refused" wal_taken_since "$since"
  poll "unavailable_reason in the archive facts" unavailable
  echo "unavailable_reason: $(jq -r .archive.unavailable_reason "$work/window.json")"
  poll "wal_archive_failing about the unreadable status" alert_says wal_archive_failing 'cannot read the archive status'
  show_alert wal_archive_failing
  cx sed -i '1{/^local all backup reject$/d}' "$hba"
  pg 'SELECT pg_reload_conf()' >/dev/null
  restart_agent
  echo "ok: WAL kept flowing with the login refused, and the alert names the unreadable status"
}

# ---- part C -------------------------------------------------------------------

s11_agent_offline() {
  api PUT /api/v1/notifications/thresholds '{"offline_after": "5m"}' >/dev/null
  local stopped=$SECONDS marked=$SECONDS
  stop_agent
  mark offline-0
  until alert_on agent_offline >/dev/null 2>&1; do
    [ $((SECONDS - stopped)) -lt 360 ] || fail "no agent_offline within 6 minutes"
    sleep 5
    if [ $((SECONDS - marked)) -ge 60 ]; then
      marked=$SECONDS
      mark "offline-$((SECONDS - stopped))"
    fi
  done
  show_alert agent_offline
  alert_off wal_archive_failing >/dev/null || { show_alert wal_archive_failing; fail "wal_archive_failing is active while the agent is only stopped"; }
  echo "agent_offline after $((SECONDS - stopped))s, no wal_archive_failing"
  start_agent
  mark agent-back
  poll "window past $last_lsn without a gap" covers
  echo "ok: no gap after the agent came back"
}

# ---- part P -------------------------------------------------------------------

# The container as a host: systemd first, which the unit of a restored cluster and the one of
# the agent need, and without --privileged it drops their confinement without a word.
prepare_systemd() {
  # jq is for the recipe of the documentation.
  docker run -d --name "$ctr" --privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock "$image" sh -c \
    'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -yqq --no-install-recommends systemd curl jq >/dev/null && exec /lib/systemd/systemd' >/dev/null
  WAIT=150 wait_for "systemd in the container" systemd_up
  pgsrc=$(cx printenv PGDATA)
  cx sh -c 'mkdir -p "$1" "$2" && chown postgres:postgres "$1" "$2" && chmod 0700 "$1" "$2"' _ "$pgsrc" "$waldir"
  docker exec -u postgres "$ctr" "$pgbin/initdb" -D "$pgsrc" --waldir="$waldir" -U postgres \
    --auth-local=trust --auth-host=scram-sha-256 >/dev/null
  start_source -c archive_timeout=10s
  setup_cluster
}

# start_source [SETTING...]: the source cluster as a unit of its own.
start_source() {
  local quiet=()
  # A commit of autovacuum would reach a target of part Q that no commit of a scenario reaches.
  [ "$part" != Q ] || quiet=(-c autovacuum=off)
  # SIGINT is a fast shutdown, as the units of the distributions ask for one.
  cx systemd-run --quiet --collect --unit=pg-source --uid=postgres --property=KillSignal=SIGINT \
    --property=RuntimeDirectory=postgresql -- "$pgbin/postgres" -D "$pgsrc" \
    -c archive_mode=on -c checkpoint_timeout=30s "${quiet[@]}" "$@"
  wait_for postgres cx pg_isready -h 127.0.0.1 -U postgres
}

systemd_up() {
  case $(cx systemctl is-system-running 2>/dev/null) in
    running | degraded) return 0 ;;
  esac
  return 1
}

# The agent as a user installs it.
install_agent_systemd() {
  write_credentials
  write_agent_yaml false
  local token
  token=$(api POST /api/v1/join-tokens "$(jq -n --arg r "$repo_id" \
    '{repository_id: $r, labels: [{key: "agent", value: "db-e2e"}]}')" | jq -r .token)
  cx sh -c 'curl -fsSL "$1/install.sh" | sh -s -- --join "$2" --insecure' _ "$base" "$token"
  wait_for "the host to be online" host_online
  host_id=$(api GET /api/v1/hosts | jq -r '[.[] | select(.status == "online")][0].id')
}

# The journals of the units, before the container goes.
cleanup_systemd() {
  local status=$?
  set +e
  cx sh -c 'journalctl --no-pager -u lodestore-agent >/var/log/lodestore-agent.log'
  cx cat /var/log/lodestore-agent.log >"$logs/agent.log" 2>&1
  cx journalctl --no-pager -u pg-source >"$logs/pg-source.log" 2>&1
  (exit "$status")
  cleanup
}

# pad: WAL that touches no table, and the end of its segment; last_lsn is its position.
pad() {
  last_lsn=$(pg "SELECT pg_create_restore_point('pad')")
  pg 'SELECT pg_switch_wal()' >/dev/null
}

# The window has no gap and promises LSN: a restore to it is accepted.
promises() {
  window || return 1
  jq -e --argjson g "$known_gaps" '(.gaps | length) == $g and .pending_verification == 0' "$work/window.json" >/dev/null || return 1
  local best=0 m
  for m in $(jq -r '.intervals[].max_target_lsn' "$work/window.json"); do
    [ "$(lsn "$m")" -le "$best" ] || best=$(lsn "$m")
  done
  [ "$best" -ge "$(lsn "$1")" ]
}

# post_pitr TARGET_JSON [EXTRA_JSON]: asks the API for a restore of the cluster; the status is
# left in $code and the body in $work/resp.
post_pitr() {
  local extra=${2:-} body
  [ -n "$extra" ] || extra='{}'
  body=$(jq -n --arg h "$host_id" --arg s "$sysid" --argjson t "$1" --argjson x "$extra" \
    --argjson l "$pitr_line" '{host_id: $h, sysid: $s, target: ($l + $t)} + $x')
  while :; do
    code=$(http POST /api/v1/restores/postgres-pitr "$body")
    # The one refusal to wait out: the server is still reading the latest WAL batch.
    [ "$code" = 422 ] && jq -e '.code == "pitr_archive_not_read"' "$work/resp" >/dev/null &&
      [ $((SECONDS - sc_start)) -lt "$sc_budget" ] || break
    sleep 2
  done
}

# pitr_start TARGET_JSON [EXTRA_JSON]: the restore job is queued.
pitr_start() {
  local code
  post_pitr "$@"
  [ "$code" = 201 ] || fail "the restore to $1 answered $code: $(cat "$work/resp")"
  pitr_job=$(jq -r .job_id "$work/resp")
  pitr_unit=lodestore-pitr-${pitr_job: -12}
}

# pitr_wait TARGET_JSON: the end of the job of pitr_start, left in $work/pitr.json.
pitr_wait() {
  poll "end of the restore job $pitr_job" job_ended "$pitr_job"
  api GET "/api/v1/jobs/$pitr_job" >"$work/pitr.json"
  pitr_dir=$(result directory)
  pitr_port=$(result port)
  # The log of the copy is left out: it is in a file of its own.
  jq -c --argjson t "$1" '{target: $t, state, error_code, error_message, pitr: (.restore_result.pitr | del(.log_tail)?)}' \
    "$work/pitr.json" | tee -a "$logs/pitr-jobs.jsonl"
  cx cat "$pitr_dir/postgres.log" >"$logs/pitr-$pitr_job.log" 2>/dev/null || true
}

# pitr TARGET_JSON [EXTRA_JSON]: a restore, asked for and waited for.
pitr() {
  pitr_start "$@"
  pitr_wait "$1"
}

# pitr_refused CODE TARGET_JSON: the server refuses the target with CODE; the answer is in
# $work/resp.
pitr_refused() {
  local code
  post_pitr "$2"
  [ "$code" = 422 ] && [ "$(jq -r .code "$work/resp")" = "$1" ] ||
    fail "the restore to $2 answered $code, not 422 $1: $(cat "$work/resp")"
  echo "ok: 422 $1 for $(jq -c . <<<"$2"): $(jq -r .message "$work/resp")"
}

# A field of what the job says about the copy.
result() {
  jq -r ".restore_result.pitr.$1 // empty" "$work/pitr.json"
}

# A field of what the server planned for the job.
planned() {
  jq -r ".restore.pitr.$1" "$work/pitr.json"
}

# restored STATE: the job succeeded and left the copy in STATE.
restored() {
  [ "$(jq -r .state "$work/pitr.json")" = succeeded ] || { show_job "$pitr_job"; fail "the restore job $pitr_job did not succeed"; }
  [ "$(result state)" = "$1" ] || fail "the copy is $(result state), not $1"
}

copy_sql() {
  cxi env PGPASSWORD="$canary" psql -X -qAt -v ON_ERROR_STOP=1 -h 127.0.0.1 -p "$1" -U backup -d postgres -c "$2"
}

# copy_rows LABEL N: both tables of the copy hold N rows with LABEL.
copy_rows() {
  local table n
  for table in marks ts_marks; do
    n=$(copy_sql "$pitr_port" "SELECT count(*) FROM $table WHERE label = '$1'")
    [ "$n" = "$2" ] || fail "$table of the copy holds $n rows '$1', expected $2"
  done
}

# Stops and removes the copy with the commands of the job, as they are.
stop_and_remove() {
  cx sh -c "$(result stop_command)" || fail "the stop command of the job failed: $(result stop_command)"
  ! cx systemctl is-active --quiet "$pitr_unit" || fail "$pitr_unit runs after its stop command"
  cx sh -c "$(result remove_command)" || fail "the remove command of the job failed: $(result remove_command)"
  ! cx test -e "$pitr_dir" || fail "$pitr_dir is there after the remove command"
}

# What the process of the copy sees mounted: everything read-only but its folder, the private
# temporary folders and the trees of the kernel. The properties of the unit prove nothing.
confined_copy() {
  local pid=$1 bad cgroup
  cx cat "/proc/$pid/mountinfo" >"$logs/copy.mountinfo"
  bad=$(awk -v dir="$pitr_dir" '
    { options[$5] = $6; for (i = 7; i < NF; i++) if ($i == "-") { type[$5] = $(i + 1); break } }
    END {
      for (point in options) {
        writable = options[point] !~ /(^|,)ro(,|$)/
        if (point == dir) { found = writable; continue }
        if (writable && type[point] != "autofs" && point !~ /^\/(proc|sys|dev|tmp|var\/tmp)(\/|$)/) print point " is writable"
      }
      if (!("/" in options)) print "/ is not listed"
      if (!found) print dir " is not writable"
    }' "$logs/copy.mountinfo")
  [ -z "$bad" ] || fail "the copy is not confined: $bad"
  cgroup=$(cx cat "/proc/$pid/cgroup")
  [[ $cgroup == *"/$pitr_unit.service"* && $cgroup != *lodestore-agent.service* ]] ||
    fail "the copy runs in the cgroup $cgroup"
}

connections() {
  cx journalctl --no-pager -u lodestore-agent | grep -c 'connected to the server' || true
}

# The files of the archive of the cluster, as the server has read them.
archive_files() {
  python3 - "$work/server/lodestore.db" "$host_id" "$sysid" <<'PY'
import sqlite3, sys
db = sqlite3.connect(sys.argv[1], timeout=30)
for (name,) in db.execute("SELECT DISTINCT name FROM pg_wal_files WHERE host_id = ? AND sysid = ? ORDER BY name", sys.argv[2:]):
    print(name)
PY
}

# source_state FILE: the identity and every row of the source in FILE, its archive in FILE.archive.
source_state() {
  {
    pg 'SELECT system_identifier FROM pg_control_system()'
    psqlx postgres <<'SQL'
SELECT format('SELECT %L, count(*), md5(coalesce(string_agg(x::text, E''|'' ORDER BY x::text), '''')) FROM %s x', c.oid::regclass, c.oid::regclass)
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE c.relkind IN ('r', 'p') AND n.nspname NOT IN ('pg_catalog', 'information_schema') ORDER BY c.oid::regclass::text \gexec
SQL
  } >"$1"
  archive_files >"$1.archive"
}

# The same after a restart of the source, which reads its files again.
source_restarted_state() {
  cx systemctl restart pg-source
  wait_for postgres cx pg_isready -h 127.0.0.1 -U postgres
  # Whatever the spool held before this segment is in the catalog once it is.
  pad
  poll "the archive of the restarted source" covers
  source_state "$1"
}

# source_untouched BEFORE AFTER [TIMELINE]: the timeline the source writes, 1 when absent.
source_untouched() {
  same "the data of the source" "$(cat "$1")" "$(cat "$2")"
  local lost foreign
  lost=$(LC_ALL=C comm -23 "$1.archive" "$2.archive")
  [ -z "$lost" ] || fail "the archive lost files: $lost"
  foreign=$(LC_ALL=C comm -13 "$1.archive" "$2.archive" | grep -Ev "^$(printf '%08X' "${3:-1}")[0-9A-F]{16}(\.[0-9A-F]{8}\.backup)?\$" || true)
  [ -z "$foreign" ] || fail "the archive has files the source did not write: $foreign"
  echo "ok: the archive grew by segments of the source only"
}

s12_targets() {
  local target pid connects end reached
  mark p-1
  mark p-2
  target=$last_lsn
  mark p-3
  local last_row=$last_lsn
  pad
  poll "a window that promises $target" promises "$target"
  source_state "$work/source-before"

  pitr "$(jq -n --arg l "$target" '{kind: "lsn", lsn: $l}')" '{"action": "pause"}'
  restored paused
  [ "$(lsn "$(result reached_lsn)")" -ge "$(lsn "$target")" ] || fail "reached_lsn $(result reached_lsn) is before $target"
  copy_rows p-2 1
  copy_rows p-3 0
  [ "$(copy_sql "$pitr_port" 'SHOW archive_mode')" = off ] || fail "archive_mode is on in the copy"
  pid=$(cx systemctl show -p MainPID --value "$pitr_unit")
  confined_copy "$pid"
  echo "ok: paused at $(result reached_lsn) with p-2 and without p-3, confined to $pitr_dir"

  connects=$(connections)
  cx systemctl restart lodestore-agent
  poll "the agent back on the server" test_gt connections "$connects"
  cx systemctl is-active --quiet "$pitr_unit" || fail "the copy did not outlive the restart of the agent"
  [ "$(cx systemctl show -p MainPID --value "$pitr_unit")" = "$pid" ] || fail "the copy has another process after the restart of the agent"
  copy_rows p-2 1
  echo "ok: the copy kept process $pid over a restart of the agent"
  stop_and_remove
  source_restarted_state "$work/source-after"
  source_untouched "$work/source-before" "$work/source-after"

  pitr '{"kind": "immediate"}'
  restored paused
  [ "$(lsn "$(result reached_lsn)")" -ge "$(lsn "$(planned stop_lsn)")" ] || fail "reached_lsn $(result reached_lsn) is before the end of the base"
  copy_rows p-0 1
  copy_rows p-1 0
  stop_and_remove
  echo "ok: immediate is the end of the base backup"

  pitr '{"kind": "latest"}'
  restored promoted
  reached=$(lsn "$(result reached_lsn)")
  end=$(lsn "$(planned end_lsn)")
  if [ "$reached" -lt "$(lsn "$last_row")" ] || [ "$reached" -le $((end - seg)) ] || [ "$reached" -gt "$end" ]; then
    fail "reached_lsn $(result reached_lsn) is not the end of the archive $(planned end_lsn)"
  fi
  copy_rows p-3 1
  copy_sql "$pitr_port" "INSERT INTO marks (label) VALUES ('on-the-copy')" >/dev/null
  stop_and_remove
  source_restarted_state "$work/source-after"
  source_untouched "$work/source-before" "$work/source-after"
  echo "ok: latest reached the end of the archive and opened for writes"
}

# The files of a folder with their owners, modes and sizes.
folder_state() {
  cx find "$1" -printf '%P %y %m %u:%g %s\n' | LC_ALL=C sort
}

s13_late_tablespace() {
  local late=/var/lib/postgresql/late before_lsn late_lsn files stop
  mark before-late
  before_lsn=$last_lsn
  cx sh -c 'mkdir "$1" && chown postgres:postgres "$1" && chmod 0700 "$1"' _ "$late"
  psqlx postgres <<SQL
CREATE TABLESPACE late LOCATION '$late';
CREATE TABLE late_rows (id int, v text) TABLESPACE late;
INSERT INTO late_rows SELECT g, md5(g::text) FROM generate_series(1, 100000) g;
SQL
  mark late
  late_lsn=$last_lsn
  # The source goes on past the target: a copy that replayed into its files would take this back.
  psqlx postgres <<'SQL'
UPDATE late_rows SET v = 'after the target' WHERE id % 10 = 0;
DELETE FROM late_rows WHERE id % 7 = 0;
VACUUM late_rows;
CHECKPOINT;
SQL
  pad
  pad
  poll "a window that promises $late_lsn" promises "$late_lsn"
  source_state "$work/late-before"
  files=$(folder_state "$late")

  # Promote: the end of recovery is what would write the pages of the copy out.
  pitr "$(jq -n --arg l "$late_lsn" '{kind: "lsn", lsn: $l}')" '{"action": "promote"}'
  # What a copy holds in memory is on the disk once it stops; the source is read after that.
  stop=$(result stop_command)
  [ -z "$stop" ] || cx sh -c "$stop"
  source_restarted_state "$work/late-after"
  source_untouched "$work/late-before" "$work/late-after"
  same "the file list of the tablespace late" "$files" "$(folder_state "$late")"

  [ "$(jq -r .state "$work/pitr.json")" = failed ] || { show_job "$pitr_job"; fail "the restore across CREATE TABLESPACE did not fail"; }
  [ "$(jq -r .error_code "$work/pitr.json")" = pitr_tablespace_outside ] ||
    { show_job "$pitr_job"; fail "the restore across CREATE TABLESPACE ended with $(jq -r .error_code "$work/pitr.json")"; }
  jq -e --arg p "$late" '.error_message | contains($p)' "$work/pitr.json" >/dev/null || fail "the error does not name $late"
  [ "$(result state)" = stopped ] || fail "the refused copy is $(result state), not stopped"
  cx test -d "$pitr_dir" || fail "the folder $pitr_dir of the refused restore is gone"
  cx sh -c "$(result remove_command)"
  echo "ok: a restore across CREATE TABLESPACE is refused and the source is untouched"

  pitr "$(jq -n --arg l "$before_lsn" '{kind: "lsn", lsn: $l}')"
  restored paused
  copy_rows before-late 1
  copy_rows late 0
  [ "$(copy_sql "$pitr_port" "SELECT count(*) FROM pg_tablespace WHERE spcname = 'late'")" = 0 ] || fail "the copy has the tablespace late"
  stop_and_remove
  echo "ok: a restore to before CREATE TABLESPACE succeeds"
}

# ---- part Q -------------------------------------------------------------------

# A file of the name NAME is in the archive, as the server has read it.
server_has() {
  archive_files | grep -x "$1" >/dev/null
}

lsn_target() {
  printf '{"kind": "lsn", "lsn": "%X/%X"}' $(($1 >> 32)) $(($1 & 0xFFFFFFFF))
}

# The timeline a copy that was opened for writes is on.
copy_tli() {
  copy_sql "${1:-$pitr_port}" "SELECT ('x' || substr(pg_walfile_name(pg_current_wal_lsn()), 1, 8))::bit(32)::int"
}

# The time of the source, to the microsecond, and a time as a number of microseconds.
db_now() {
  pg "SELECT to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')"
}

us() {
  date -d "$1" +%s%6N
}

not_in_recovery() {
  [ "$(pg 'SELECT pg_is_in_recovery()')" = f ]
}

# helper_sends PATH NAME: the archive helper run by hand, as the archiver of the source.
helper_sends() {
  docker exec -u postgres -w "$pgsrc" "$ctr" /usr/local/bin/lodestore-agent wal-archive "$1" "$2" ||
    fail "the helper refused $2"
}

fork_read() {
  server_has "$1" && server_has "$2" && server_has 00000002.history
}

s18_failover() {
  local cold=/var/lib/postgresql/cold f1 f2 both old
  mark f-1
  f1=$last_lsn
  # f-1 lies before the last two segments of timeline 1, whatever it ends with.
  pad
  pad
  poll "a window that promises $f1" promises "$f1"
  cx systemctl stop pg-source
  # A cold copy of the stopped source, its pg_wal and tablespace too: it would write into theirs.
  cx sh -c 'set -e
    cp -a "$1" "$4" && rm "$4/pg_wal" && cp -a "$2" "$4/pg_wal"
    cp -a "$3" "$4-ts"
    for link in "$4"/pg_tblspc/*; do ln -sfnT "$4-ts" "$link"; done
    mkdir "$4-wal" && chown postgres:postgres "$4-wal"' _ "$pgsrc" "$waldir" "$tsdir" "$cold"

  # recovery.signal with nothing to restore: the source moves to timeline 2. Only pg_switch_wal
  # closes a segment here, so timeline 2 goes no further than the steps below take it.
  cx install -o postgres -g postgres -m 600 /dev/null "$pgsrc/recovery.signal"
  start_source -c archive_timeout=0 -c restore_command=/bin/false
  poll "the source on timeline 2" not_in_recovery
  pg CHECKPOINT >/dev/null
  both=$(pg 'SELECT pg_walfile_name(pg_switch_wal())')
  [ "${both:0:8}" = 00000002 ] || fail "the source is not on timeline 2: it switched $both"

  # The same segment on timeline 1, closed by the cold copy into a folder of its own and handed
  # to the agent by hand. An immediate stop closes and archives nothing more.
  old=00000001${both:8}
  cx systemd-run --quiet --unit=pg-cold --uid=postgres --property=KillSignal=SIGQUIT -- \
    "$pgbin/postgres" -D "$cold" -p 5499 -c listen_addresses= -c unix_socket_directories=/tmp \
    -c archive_mode=on -c "archive_command=cp %p $cold-wal/%f"
  wait_for "the cold copy" cx pg_isready -h /tmp -p 5499 -U postgres
  [ "$(cx psql -X -qAt -h /tmp -p 5499 -U postgres -c 'SELECT pg_walfile_name(pg_switch_wal())')" = "$old" ] ||
    fail "the cold copy did not close $old"
  poll "the cold copy to archive $old" cx test -f "$cold-wal/$old"
  cx systemctl stop pg-cold
  helper_sends "$cold-wal/$old" "$old"
  poll "$old, $both and 00000002.history on the server" fork_read "$old" "$both"
  [ "$(archive_files | grep -Ec '^00000002[0-9A-F]{16}$')" = 1 ] || fail "timeline 2 has more than the segment of the fork"

  pitr_refused pitr_timeline_ambiguous '{"kind": "latest"}'
  jq -e '.timelines == [1, 2] and (.message | test("timeline 1"; "i")) and (.message | test("timeline 2"; "i"))' \
    "$work/resp" >/dev/null || fail "the refusal does not name timelines 1 and 2: $(cat "$work/resp")"
  pitr '{"kind": "latest", "timeline": 2}'
  restored promoted
  copy_rows f-1 1
  [ "$(copy_tli)" -ge 3 ] || fail "the copy opened on timeline $(copy_tli)"
  stop_and_remove
  echo "ok: with both timelines ending in the fork segment, latest needs a timeline"

  # Timeline 2 goes on: an ordinary failover.
  cx systemctl stop pg-source
  start_source -c archive_timeout=10s
  mark f-2
  f2=$last_lsn
  failover_lsn=$f2
  pad
  pad
  poll "a window that promises $f2" promises "$f2"
  pitr '{"kind": "latest"}'
  restored promoted
  [ "$(planned timeline)" = 2 ] || fail "latest went to timeline $(planned timeline)"
  copy_rows f-1 1
  copy_rows f-2 1
  [ "$(copy_tli)" -ge 3 ] || fail "the copy opened on timeline $(copy_tli)"
  stop_and_remove
  pitr "$(jq -n --arg l "$f2" '{kind: "lsn", lsn: $l}')"
  restored paused
  copy_rows f-2 1
  stop_and_remove
  pitr "$(jq -n --arg l "$f1" '{kind: "lsn", lsn: $l, timeline: 1}')"
  restored paused
  copy_rows f-1 1
  copy_rows f-2 0
  stop_and_remove
  echo "ok: a base of timeline 1 restores to positions of both timelines"
}

s14_refusals() {
  local other after max end at
  mark gap-before
  # The segment of the row is archived before the archive is cut.
  poll "PostgreSQL to archive gap-before" archived_past "$(pg "SELECT pg_walfile_name('$last_lsn')")"
  lose_segments
  known_gaps=1
  gap_name=$(jq -r '[.gaps[] | select(.reason == "missing_segment")] | last | .name' "$work/window.json")

  pitr_refused pitr_latest_before_gap '{"kind": "latest"}'
  jq -e --arg n "$gap_name" '.gap.name == $n and (.message | contains($n))' "$work/resp" >/dev/null ||
    fail "the refusal does not name $gap_name: $(cat "$work/resp")"
  other=$(seg_name "$((16#${gap_name:0:8}))" $(($(seg_start "$gap_name") / seg + 1)))
  pitr_refused pitr_latest_before_gap "$(jq -n --arg g "$other" '{kind: "latest", accept_gap: $g}')"
  jq -e --arg n "$gap_name" '.gap.name == $n' "$work/resp" >/dev/null || fail "the refusal does not name $gap_name"
  pitr "$(jq -n --arg g "$gap_name" '{kind: "latest", accept_gap: $g}')"
  restored promoted
  copy_rows gap-before 1
  copy_rows lost-1 0
  copy_rows after-gap-1 0
  stop_and_remove
  echo "ok: the accepted gap $gap_name restores what lies before it"

  base_ok
  poll "base $base_snap restorable after the gap" base_state "$base_snap" restorable
  # Nothing reaches the archive while the agent is stopped, so the window stays as read.
  stop_agent
  window
  [ "$(jq '.intervals | length' "$work/window.json")" = 2 ] || fail "two intervals expected: $(jq -c .intervals "$work/window.json")"
  max=$(jq -r '.intervals[-1].max_target_lsn' "$work/window.json")
  end=$(jq -r '.intervals[-1].end_lsn' "$work/window.json")
  after=$(jq -r '.gaps[0].after_lsn' "$work/window.json")
  at=$(date -u -d "@$(($(date -d "$(jq -r '.intervals[0].end_time' "$work/window.json")" +%s) + 1))" +%Y-%m-%dT%H:%M:%SZ)
  [ "$(lsn "$max")" -lt "$(lsn "$end")" ] || fail "max_target_lsn $max is not before end_lsn $end"
  pitr_refused pitr_target_outside_window "$(lsn_target $(($(lsn "$max") + 1)))"
  pitr_refused pitr_target_in_gap "$(lsn_target $(($(lsn "$after") + 1)))"
  pitr_refused pitr_target_in_gap "$(jq -n --arg t "$at" '{kind: "time", time: $t}')"
  pitr_refused pitr_target_outside_window '{"kind": "time", "time": "2000-01-01T00:00:00Z"}'
  pitr_refused pitr_time_without_offset '{"kind": "time", "time": "2026-12-23T10:00:00"}'
  start_agent
  pitr "$(jq -n --arg l "$max" '{kind: "lsn", lsn: $l}')"
  restored paused
  [ "$(lsn "$(result reached_lsn)")" -ge "$(lsn "$max")" ] || fail "reached_lsn $(result reached_lsn) is before $max"
  stop_and_remove
  echo "ok: max_target_lsn $max is restored"

  # A .history of the next timeline with not one segment of it: the window and the latest
  # position stay on timeline 2, and only the number the next copy takes changes. The fork is
  # three segments ahead, which archive_timeout does not reach before the restore is planned.
  cx sh -c 'mkdir -p /tmp/phantom && { cat "$1/00000002.history"; printf "2\t%s\tphantom\n" "$2"; } >/tmp/phantom/00000003.history && chown -R postgres /tmp/phantom' \
    _ "$waldir" "$(pg "SELECT pg_current_wal_lsn() + 3 * $seg")"
  helper_sends /tmp/phantom/00000003.history 00000003.history
  poll "00000003.history on the server" server_has 00000003.history
  window
  [ "$(jq .timeline "$work/window.json")" = 2 ] || fail "the window moved to timeline $(jq .timeline "$work/window.json")"
  pitr '{"kind": "latest"}'
  restored promoted
  [ "$(planned timeline)" = 2 ] || fail "latest went to timeline $(planned timeline)"
  copy_rows after-gap-2 1
  [ "$(copy_tli)" -ge 4 ] || fail "the copy took the timeline $(copy_tli), which the archive knows"
  stop_and_remove
  echo "ok: a .history without WAL leaves the line as it is"

  # Timeline 2 goes on past the fork: the archive says that the cluster left it before its end.
  mark past-fork
  for _ in 1 2 3 4; do pad; done
  poll "window past $last_lsn" covers
  pitr_refused pitr_timeline_ambiguous '{"kind": "latest"}'
  jq -e '.timelines == [2, 3]' "$work/resp" >/dev/null || fail "the refusal does not name timelines 2 and 3: $(cat "$work/resp")"
  pitr_line='{"timeline": 2}'
}

s15_two_copies() {
  local one two src top t unit dir port
  mark two-1
  one=$last_lsn
  mark two-2
  two=$last_lsn
  pad
  pad
  poll "a window that promises $two" promises "$two"
  src=$(pg 'SELECT timeline_id FROM pg_control_checkpoint()')
  top=$(archive_files | grep -E '^[0-9A-F]{8}\.history$' | tail -n 1)
  source_state "$work/two-before"

  pitr "$(jq -n --arg l "$one" '{kind: "lsn", lsn: $l}')" '{"action": "promote", "port": 15432}'
  restored promoted
  unit=$pitr_unit dir=$pitr_dir port=$pitr_port
  cp "$work/pitr.json" "$work/pitr-first.json"
  pitr "$(jq -n --arg l "$two" '{kind: "lsn", lsn: $l}')" '{"action": "promote", "port": 15433}'
  restored promoted
  cx systemctl is-active --quiet "$unit" || fail "the first copy is gone once the second runs"
  [ "$port $pitr_port" = "15432 15433" ] || fail "the copies listen on $port and $pitr_port"
  copy_sql "$port" "INSERT INTO marks (label) VALUES ('copy-a')" >/dev/null
  copy_sql "$pitr_port" "INSERT INTO marks (label) VALUES ('copy-b')" >/dev/null
  local rows="SELECT string_agg(label, ' ' ORDER BY label) FROM marks WHERE label IN ('two-1', 'two-2', 'copy-a', 'copy-b')"
  [ "$(copy_sql "$port" "$rows")" = "copy-a two-1" ] || fail "the first copy holds $(copy_sql "$port" "$rows")"
  [ "$(copy_sql "$pitr_port" "$rows")" = "copy-b two-1 two-2" ] || fail "the second copy holds $(copy_sql "$pitr_port" "$rows")"
  for t in $(copy_tli "$port") $(copy_tli); do
    [ "$t" -gt $((16#${top:0:8})) ] || fail "a copy took timeline $t, which the archive knows from $top"
  done
  echo "ok: two copies run side by side on timelines $(copy_tli "$port") and $(copy_tli)"
  stop_and_remove
  cp "$work/pitr-first.json" "$work/pitr.json"
  pitr_unit=$unit pitr_dir=$dir pitr_port=$port
  stop_and_remove

  source_restarted_state "$work/two-after"
  source_untouched "$work/two-before" "$work/two-after" "$src"
  for t in $(cx ls "$waldir" | grep -Eo '^[0-9A-F]{8}' | sort -u); do
    [ $((16#$t)) -le "$src" ] || fail "pg_wal of the source has files of timeline $((16#$t))"
  done
  [ "$(archive_files | grep -E '^[0-9A-F]{8}\.history$' | tail -n 1)" = "$top" ] || fail "the archive has a new .history"
}

# The job failed because PostgreSQL never reached the target: the copy is stopped, its folder
# kept until the command of the job removes it.
not_reached() {
  [ "$(jq -r '"\(.state) \(.error_code)"' "$work/pitr.json")" = "failed pitr_target_not_reached" ] ||
    { show_job "$pitr_job"; fail "the job $pitr_job did not end as pitr_target_not_reached"; }
  [ "$(result state)" = stopped ] || fail "the refused copy is $(result state), not stopped"
  ! cx systemctl is-active --quiet "$pitr_unit" || fail "$pitr_unit runs after its refusal"
  cx test -d "$pitr_dir/data" || fail "the folder $pitr_dir of the refused restore is gone"
  cx sh -c "$(result remove_command)"
}

ends_after() {
  window || return 1
  jq -e '.pending_verification == 0' "$work/window.json" >/dev/null || return 1
  [ "$(us "$(jq -r '.intervals[-1].end_time' "$work/window.json")")" -ge "$(us "$1")" ]
}

s16_idle_time() {
  local target time
  psqlx postgres <<'SQL'
BEGIN;
INSERT INTO marks (label) VALUES ('idle-1');
INSERT INTO ts_marks (label) VALUES ('idle-1');
COMMIT;
SQL
  sleep 3
  time=$(db_now)
  sleep 3
  pad
  poll "a window that ends after $time" ends_after "$time"
  target=$(jq -n --arg t "$time" '{kind: "time", time: $t}')
  pitr "$target"
  jq -e '.error_message | contains("Latest")' "$work/pitr.json" >/dev/null || fail "the refusal does not offer Latest"
  not_reached
  echo "ok: a time after the last commit is red"
  mark idle-2
  pad
  poll "window past $last_lsn" covers
  pitr "$target"
  restored paused
  copy_rows idle-1 1
  copy_rows idle-2 0
  stop_and_remove
  echo "ok: the same time is green once a later commit is archived"
}

s17_restore_point() {
  local from to reached
  mark rp-0
  from=$(db_now)
  pg "SELECT pg_create_restore_point('before_deploy')" >/dev/null
  to=$(db_now)
  sleep 2
  mark rp-1
  pg "SELECT pg_create_restore_point('before_deploy')" >/dev/null
  mark rp-2
  poll "window past $last_lsn" covers
  pitr '{"kind": "name", "name": "before_deploy"}'
  restored paused
  copy_rows rp-0 1
  copy_rows rp-1 0
  reached=$(result reached_time)
  [ -n "$reached" ] && [ "$(us "$reached")" -ge "$(us "$from")" ] && [ "$(us "$reached")" -le "$(us "$to")" ] ||
    fail "reached_time '$reached' is not the time of the first point, between $from and $to"
  stop_and_remove
  echo "ok: the first point of the name, at $reached"
  pitr '{"kind": "name", "name": "no_such_point"}'
  not_reached
  echo "ok: an unknown name is red"
}

s19_backup_after() {
  local target backup started finished state
  psqlx postgres <<'SQL'
CREATE TABLE bulk AS SELECT g, md5(g::text) AS v FROM generate_series(1, 1000000) g;
SQL
  mark bulk
  target=$last_lsn
  pad
  pad
  poll "a window that promises $target" promises "$target"
  api POST /api/v1/policies "$(jq -n --arg y "$(printf 'apiVersion: lodestore.io/v1alpha2\nkind: BackupPolicy\nmetadata:\n  name: files-after\nspec:\n  repository: %s\n  selector:\n    matchLabels:\n      agent: db-e2e\n  paths:\n    - /etc\n  schedule:\n    cron: "0 3 1 1 *"\n' "$repo_name")" '{yaml: $y}')" >/dev/null

  target=$(jq -n --arg l "$target" '{kind: "lsn", lsn: $l}')
  pitr_start "$target"
  backup=$(api POST /api/v1/policies/files-after/run '{}' | jq -r '.jobs[0].id')
  state=$(job_state "$backup")
  [ "$state" = queued ] || fail "the file backup asked for during the restore is $state, not queued"
  ! job_ended "$pitr_job" || fail "the restore ended before the file backup was asked for"
  pitr_wait "$target"
  restored paused
  poll "end of the file backup $backup" job_ended "$backup"
  case $(job_state "$backup") in
    succeeded | warnings) ;;
    *) show_job "$backup"; fail "the file backup ended as $(job_state "$backup")" ;;
  esac
  started=$(api GET "/api/v1/jobs/$backup" | jq -r .started_at)
  finished=$(jq -r .finished_at "$work/pitr.json")
  [ "$started" -ge "$finished" ] || fail "the file backup started at $started, before the restore ended at $finished"
  stop_and_remove
  echo "ok: the file backup waited for the restore and ran after it"
}

# ---- the recipe of the documentation ------------------------------------------

# The sh blocks of the section, as page-1.sh and so on; prints their number.
guide_extract() {
  mkdir -p "$work/guide"
  awk -v out="$work/guide/page" '
    /^## / && !code { inside = ($0 == "## Restoring without the server") }
    inside && !code && /^```sh$/ { n++; code = 1; next }
    code && /^```$/ { code = 0; next }
    code { print > (out "-" n ".sh") }
    END { print n + 0 }' "$guide"
}

# guide_set NAME VALUE: the line of block 1 that sets NAME, with VALUE.
guide_set() {
  NAME=$1 LINE="$1=$(printf '%q' "$2")" awk '
    index($0, "export " ENVIRON["NAME"] "=") == 1 { print "export " ENVIRON["LINE"]; n++; next }
    index($0, ENVIRON["NAME"] "=") == 1 { print ENVIRON["LINE"]; n++; next }
    { print }
    END { exit n != 1 }' "$work/guide/1.sh" >"$work/guide/1.new" || fail "block 1 of the guide does not set $1 once"
  mv "$work/guide/1.new" "$work/guide/1.sh"
}

# guide_values BASE TLI TARGET NAME PORT: block 1 of the page filled in, for the folder NAME.
guide_values() {
  cp "$work/guide/page-1.sh" "$work/guide/1.sh"
  guide_set LODE_REPOSITORY "s3:http://$host:9000/$bucket"
  guide_set AWS_ACCESS_KEY_ID "$minio_user"
  guide_set AWS_SECRET_ACCESS_KEY "$minio_password"
  guide_set AWS_REGION us-east-1
  guide_set LODE_PASSWORD_FILE /root/repository-key
  guide_set SYSID "$sysid"
  guide_set BASE "$1"
  guide_set TLI "$2"
  guide_set TARGET "$3"
  by_dir=/var/lib/lodestore-pitr/$4
  by_port=$5
  guide_set DIR "$by_dir"
  guide_set PORT "$5"
  guide_set BIN "$pgbin"
}

# guide_run SHELL_ARGS BLOCKS: the blocks pasted one after another into one shell of the host.
guide_run() {
  local shell=$1 n
  shift
  for n; do
    cat "$work/guide/$n.sh"
  done >"$work/guide/run.sh"
  docker cp "$work/guide/run.sh" "$ctr:/root/guide.sh"
  # shellcheck disable=SC2086
  cx $shell /root/guide.sh
}

# Blocks that have to succeed: the first failing command ends them.
guide() {
  guide_run "bash -e" "$@"
}

by_rows() {
  local label=$1 want=$2 table n
  for table in marks ts_marks; do
    n=$(cx "$pgbin/psql" -X -qAt -h "$by_dir/run" -p "$by_port" -U postgres -d postgres \
      -c "SELECT count(*) FROM $table WHERE label = '$label'")
    [ "$n" = "$want" ] || fail "$table of the copy made by hand holds $n rows '$label', expected $want"
  done
}

# The copy of the recipe runs confined to its folder, its tablespace inside it; then block 7.
by_done() {
  local at pid
  pitr_dir=$by_dir
  pitr_unit=lodestore-pitr-by-hand-$by_port
  pid=$(cx systemctl show -p MainPID --value "$pitr_unit")
  confined_copy "$pid"
  at=$(cx "$pgbin/psql" -X -qAt -h "$by_dir/run" -p "$by_port" -U postgres -d postgres \
    -c "SELECT pg_tablespace_location(oid) FROM pg_tablespace WHERE spcname = 'e2e_ts'")
  [[ $at == "$by_dir/tablespaces/"* ]] || fail "the tablespace of the copy is at $at"
  guide 1 7
  ! cx systemctl is-active --quiet "$pitr_unit" || fail "$pitr_unit runs after block 7"
  ! cx test -e "$by_dir" || fail "$by_dir is there after block 7"
}

# guide_refuses WHY [PATH_PREFIX]: the check and the start pasted as an administrator would, who
# goes on after an error. Nothing of a copy comes to life and the output says why.
guide_refuses() {
  local why=$1 shell=bash out
  [ -z "${2:-}" ] || shell="env PATH=$2:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin bash"
  if out=$(guide_run "$shell" 1 5 6 2>&1); then
    fail "the recipe went through instead of stopping at: $why: $out"
  fi
  printf '%s\n' "$out" >>"$logs/guide-refusals.log"
  grep -F "$why" <<<"$out" >/dev/null || fail "the recipe stopped without saying '$why': $out"
  [ "$(cx systemctl show -p LoadState --value "lodestore-pitr-by-hand-$by_port")" = not-found ] ||
    fail "the unit of the copy was made: $why"
  ! cx test -e "$by_dir/data/postmaster.pid" || fail "a postmaster.pid is there: $why"
  ! cx test -s "$by_dir/postgres.log" || fail "the log of the copy is not empty: $why"
  echo "ok: nothing is started: $why"
}

stop_server() {
  kill "$server_pid"
  wait "$server_pid" 2>/dev/null || true
  server_pid=
}

s20_by_the_guide() {
  local blocks tli g1 bulk_at full from to count out late=/var/lib/postgresql/late
  blocks=$(guide_extract)
  [ "$blocks" = 7 ] || fail "the section Restoring without the server of $guide has $blocks sh blocks, not 7"
  for out in 2 3 4 5 6 7; do
    cp "$work/guide/page-$out.sh" "$work/guide/$out.sh"
  done
  bulk_at=$(pg 'SELECT pg_current_wal_lsn()')
  psqlx postgres <<'SQL'
CREATE TABLE guide_bulk AS SELECT g, md5(g::text) AS v FROM generate_series(1, 1000000) g;
SQL
  mark g-1
  g1=$last_lsn
  mark g-2
  pad
  poll "window past $last_lsn" covers
  tli=$(pg 'SELECT timeline_id FROM pg_control_checkpoint()')
  # A segment that the rows above fill from its first byte to its last.
  full=$(seg_name "$tli" $(($(lsn "$bulk_at") / seg + 1)))
  lode_repo snapshots --source-type postgres-cluster | grep "^${base_snap:0:8}  .*  postgres-cluster/$sysid" >/dev/null ||
    fail "lode snapshots does not list the base $base_snap with the system identifier of its cluster"

  stop_agent
  stop_server
  docker cp "$bin_dir/lode" "$ctr:/usr/local/bin/lode"
  printf '%s' "$repo_password" | put_file /root/repository-key 0600

  guide_values "$base_snap" "$tli" "recovery_target_lsn = '$g1'" guide-lsn 15432
  guide 1 2
  from=$(now_ms)
  guide 1 3
  to=$(now_ms)
  count=$(cx sh -c 'wc -l <"$1"' _ "$by_dir/wal.list")
  echo "lode restore: $count WAL snapshots in $((to - from)) ms, $(((to - from) / count)) ms each"
  guide 1 4 5 6
  by_rows g-1 1
  by_rows g-2 0
  by_done
  echo "ok: the recipe restored to $g1"

  guide_values "$base_snap" "$tli" "" guide-latest 15433
  guide 1 2 3 4 5 6
  by_rows g-1 1
  by_rows g-2 1
  by_done
  echo "ok: the recipe restored to the latest position and opened for writes"

  # From the base of timeline 1 to a position of timeline 2, with the hole of scenario 14 after
  # it: the check stops at the missing file until the files after it are deleted.
  guide_values "$first_base" 2 "recovery_target_lsn = '$failover_lsn'" guide-failover 15434
  guide 1 2 3 4
  if out=$(guide 1 5 2>&1); then
    fail "the check passed over the missing file $gap_name: $out"
  fi
  grep -F "cannot be read whole" <<<"$out" >/dev/null || fail "the check did not stop at the missing file: $out"
  cx bash -c 'cd "$1/wal" && for f in *; do if [[ $f =~ ^[0-9A-F]{24}$ && $f > $2 ]]; then rm -- "$f"; fi; done' \
    _ "$by_dir" "$gap_name"
  guide 1 5 6
  by_rows f-1 1
  by_rows f-2 1
  by_rows gap-before 0
  by_done
  echo "ok: the recipe crossed from timeline 1 to timeline 2"

  guide_values "$base_snap" "$tli" "" guide-refused 15435
  guide 1 2 3 4 5
  cx mv "$pgbin/pg_waldump" /root/pg_waldump.away
  guide_refuses "postgresql-contrib"
  cx mv /root/pg_waldump.away "$pgbin/pg_waldump"

  guide 1 5
  cx test -f "$by_dir/wal-checked" || fail "the check left no mark"
  cx sh -c 'cp -p "$1" /root/segment.keep && head -c 64 /dev/zero | tr "\0" "\377" | dd of="$1" bs=1 seek=8388608 conv=notrunc 2>/dev/null' \
    _ "$by_dir/wal/$full"
  ! cx cmp -s /root/segment.keep "$by_dir/wal/$full" || fail "$full did not change"
  guide_refuses "cannot be read whole"
  cx cp -p /root/segment.keep "$by_dir/wal/$full"

  guide 1 5
  cx mkdir -p /root/noconfine
  printf '%s\n' '#!/bin/bash' '# systemd-run without the confinement it is asked for.' 'args=()' \
    'for a; do case $a in --property=Protect* | --property=ReadWritePaths=* | --property=PrivateTmp=* | --property=MountFlags=*) ;; *) args+=("$a") ;; esac; done' \
    'exec /usr/bin/systemd-run "${args[@]}"' | put_file /root/noconfine/systemd-run 0755
  guide_refuses "does not keep a unit inside its folder" /root/noconfine

  # A tablespace made after the base reaches the archive; then the server and agent stop again.
  start_server
  start_agent
  cx sh -c 'mkdir "$1" && chown postgres:postgres "$1" && chmod 0700 "$1"' _ "$late"
  psqlx postgres <<SQL
CREATE TABLESPACE late LOCATION '$late';
SQL
  mark late
  pad
  poll "window past $last_lsn" covers
  stop_agent
  stop_server
  guide_values "$base_snap" "$tli" "" guide-tablespace 15436
  guide 1 2 3 4
  guide_refuses "CREATE TABLESPACE"
}

# ---- run ----------------------------------------------------------------------

build
prepare_budget=180
if [ -n "$host_part" ]; then
  trap cleanup_systemd EXIT
  start_agent() { cx systemctl start lodestore-agent; }
  stop_agent() { cx systemctl stop lodestore-agent; }
  agent_alive() { cx systemctl is-active --quiet lodestore-agent; }
  # The packages of the container are installed first.
  prepare_budget=420
fi
part_start=$SECONDS
scenario 0 prepare "$prepare_budget" prepare
case $part in
  A)
    scenario 1 first-base 240 s1_first_base
    scenario 2 agent-stopped 240 s2_agent_stopped
    scenario 3 server-stopped 240 s3_server_stopped
    scenario 4 conflict 120 s4_conflict
    scenario 5 retention 180 s5_retention
    scenario 6 policy-off 120 s6_policy_off
    ;;
  B)
    scenario 7 socket-closed 300 s7_socket_closed
    scenario 8 pg-wal-full 240 s8_pg_wal_full
    scenario 9 chain-gap 360 s9_gap
    scenario 10 login-refused 240 s10_login_refused
    ;;
  C)
    scenario 11 agent-offline 600 s11_agent_offline
    ;;
  P)
    scenario 12 targets 420 s12_targets
    scenario 13 late-tablespace 300 s13_late_tablespace
    ;;
  Q)
    # 18 first: it needs the archive of timeline 1 without a hole.
    scenario 18 failover 600 s18_failover
    scenario 14 refusals 450 s14_refusals
    scenario 15 two-copies 300 s15_two_copies
    scenario 16 idle-time 360 s16_idle_time
    scenario 17 restore-point 300 s17_restore_point
    scenario 19 backup-after 300 s19_backup_after
    scenario 20 by-the-guide 600 s20_by_the_guide
    ;;
esac
echo "physical e2e ($version, $part) ok in $((SECONDS - part_start))s"
