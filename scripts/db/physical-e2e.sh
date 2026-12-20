#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# End-to-end test of physical PostgreSQL backups and the WAL archive on a real server.
#
#   scripts/db/physical-e2e.sh --version 15|16|17|18 --part A|B|C [--bin-dir DIR]
#
# Uses the functions of scripts/db/e2e.sh (sourced with E2E_LIB=1): MinIO and the server run
# on this machine, the agent runs as root inside the container of PostgreSQL. The image comes
# from scripts/pins.env, by digest. The cluster keeps its pg_wal outside the data directory
# (POSTGRES_INITDB_WALDIR, on a 512 MiB tmpfs in part B) and has a tablespace; archive_timeout
# is 10s. Part A and part B run on every pull request, part C (waits more than five minutes)
# only on a schedule.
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
#   5 retention keepLast: 1 forgets no WAL batch, and deleting a batch answers 409 snapshot_is_wal;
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
    *) echo "usage: $0 --version 15|16|17|18 --part A|B|C [--bin-dir DIR]" >&2; exit 2 ;;
  esac
done
case $version in 15 | 16 | 17 | 18) ;; *) echo "usage: $0 --version 15|16|17|18 --part A|B|C [--bin-dir DIR]" >&2; exit 2 ;; esac
case $part in A | B | C) ;; *) echo "usage: $0 --version 15|16|17|18 --part A|B|C [--bin-dir DIR]" >&2; exit 2 ;; esac

here=$(cd "$(dirname "$0")" && pwd)
export E2E_LOG_DIR=${E2E_LOG_DIR:-$here/../../target/physical-e2e/$version-$part}
E2E_LIB=1
# shellcheck source=scripts/db/e2e.sh
. "$here/e2e.sh" --engine "postgres:$version" "${lib_args[@]}"

policy=physical
waldir=/var/lib/postgresql/waldir
[ "$part" != B ] || waldir=/pgwal/wal
tsdir=/var/lib/postgresql/tablespace
spool=/var/lib/lodestore/wal-spool
wal_sock=/run/lodestore/wal.sock
part_budget=1500
sysid=
pgdata=
seg=
agent_command=
last_lsn=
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
    [ $((SECONDS - sc_start)) -lt "$sc_budget" ] || fail "scenario $sc_n: no $what within its budget of ${sc_budget}s"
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
  cx sh -c 'mkdir -p /etc/lodestore /var/lib/lodestore && chmod 0700 /etc/lodestore /var/lib/lodestore'
  run_dir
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
  jq -e '.gaps == [] and .pending_verification == 0 and .ambiguous_timeline == false' "$work/window.json" >/dev/null || return 1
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
  start_pg
  install_agent
  if [ "$part" = B ]; then
    set_setting alerts.wal_archive_failing_s 60
    set_setting alerts.wal_chain_gap_grace_s 60
  fi
  api POST /api/v1/policies "$(jq -n --arg y "$(policy_yaml on)" '{yaml: $y}')" >/dev/null
  [ "$part" = A ] || { configure_archive; base_ok; }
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

s5_retention() {
  local before after preview bad code
  step_up
  put_policy on 1
  before=$(wal_snaps)
  [ -n "$before" ] || fail "no WAL batch in the catalog"
  preview=$(api POST "/api/v1/policies/$policy/retention-preview" '{"retention": {"keepLast": 1}}')
  jq -c '{total, forget, floor}' <<<"$preview"
  bad=$(jq -r '.hosts[].snapshots[].id' <<<"$preview" | sort | comm -12 - <(printf '%s\n' "$before"))
  [ -z "$bad" ] || fail "the retention preview would forget WAL batches: $bad"
  base_ok
  poll "retention after base $base_job" retention_done "$base_job"
  api GET "/api/v1/jobs/$base_job" | jq -c .retention
  after=$(wal_snaps)
  bad=$(comm -23 <(printf '%s\n' "$before") <(printf '%s\n' "$after"))
  [ -z "$bad" ] || fail "retention forgot WAL batches: $bad"
  echo "ok: keepLast 1 kept all $(wc -l <<<"$before") WAL batches"
  step_up
  code=$(http DELETE "/api/v1/snapshots/$(head -n 1 <<<"$before")")
  if [ "$code" != 409 ] || ! jq -e '.code == "snapshot_is_wal"' "$work/resp" >/dev/null; then
    fail "deleting a WAL batch answered $code: $(cat "$work/resp")"
  fi
  wal_snaps | grep -qx "$(head -n 1 <<<"$before")" || fail "the refused deletion removed the batch"
  echo "ok: DELETE of a WAL batch answers 409 snapshot_is_wal"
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

s9_gap() {
  local i name
  pg "ALTER SYSTEM SET archive_command = '/bin/true'" >/dev/null
  pg 'SELECT pg_reload_conf()' >/dev/null
  for i in 1 2 3; do
    mark "lost-$i"
  done
  name=$(pg 'SELECT pg_walfile_name(pg_current_wal_lsn())')
  local pos
  pos=$(seg_start "$name")
  poll "/bin/true to take the lost segments" archived_past "$(seg_name "$((16#${name:0:8}))" $((pos / seg - 1)))"
  pg "ALTER SYSTEM SET archive_command = '${agent_command//\'/\'\'}'" >/dev/null
  pg 'SELECT pg_reload_conf()' >/dev/null
  [ "$(pg 'SHOW archive_command')" = "$agent_command" ] || fail "archive_command is not the agent's again"
  mark after-gap-1
  mark after-gap-2
  poll "a missing_segment gap in the window" has_gap
  jq -c '.gaps' "$work/window.json"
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

# ---- run ----------------------------------------------------------------------

build
part_start=$SECONDS
scenario 0 prepare 180 prepare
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
esac
echo "physical e2e ($version, $part) ok in $((SECONDS - part_start))s"
