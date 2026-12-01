#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# shellcheck disable=SC2154,SC2034
# Virtual machine scenarios of scripts/pve/e2e.sh, sourced by it (--suite vm,
# vm-verify, vm-lifecycle, vm-storage, vm-restore, vm-restore-disks, ceph).
# Every scenario backs up a machine of its own
# and, after each snapshot, compares the sha256 of the disk image that
# `lode restore` builds from the bucket with the sha256 of the volume at the same
# moment: an increment must equal a full read. The machines are empty (SeaBIOS
# finds nothing to boot and writes nothing), so the volumes change only when the
# test writes through the monitor of QEMU. A scenario that fails does not stop the
# others; the run fails at the end. The table of what each step found goes to
# $logs/vm-matrix.md.

vm_matrix=$logs/vm-matrix.md
host1_id=
host2_id=
cur_host=
scenario=
last_job=
last_snap=
last_secs=0
seen=()
scenarios_failed=()

# ---- the node side -------------------------------------------------------

# Runs one HMP command through the QMP socket of a machine and prints what it said
# (`qm monitor` on a pipe exits before the answer arrives).
node_qio() {
  perl -MPVE::QemuServer::Monitor=mon_cmd -e \
    'print mon_cmd($ARGV[0], "human-monitor-command", "command-line" => $ARGV[1]), "\n"' "$1" "$2"
}

# Writes LEN bytes of a pattern at an offset of MiB through the device of the
# guest, then flushes, so that the volume holds the data and qcow2 its tables.
# qemu-io prints its result to the stdout of QEMU, not to the monitor: an empty
# answer is success and any text is an error of the monitor.
node_vm_write() {
  local vmid=$1 dev=$2 off=$3 pat=$4 len=${5:-4M} out
  out=$(node_qio "$vmid" "qemu-io -d $dev \"write -P $pat ${off}M $len\"") || return 1
  if [ -n "${out//[[:space:]]/}" ]; then
    printf '%s\n' "$out" >&2
    echo "the write to $dev of VM $vmid was refused" >&2
    return 1
  fi
  node_qio "$vmid" "qemu-io -d $dev \"flush\"" >/dev/null
}

node_vm_write_loop() {
  local vmid=$1 dev=$2 stop=$3 i=0
  while [ ! -e "$stop" ] && [ "$i" -lt 300 ]; do
    node_vm_write "$vmid" "$dev" $((i % 100 * 4 + 8)) "0x$(printf '%02x' $((i % 250 + 1)))" || break
    i=$((i + 1))
  done
  echo "$i writes before the loop ended" >&2
}

node_vm_new() {
  set -euo pipefail
  local vmid=$1 disk=$2 _
  shift 2
  qm create "$vmid" --name "e2e$vmid" --memory 256 --cores 1 --scsi0 "$disk" --boot order=scsi0 --agent 0 "$@" </dev/null
  qm start "$vmid" </dev/null
  for _ in $(seq 30); do
    [ "$(qm status "$vmid")" = "status: running" ] && break
    sleep 1
  done
  [ "$(qm status "$vmid")" = "status: running" ]
  sleep 3
}

node_vm_start() {
  set -euo pipefail
  local vmid=$1 conf _
  if [ "$(qm status "$vmid")" != "status: running" ]; then
    qm start "$vmid" </dev/null
  fi
  for _ in $(seq 60); do
    [ "$(qm status "$vmid")" = "status: running" ] && break
    sleep 1
  done
  [ "$(qm status "$vmid")" = "status: running" ]
  for _ in $(seq 60); do
    conf=$(qm config "$vmid")
    if ! grep -q '^lock:' <<<"$conf" && flock -n "/var/lock/qemu-server/lock-$vmid.conf" true; then
      break
    fi
    sleep 1
  done
  sleep 3
}

# The volume id of a disk of a machine.
node_volid() {
  qm config "$1" | sed -n "/^$2: /{s/^$2: \\([^,]*\\).*/\\1/p;q}"
}

# sha256 of the volume of a disk as the guest sees it.
node_vm_sum() {
  set -euo pipefail
  local vmid=$1 dev=$2 len=${3:-} volid path fmt tmp pool image
  volid=$(node_volid "$vmid" "$dev")
  [ -n "$volid" ] || { echo "VM $vmid has no disk $dev" >&2; exit 1; }
  case $volid in
    local-lvm:*) lvchange -ay -K "pve/${volid#*:}" >/dev/null 2>&1 || true ;;
    e2ethin:*) lvchange -ay -K "e2ethin/${volid#*:}" >/dev/null 2>&1 || true ;;
  esac
  path=$(pvesm path "$volid")
  case $path in
    rbd:*)
      pool=${path#rbd:}
      pool=${pool%%/*}
      image=${path#*/}
      image=${image%%:*}
      rbd export "$pool/$image" - | sha256sum | cut -d ' ' -f 1
      return
      ;;
    *.qcow2) fmt=qcow2 ;;
    *) fmt=raw ;;
  esac
  tmp=/var/tmp/e2e-sum-$vmid-$dev.raw
  qemu-img convert -U -f "$fmt" -O raw "$path" "$tmp" >&2
  [ -z "$len" ] || truncate -s "$len" "$tmp"
  sha256sum "$tmp" | cut -d ' ' -f 1
  rm -f "$tmp"
}

# Overwrites a chunk of a volume behind the back of QEMU.
node_dd_bypass() {
  set -euo pipefail
  local vmid=$1 dev=$2 chunk=$3 volid path
  volid=$(node_volid "$vmid" "$dev")
  path=$(pvesm path "$volid")
  [ -b "$path" ] || [ -f "$path" ] || { echo "$path is not a volume to write to" >&2; exit 1; }
  dd if=/dev/urandom of="$path" bs=4M seek="$chunk" count=1 conv=notrunc oflag=direct status=none
}

# A second machine that lists the disk of the first, without starting.
node_share_disk() {
  set -euo pipefail
  local holder=$1 vmid=$2 dev=$3 volid conf new
  volid=$(node_volid "$vmid" "$dev")
  qm create "$holder" --name "holder$holder" --memory 128 </dev/null
  conf=/etc/pve/qemu-server/$holder.conf
  new=$(cat "$conf"; printf 'scsi1: %s,size=1G\n' "$volid")
  printf '%s\n' "$new" >"$conf"
}

node_unshare_disk() {
  set -euo pipefail
  local holder=$1 conf new
  conf=/etc/pve/qemu-server/$holder.conf
  new=$(grep -v '^scsi1: ' "$conf")
  printf '%s\n' "$new" >"$conf"
}

node_fleecing_volume() {
  grep -rh 'attaching fleecing image' /var/log/pve/tasks/ 2>/dev/null | grep "vm-$1-fleece" | tail -n 1 | sed 's/.*attaching fleecing image //' || true
}

node_qmp_dump() {
  perl -MPVE::QemuServer::Monitor=mon_cmd -MJSON -e \
    'print JSON->new->canonical->pretty->encode(mon_cmd($ARGV[0], $ARGV[1])), "\n"' "$1" "${2:-query-named-block-nodes}"
}

# Samples the block nodes of a machine until the stop file appears, one line per
# node (name, driver, children, bitmaps), printing a sample only when it differs
# from the last one.
node_qmp_sample() {
  local vmid=$1 stop=$2 out last='' sum
  while [ ! -e "$stop" ]; do
    out=$(perl -MPVE::QemuServer::Monitor=mon_cmd -e '
      for my $n (sort { $a->{"node-name"} cmp $b->{"node-name"} } @{ mon_cmd($ARGV[0], "query-named-block-nodes") }) {
        print join(" ", $n->{"node-name"}, $n->{drv},
          "children=" . join(",", map { $_->{child} . ":" . $_->{"node-name"} } @{ $n->{children} // [] }),
          "bitmaps=" . join(",", map { $_->{name} . "(rec=" . ($_->{recording} ? 1 : 0) . ",busy=" . ($_->{busy} ? 1 : 0) . ")" } @{ $n->{"dirty-bitmaps"} // [] })), "\n";
      }' "$vmid" 2>&1 || true)
    sum=$(printf '%s' "$out" | md5sum)
    if [ "$sum" != "$last" ]; then
      printf '==== %s\n%s\n' "$(date +%T)" "$out"
      last=$sum
    fi
    sleep 1
  done
}

# Waits until the vzdump of a machine holds the global lock of vzdump, then takes
# the lock behind it, so that the next vzdump waits until the stop file appears.
node_hold_vzdump_lock() {
  local vmid=$1 stop=$2 _
  for _ in $(seq 240); do
    pgrep -f "vzdump $vmid " >/dev/null && break
    sleep 0.5
  done
  for _ in $(seq 240); do
    flock -n /var/run/vzdump.lock true || break
    sleep 0.25
  done
  # shellcheck disable=SC2016
  flock /var/run/vzdump.lock bash -c 'while [ ! -e "$1" ]; do sleep 0.5; done' _ "$stop"
}

# Stops and destroys every machine of the node, with its disks.
node_vm_cleanup() {
  local id
  pkill -f 'flock /var/run/vzdump.lock' || true
  for id in $(qm list | awk 'NR > 1 {print $1}'); do
    qm unlock "$id" </dev/null >/dev/null 2>&1 || true
    qm stop "$id" --skiplock 1 --timeout 10 </dev/null >/dev/null 2>&1 || true
    qm destroy "$id" --purge 1 --destroy-unreferenced-disks 1 --skiplock 1 </dev/null >/dev/null 2>&1 || true
  done
  qm list
}

node_ceph_setup() {
  set -euo pipefail
  export DEBIAN_FRONTEND=noninteractive
  local dev _
  dev=/dev/vdd
  echo '>>> pveceph install' >&2
  pveceph install --repository no-subscription < <(yes)
  echo '>>> pveceph init' >&2
  pveceph init --network 10.10.10.0/24
  echo '>>> pveceph mon create' >&2
  pveceph mon create
  echo '>>> pveceph mgr create' >&2
  [ -d "/var/lib/ceph/mgr/ceph-$(hostname -s)" ] || pveceph mgr create
  echo '>>> ceph config set' >&2
  ceph config set global mon_allow_pool_size_one true
  ceph config set osd osd_memory_target 1073741824
  echo '>>> pveceph osd create' >&2
  pveceph osd create "$dev"
  echo '>>> pveceph pool create' >&2
  pveceph pool create rbd-lab --size 1 --min_size 1 --pg_num 16 --add_storages || true
  ceph osd pool set rbd-lab size 1 --yes-i-really-mean-it
  ceph osd pool set rbd-lab min_size 1
  ceph osd pool application enable rbd-lab rbd 2>/dev/null || true
  pvesm status | grep -q '^rbd-lab ' || pvesm add rbd rbd-lab --pool rbd-lab --content images,rootdir
  echo '>>> wait for active+clean' >&2
  for _ in $(seq 60); do
    ceph pg stat | grep -q 'active+clean' && break
    sleep 5
  done
  ceph pg stat | grep -q 'active+clean' || { ceph -s >&2; exit 1; }
  pvesm status >&2
}

# ---- the runner side -----------------------------------------------------

# Runs a node_* function on node N; the helpers every function may call travel with it.
remote() {
  local n=$1 fn=$2
  shift 2
  { declare -f node_qio node_vm_write node_volid node_qmp_dump node_vm_path node_vm_sum "$fn"; printf '%s' "$fn"; printf ' %q' "$@"; echo; } |
    "$lab" ssh "$n" bash -s
}

# The node a machine runs on.
vm_node() {
  local n
  for n in $(seq 1 "$lab_nodes"); do
    if node_at "$n" test -e "/etc/pve/local/qemu-server/$1.conf"; then
      echo "$n"
      return 0
    fi
  done
  fail "VM $1 is on no node"
}

# Runs a fixed command on the node of a machine: vm_cmd VMID command...
vm_cmd() {
  local vmid=$1 n
  shift
  n=$(vm_node "$vmid")
  node_at "$n" "$@"
}

vm_remote() {
  local vmid=$1 n
  shift
  n=$(vm_node "$vmid")
  remote "$n" "$@"
}

row() {
  printf '| %s | %s | %s | %s | %s | %s | %s | %s |\n' "$@" >>"$vm_matrix"
}

matrix_start() {
  {
    printf '# Virtual machine backups on a nested Proxmox VE (%s)\n\n' "$suite"
    printf '| scenario | step | disk | storage | read | how it was read | sha256 (volume = restored) | seconds |\n'
    printf '|---|---|---|---|---|---|---|---|\n'
  } >"$vm_matrix"
}

host_named_online() {
  api GET /api/v1/hosts | jq -e --arg h "$1" '[.[] | select(.hostname == $h and .status == "online")] | length > 0'
}

host_id_of() {
  api GET /api/v1/hosts | jq -r --arg h "$1" '[.[] | select(.hostname == $h)][0].id // ""'
}

# On a cluster the storage is added once every node has the plugin, so the nodes
# install at the same time.
vm_install_agents() {
  local n token pids=() status=0 flags=()
  matrix_start
  case $suite in vm-restore*) flags=(--allow-guest-in-place) ;; esac
  for n in $(seq 1 "$lab_nodes"); do
    token=$(api POST /api/v1/join-tokens "$(jq -n --arg r "$repo_id" \
      '{repository_id: $r, labels: [{key: "agent", value: "pve-e2e"}]}')" | jq -r .token)
    on_node_at "$n" node_install_agent "$base" "$token" "${flags[@]}" &
    pids+=("$!")
  done
  for n in "${pids[@]}"; do
    wait "$n" || status=1
  done
  [ "$status" = 0 ] || fail "the agent did not install on every node"
  for n in $(seq 1 "$lab_nodes"); do
    wait_for "pve$n to be online" host_named_online "pve$n"
  done
  host1_id=$(host_id_of pve1)
  [ -n "$host1_id" ] || fail "no host pve1"
  if [ "$lab_nodes" = 2 ]; then
    host2_id=$(host_id_of pve2)
    [ -n "$host2_id" ] || fail "no host pve2"
  fi
  cur_host=$host1_id
  printf '%s' "$repo_password" >"$work/repository-key"
}

vm_policy() {
  local name=$1 vmid=$2 verify=${3:-100} yaml
  yaml=$(printf 'apiVersion: lodestore.io/v1alpha2\nkind: BackupPolicy\nmetadata:\n  name: %s\nspec:\n  repository: %s\n  selector:\n    matchLabels:\n      agent: pve-e2e\n  source:\n    type: proxmox-vm\n    vmids: [%s]\n    verify_every: %s\n' \
    "$name" "$repo_name" "$vmid" "$verify")
  api POST /api/v1/policies "$(jq -n --arg y "$yaml" '{yaml: $y}')" >/dev/null
}

vm_new() {
  local vmid=$1 disk=$2
  shift 2
  on_node_at 1 node_vm_new "$vmid" "$disk" "$@"
}

vm_start() {
  vm_remote "$1" node_vm_start "$1"
}

vm_write() {
  vm_remote "$1" node_vm_write "$1" "$2" "$3" "$4" "${5:-4M}"
}

volume_sum() {
  local n
  n=$(vm_node "$1")
  remote "$n" node_vm_sum "$1" "$2" "${3:-}"
}

snapshot_disk_sum() {
  local snap=$1 dev=$2 dir files sum
  dir=$(mktemp -d "$work/restore.XXXXXX")
  if ! AWS_ACCESS_KEY_ID=$minio_user AWS_SECRET_ACCESS_KEY=$minio_password AWS_REGION=us-east-1 \
    LODE_REPOSITORY="s3:http://127.0.0.1:9000/$bucket" LODE_PASSWORD_FILE=$work/repository-key \
    "$bin/lode" restore "$snap" --target "$dir" >"$logs/restore.log" 2>&1; then
    tail -n 30 "$logs/restore.log" >&2
    rm -rf "$dir"
    fail "lode restore of snapshot $snap failed"
  fi
  files=$(find "$dir" -path "*/disks/$dev/*" -type f | sort)
  if [ -z "$files" ]; then
    find "$dir" | head -n 30 >&2
    rm -rf "$dir"
    fail "the restored snapshot $snap has no image of $dev"
  fi
  sum=$(printf '%s\n' "$files" | xargs cat | sha256sum | cut -d ' ' -f 1)
  rm -rf "$dir"
  printf '%s' "$sum"
}

# Queues the policy on a host and waits for the job; sets last_job, last_snap, last_secs.
vm_backup() {
  local policy=$1 host=${2:-$cur_host} n job
  n=1
  [ "$host" != "${host2_id:-}" ] || n=2
  job=$(api POST "/api/v1/hosts/$host/run" "$(jq -n --arg p "$policy" '{policies: [$p]}')" | jq -r '.jobs[0].id')
  [ -n "$job" ] && [ "$job" != null ] || fail "the run of policy $policy on host $host queued no job"
  node_at "$n" systemctl restart lodestore-agent
  finish_job "$job"
}

finish_job() {
  local job=$1 detail started finished
  last_job=$job
  seen+=("$job")
  wait_job "$job" >&2
  detail=$(api GET "/api/v1/jobs/$job")
  last_snap=$(jq -r .snapshot_id <<<"$detail")
  [ -n "$last_snap" ] && [ "$last_snap" != null ] || fail "job $job has no snapshot"
  started=$(jq -r '.started_at // 0' <<<"$detail")
  finished=$(jq -r '.finished_at // 0' <<<"$detail")
  last_secs=$(((finished - started) / 1000))
}

# Waits until the server has queued a job of the policy that this run does not
# know, the follow-up of a verification read; sets last_job and prints nothing.
find_followup() {
  local policy=$1 id
  followup=
  for _ in $(seq 450); do
    for id in $(api GET "/api/v1/jobs?policy=$policy&kind=backup" | jq -r '.items[].id'); do
      case " ${seen[*]} " in
        *" $id "*) ;;
        *) followup=$id ;;
      esac
    done
    [ -z "$followup" ] || return 0
    sleep 2
  done
  fail "the server queued no follow-up job of policy $policy"
}

# The facts of a snapshot of a machine once the catalog has its disks.
vm_facts() {
  local facts _
  for _ in $(seq 150); do
    facts=$(api GET "/api/v1/restore/snapshots/$1/vm" 2>/dev/null) || facts=
    if [ -n "$facts" ] && [ "$(jq -r .recorded <<<"$facts")" = true ]; then
      printf '%s' "$facts"
      return 0
    fi
    sleep 2
  done
  fail "the catalog has no disks of snapshot $1 after 5 minutes"
}

# accepts MODE REASON ALT...: ALT is `*`, `mode` or `mode:reason`.
accepts() {
  local mode=$1 reason=$2 alt
  shift 2
  for alt in "$@"; do
    case $alt in
      '*') return 0 ;;
      *:*) if [ "$alt" = "$mode:$reason" ]; then return 0; fi ;;
      *) if [ "$alt" = "$mode" ]; then return 0; fi ;;
    esac
  done
  return 1
}

# Checks how the disk of $last_snap was read and that the restored image equals
# the volume: check_snapshot LABEL VMID DEV ALT... (see accepts).
check_snapshot() {
  local label=$1 vmid=$2 dev=$3 facts disk mode reason read storage want got status=ok
  shift 3
  facts=$(vm_facts "$last_snap")
  disk=$(jq -c --arg d "$dev" '[.disks[] | select(.name == $d)][0] // {}' <<<"$facts")
  mode=$(jq -r '.mode // ""' <<<"$disk")
  reason=$(jq -r '.full_reason // "-"' <<<"$disk")
  read=$(jq -r '.bytes_read // 0' <<<"$disk")
  storage=$(jq -r '.storage // "-"' <<<"$disk")
  [ -n "$mode" ] || fail "$scenario/$label: snapshot $last_snap has no disk $dev"
  want=$(volume_sum "$vmid" "$dev")
  got=$(snapshot_disk_sum "$last_snap" "$dev")
  accepts "$mode" "$reason" "$@" || status="read as $mode ($reason), expected $*"
  if [ "$want" != "$got" ]; then
    status="sha256 of the restored image differs from the volume"
  fi
  if [ -n "${expect_read:-}" ] && [ "$read" != "$expect_read" ]; then
    status="read $read bytes, expected $expect_read"
  fi
  row "$scenario" "$label" "$dev" "$storage" "$((read / 1048576)) MiB" "$mode ($reason)" "${got:0:16}" "$last_secs"
  [ "$status" = ok ] || fail "$scenario/$label: $status (volume $want, restored $got)"
}

# Backs up and checks: bc LABEL POLICY VMID DEV ALT...
bc() {
  local label=$1 policy=$2 vmid=$3 dev=$4
  shift 4
  vm_backup "$policy"
  check_snapshot "$label" "$vmid" "$dev" "$@"
}

assert_vm_mode() {
  local facts
  facts=$(vm_facts "$1")
  [ "$(jq -r .mode <<<"$facts")" = "$2" ] || fail "$scenario: snapshot $1 was taken in mode $(jq -r .mode <<<"$facts"), expected $2"
}

assert_role() {
  local facts
  facts=$(vm_facts "$1")
  [ "$(jq -r .role <<<"$facts")" = "$2" ] || fail "$scenario: snapshot $1 has the role $(jq -r .role <<<"$facts"), expected $2"
}

alerts_firing() {
  api GET /api/v1/alerts | jq -r --arg t "$1" '[.alerts[] | select(.type == $t and (.state | ascii_downcase) == "firing")] | length'
}

qmp_log() {
  vm_remote "$1" node_qmp_dump "$1" "${3:-query-named-block-nodes}" >"$logs/qmp-$2-$1.json" 2>&1 || true
}

# E2E_ONLY, a list of scenario names separated by commas, limits a run to them.
run_scenario() {
  local name=$1 rc n started=$SECONDS message
  if [ -n "${E2E_ONLY:-}" ] && [[ ",$E2E_ONLY," != *",$name,"* ]]; then
    return 0
  fi
  scenario=$name
  seen=()
  followup=
  echo "== scenario $name (at ${SECONDS}s)"
  set +e
  (
    set -e
    trap 'kill $(jobs -p) 2>/dev/null || true' EXIT
    "$name"
  ) 2>&1 | tee -a "$logs/$name.log"
  rc=${PIPESTATUS[0]}
  set -e
  if [ "$rc" != 0 ]; then
    message=$(grep 'pve e2e failed' "$logs/$name.log" | tail -n 1 || true)
    row "$name" "FAILED" "-" "-" "-" "${message#pve e2e failed: }" "-" "$((SECONDS - started))"
    scenarios_failed+=("$name")
    "$lab" ssh 1 journalctl -u lodestore-agent --no-pager -n 80 >"$logs/agent-$name.log" 2>&1 || true
    tail -n 25 "$logs/agent-$name.log" >&2
    for n in $(seq 1 "$lab_nodes"); do
      node_at "$n" bash -c "journalctl --no-pager --since '-20min' | grep -Ei 'qemu|kvm|oom|killed|segfault|abort|assert|trap' | tail -n 80; dmesg | tail -n 30" \
        >"$logs/node$n-$name.log" 2>&1 || true
      node_at "$n" bash -c "find /var/log/pve/tasks -type f -mmin -30 | grep -E 'vzdump|qmrestore|qmstart' | tail -n 4 | xargs -r tail -v -n 60" \
        >"$logs/tasks$n-$name.log" 2>&1 || true
    done
  fi
  [ ! -e "$work/netem-on" ] || netem_off
  [ -z "$minio_pid" ] || kill -CONT "$minio_pid" 2>/dev/null || true
  for n in $(seq 1 "$lab_nodes"); do
    node_at "$n" systemctl start lodestore-agent || true
    remote "$n" node_vm_cleanup >>"$logs/cleanup.log" 2>&1 || true
  done
  echo "== scenario $name done in $((SECONDS - started))s (exit $rc)"
}

scenarios_finish() {
  printf '\nsuite %s: %ss in the steps after the lab came up\n' "$suite" "$SECONDS" >>"$vm_matrix"
  cat "$vm_matrix"
  [ "${#scenarios_failed[@]}" = 0 ] || fail "scenarios failed: ${scenarios_failed[*]}"
}

# ---- scenarios: suite vm (two nodes) and suite vm-verify ----------------

# A full read and two increments; each increment reads the one chunk written.
vm_chain() {
  local p=vm900
  vm_new 900 local-lvm:1
  qmp_log 900 nodes
  vm_policy "$p" 900
  vm_write 900 scsi0 4 0xa1
  bc "full" "$p" 900 scsi0 full
  vm_write 900 scsi0 0 0xa2
  expect_read=4194304 bc "increment 1" "$p" 900 scsi0 incremental
  vm_write 900 scsi0 8 0xa3
  expect_read=4194304 bc "increment 2" "$p" 900 scsi0 incremental
}

vm_stop_start() {
  local p=vm910
  vm_new 910 local-lvm:1
  vm_policy "$p" 910
  vm_write 910 scsi0 4 0xb1
  bc "full" "$p" 910 scsi0 full
  vm_write 910 scsi0 0 0xb2
  bc "increment" "$p" 910 scsi0 incremental
  vm_cmd 910 qm stop 910
  bc "stopped" "$p" 910 scsi0 full:vm_stopped
  assert_vm_mode "$last_snap" stop
  vm_start 910
  bc "started again" "$p" 910 scsi0 full:bitmap_recreated
  vm_write 910 scsi0 8 0xb3
  bc "increment after the restart" "$p" 910 scsi0 incremental
}

vm_resize() {
  local p=vm911
  vm_new 911 local-lvm:1
  vm_policy "$p" 911
  vm_write 911 scsi0 4 0xc1
  bc "full" "$p" 911 scsi0 full
  vm_cmd 911 qm disk resize 911 scsi0 +64M
  bc "after the resize" "$p" 911 scsi0 full:size_changed
  vm_write 911 scsi0 1000 0xc2
  bc "increment in the added space" "$p" 911 scsi0 incremental
}

# A live migration of a machine with a backup chain, then an offline one: the
# record of the consumer in /etc/pve/priv follows the machine and the agent of the
# other node continues the chain. Writes during the live migration are not part
# of it: qemu-io, unlike a guest, still writes after QEMU has handed the disks to
# the target, and QEMU aborts on that write.
vm_migrate() {
  local p=vm912
  vm_new 912 local-lvm:1
  vm_policy "$p" 912
  vm_write 912 scsi0 4 0xd1
  bc "full on pve1" "$p" 912 scsi0 full
  vm_write 912 scsi0 0 0xd2
  qmp_log 912 premigrate
  node_at 1 qm migrate 912 pve2 --online --with-local-disks --targetstorage local-lvm
  [ "$(vm_node 912)" = 2 ] || fail "VM 912 is not on node 2 after the migration"
  remote 2 node_vm_start 912
  vm_write 912 scsi0 8 0xd3
  record_on_both 912
  cur_host=$host2_id
  bc "increment on pve2 after the live migration" "$p" 912 scsi0 incremental
  cur_host=$host1_id
}

vm_migrate_offline() {
  local p=vm917
  vm_new 917 local-lvm:1
  vm_policy "$p" 917
  vm_write 917 scsi0 4 0xd4
  bc "full on pve1" "$p" 917 scsi0 full
  vm_write 917 scsi0 0 0xd5
  vm_cmd 917 qm stop 917
  node_at 1 qm migrate 917 pve2 --with-local-disks --targetstorage local-lvm
  [ "$(vm_node 917)" = 2 ] || fail "VM 917 is not on node 2 after the migration"
  remote 2 node_vm_start 917
  record_on_both 917
  cur_host=$host2_id
  bc "after the offline migration" "$p" 917 scsi0 full:bitmap_recreated
  vm_write 917 scsi0 8 0xd6
  bc "increment on pve2" "$p" 917 scsi0 incremental
  cur_host=$host1_id
}

# The record of the consumer is in pmxcfs, so both nodes see it.
record_on_both() {
  local n
  for n in 1 2; do
    node_at "$n" test -s "/etc/pve/priv/lodestore/vm/$1.json" || fail "the record /etc/pve/priv/lodestore/vm/$1.json is not on pve$n"
  done
}

vm_two_policies() {
  local a=vm913 b=vm913b
  vm_new 913 local-lvm:1
  vm_policy "$a" 913
  vm_policy "$b" 913
  vm_write 913 scsi0 4 0xe1
  bc "policy A full" "$a" 913 scsi0 full
  vm_write 913 scsi0 0 0xe2
  bc "policy B" "$b" 913 scsi0 full:bitmap_other_consumer
  vm_write 913 scsi0 8 0xe3
  bc "policy A after B" "$a" 913 scsi0 full:bitmap_other_consumer
  vm_write 913 scsi0 12 0xe4
  bc "policy A again" "$a" 913 scsi0 incremental
}

# After two increments the next run is a verification read; the server queues an
# ordinary run right behind it, which must be an increment (the main bitmap is
# untouched) and carries the result.
vm_verify_match() {
  local p=vm914 verify facts f
  vm_new 914 local-lvm:1
  vm_policy "$p" 914 2
  vm_write 914 scsi0 4 0xf1
  bc "full" "$p" 914 scsi0 full
  vm_write 914 scsi0 0 0xf2
  bc "increment 1" "$p" 914 scsi0 incremental
  vm_write 914 scsi0 8 0xf3
  bc "increment 2" "$p" 914 scsi0 incremental
  vm_write 914 scsi0 12 0xf4
  bc "verification read" "$p" 914 scsi0 full:verification
  f=$last_snap
  assert_role "$f" verification
  find_followup "$p"
  finish_job "$followup"
  check_snapshot "ordinary run after the verification" 914 scsi0 incremental
  for _ in $(seq 150); do
    facts=$(vm_facts "$f")
    verify=$(jq -r '.verification.result // ""' <<<"$facts")
    [ -z "$verify" ] || break
    sleep 2
  done
  [ "$verify" = matched ] || fail "the verification read $f ended as '$verify', expected matched"
  row "$scenario" "verification result" scsi0 - "$(jq -r '.verification.checked' <<<"$facts") of $(jq -r '.verification.total' <<<"$facts") chunks" "$verify" - -
}

# A write behind the back of QEMU: the verification read finds it, the chain is
# marked, nothing is deleted and the next backup reads the disk in full.
vm_bypass_mismatch() {
  local p=vm915 s0 s1 s2 f x before after alerts marks id _
  vm_new 915 local-lvm:1
  vm_policy "$p" 915 2
  vm_write 915 scsi0 4 0x11
  bc "full" "$p" 915 scsi0 full
  s0=$last_snap
  vm_write 915 scsi0 0 0x12
  bc "increment 1" "$p" 915 scsi0 incremental
  s1=$last_snap
  vm_write 915 scsi0 8 0x13
  bc "increment 2" "$p" 915 scsi0 incremental
  s2=$last_snap
  vm_remote 915 node_dd_bypass 915 scsi0 3
  bc "verification read after the dd" "$p" 915 scsi0 full:verification
  f=$last_snap
  find_followup "$p"
  finish_job "$followup"
  x=$last_snap
  vm_facts "$x" >/dev/null
  before=$(api GET "/api/v1/hosts/$host1_id/snapshots?source_type=proxmox-vm" | jq -r .total)
  for _ in $(seq 150); do
    alerts=$(alerts_firing incremental_mismatch)
    [ "$alerts" != 0 ] || sleep 2
    [ "$alerts" = 0 ] || break
  done
  [ "$alerts" != 0 ] || fail "no incremental_mismatch alert is firing"
  api GET /api/v1/alerts | jq -e '[.alerts[] | select(.type == "incremental_mismatch")][0].severity | ascii_downcase == "critical"' >/dev/null ||
    fail "the incremental_mismatch alert is not critical"
  after=$(api GET "/api/v1/hosts/$host1_id/snapshots?source_type=proxmox-vm" | jq -r .total)
  [ "$before" = "$after" ] || fail "the number of snapshots changed from $before to $after"
  marks=$(api GET "/api/v1/hosts/$host1_id/snapshots?source_type=proxmox-vm" | jq -c '[.items[] | {id, unreliable}]')
  for id in "$x" "$s2" "$s1"; do
    jq -e --arg i "$id" '.[] | select(.id == $i) | .unreliable' <<<"$marks" >/dev/null || fail "snapshot $id is not marked unreliable: $marks"
  done
  for id in "$s0" "$f"; do
    jq -e --arg i "$id" '.[] | select(.id == $i) | .unreliable | not' <<<"$marks" >/dev/null || fail "snapshot $id is marked unreliable: $marks"
  done
  row "$scenario" "alert and marks" scsi0 - "$alerts alert, 3 snapshots marked, $before = $after snapshots" "incremental_mismatch" - -
  bc "backup after the mismatch" "$p" 915 scsi0 full:parent_unreliable
}

suite_vm() {
  run_scenario vm_chain
  run_scenario vm_stop_start
  run_scenario vm_resize
  run_scenario vm_migrate
  run_scenario vm_migrate_offline
  run_scenario vm_two_policies
  scenarios_finish
}

# The verification read has its own job: it needs one node and a few minutes.
suite_vm_verify() {
  run_scenario vm_verify_match
  run_scenario vm_bypass_mismatch
  scenarios_finish
}

# ---- scenarios: suite vm-lifecycle --------------------------------------

# A RAM snapshot taken between two backups and rolled back: the next backup of
# the disk reads it in full.
vm_rollback_vmstate() {
  local p=vm920
  vm_new 920 local-lvm:1
  vm_policy "$p" 920
  vm_write 920 scsi0 4 0x21
  bc "full" "$p" 920 scsi0 full
  vm_cmd 920 qm snapshot 920 ram1 --vmstate 1
  vm_write 920 scsi0 8 0x22
  bc "increment after the RAM snapshot" "$p" 920 scsi0 incremental
  vm_cmd 920 qm rollback 920 ram1
  vm_start 920
  bc "after the rollback" "$p" 920 scsi0 full:vm_state_loaded full:bitmap_recreated
  vm_write 920 scsi0 12 0x23
  bc "increment after the full read" "$p" 920 scsi0 incremental
  vm_cmd 920 qm delsnapshot 920 ram1
}

vm_hibernate_resume() {
  local p=vm921
  vm_new 921 local-lvm:1
  vm_policy "$p" 921
  vm_write 921 scsi0 4 0x31
  bc "full" "$p" 921 scsi0 full
  vm_write 921 scsi0 8 0x32
  vm_cmd 921 qm suspend 921 --todisk 1
  vm_start 921
  bc "after hibernation" "$p" 921 scsi0 incremental full:vm_state_loaded full:bitmap_recreated
}

vm_disk_move() {
  local p=vm922
  vm_new 922 local-lvm:1
  vm_policy "$p" 922
  vm_write 922 scsi0 4 0x41
  bc "full" "$p" 922 scsi0 full
  vm_write 922 scsi0 8 0x42
  vm_cmd 922 qm disk move 922 scsi0 dirstore --format qcow2 --delete 1
  bc "after qm disk move" "$p" 922 scsi0 incremental full:bitmap_recreated
  vm_write 922 scsi0 12 0x43
  bc "increment after the move" "$p" 922 scsi0 incremental
}

# Writes that arrive while a backup runs are in the next one.
vm_write_during_backup() {
  local p=vm923 stop=/var/tmp/e2e-stop-923 wpid
  vm_new 923 local-lvm:1
  vm_policy "$p" 923
  vm_write 923 scsi0 4 0x51
  bc "full" "$p" 923 scsi0 full
  node_at 1 rm -f "$stop"
  remote 1 node_vm_write_loop 923 scsi0 "$stop" >"$logs/writer-923.log" 2>&1 &
  wpid=$!
  sleep 3
  vm_backup "$p"
  node_at 1 touch "$stop"
  wait "$wpid" || true
  row "$scenario" "backup under writes" scsi0 - - incremental - "$last_secs"
  bc "after the writes stopped" "$p" 923 scsi0 incremental
}

# A disk that a second machine lists is read in full, and goes back to
# increments once the second machine lets go of it.
vm_shared_disk() {
  local p=vm924
  vm_new 924 local-lvm:1
  vm_policy "$p" 924
  vm_write 924 scsi0 4 0x61
  bc "full" "$p" 924 scsi0 full
  vm_remote 924 node_share_disk 925 924 scsi0
  vm_write 924 scsi0 8 0x62
  bc "disk listed by VM 925" "$p" 924 scsi0 full:disk_shared
  vm_remote 924 node_unshare_disk 925
  vm_write 924 scsi0 12 0x63
  bc "disk no longer listed" "$p" 924 scsi0 incremental
  vm_cmd 924 qm destroy 925 --skiplock 1
}

# A RAM snapshot is rolled back between a verification read and the ordinary run
# behind it: that run is an increment and its result is inconclusive. The run
# behind the verification read is held back by the global lock of vzdump, which a
# waiting flock takes the moment the verification read lets it go.
vm_verify_rollback() {
  local p=vm926 hold=/var/tmp/e2e-hold-926 hpid facts
  vm_new 926 local-lvm:1
  vm_policy "$p" 926 1
  vm_write 926 scsi0 4 0x71
  bc "full" "$p" 926 scsi0 full
  vm_write 926 scsi0 0 0x72
  bc "increment" "$p" 926 scsi0 incremental
  vm_cmd 926 qm snapshot 926 ram2 --vmstate 1
  vm_write 926 scsi0 8 0x73
  node_at 1 rm -f "$hold"
  remote 1 node_hold_vzdump_lock 926 "$hold" >"$logs/hold-926.log" 2>&1 &
  hpid=$!
  vm_backup "$p"
  check_snapshot "verification read" 926 scsi0 full:verification
  find_followup "$p"
  vm_cmd 926 qm rollback 926 ram2
  vm_start 926
  node_at 1 touch "$hold"
  wait "$hpid" || true
  finish_job "$followup"
  check_snapshot "ordinary run after the rollback" 926 scsi0 incremental
  facts=$(vm_facts "$last_snap")
  [ "$(jq -r '[.disks[] | select(.name == "scsi0")][0].verification.result // ""' <<<"$facts")" = inconclusive ] ||
    fail "the result of the run after the rollback is not inconclusive: $(jq -c '.disks' <<<"$facts")"
  [ "$(alerts_firing incremental_mismatch)" = 0 ] || fail "an incremental_mismatch alert is firing after a rollback"
  [ "$(api GET "/api/v1/hosts/$host1_id/snapshots?source_type=proxmox-vm" | jq '[.items[] | select(.unreliable)] | length')" = 0 ] ||
    fail "a snapshot is marked unreliable after a rollback"
  vm_cmd 926 qm delsnapshot 926 ram2
}

# EFI disk and TPM: the names of the block nodes are logged and each disk is recorded.
vm_efi_tpm() {
  local p=vm928 stop=/var/tmp/e2e-stop-928 spid facts
  vm_new 928 local-lvm:1 --bios ovmf --efidisk0 local-lvm:1,efitype=4m --tpmstate0 local-lvm:1,version=v2.0
  qmp_log 928 nodes
  vm_policy "$p" 928
  vm_write 928 scsi0 4 0x81
  node_at 1 rm -f "$stop"
  remote 1 node_qmp_sample 928 "$stop" >"$logs/qmp-sampled-928.log" 2>&1 &
  spid=$!
  vm_backup "$p"
  node_at 1 touch "$stop"
  wait "$spid" || true
  check_snapshot "full" 928 scsi0 full
  facts=$(vm_facts "$last_snap")
  row "$scenario" "disks recorded" "-" "-" "-" "$(jq -r '[.disks[] | "\(.name) \(.mode) \(.full_reason // "-")"] | join(", ")' <<<"$facts")" - -
  jq -e '[.disks[].name] | (index("efidisk0") != null) and (index("tpmstate0") != null)' <<<"$facts" >/dev/null ||
    fail "the snapshot does not list efidisk0 and tpmstate0: $(jq -c '[.disks[].name]' <<<"$facts")"
  [ "$(jq -r '[.disks[] | select(.name == "tpmstate0")][0].full_reason' <<<"$facts")" = tpm_state ] ||
    fail "tpmstate0 was not read in full for tpm_state"
  vm_write 928 scsi0 8 0x82
  bc "increment" "$p" 928 scsi0 incremental
}

suite_vm_lifecycle() {
  run_scenario vm_rollback_vmstate
  run_scenario vm_hibernate_resume
  run_scenario vm_disk_move
  run_scenario vm_write_during_backup
  run_scenario vm_shared_disk
  run_scenario vm_verify_rollback
  run_scenario vm_efi_tpm
  scenarios_finish
}

# ---- scenarios: suite vm-storage ----------------------------------------

# One machine on one storage: a full read, a write, an increment, and where the
# fleecing image lived.
storage_matrix() {
  local vmid=$1 disk=$2 p fleece
  p=vm$vmid
  vm_new "$vmid" "$disk"
  vm_policy "$p" "$vmid"
  vm_write "$vmid" scsi0 4 0x91
  bc "full" "$p" "$vmid" scsi0 full
  vm_write "$vmid" scsi0 0 0x92
  expect_read=4194304 bc "increment" "$p" "$vmid" scsi0 incremental
  fleece=$(vm_remote "$vmid" node_fleecing_volume "$vmid")
  row "$scenario" "fleecing image" scsi0 "${disk%%:*}" - "${fleece:-not found in the task logs}" - -
}

storage_dir_qcow2() {
  storage_matrix 931 dirstore:1,format=qcow2
}

storage_dir_raw() {
  storage_matrix 932 dirstore:1,format=raw
}

storage_lvm_thin() {
  storage_matrix 933 local-lvm:1
}

storage_zfs() {
  storage_matrix 934 zfs-lab:1
}

suite_vm_storage() {
  run_scenario storage_dir_qcow2
  run_scenario storage_dir_raw
  run_scenario storage_lvm_thin
  run_scenario storage_zfs
  scenarios_finish
}

# ---- the restore suites: the node side -----------------------------------

DEBIAN_NODE_IMAGE=/var/tmp/debian-genericcloud.qcow2

# 1 when QEMU can use KVM on this node, else 0.
node_kvm_flag() {
  if [ -c /dev/kvm ] && grep -qwE 'vmx|svm' /proc/cpuinfo; then echo 1; else echo 0; fi
}

# The block path of a disk of a machine, the logical volume activated.
node_vm_path() {
  local volid
  volid=$(qm config "$1" | sed -n "/^$2: /{s/^$2: \\([^,]*\\).*/\\1/p;q}")
  [ -n "$volid" ] || { echo "VM $1 has no disk $2" >&2; return 1; }
  case $volid in
    local-lvm:*) lvchange -ay -K "pve/${volid#*:}" >/dev/null 2>&1 || true ;;
    e2ethin:*) lvchange -ay -K "e2ethin/${volid#*:}" >/dev/null 2>&1 || true ;;
  esac
  pvesm path "$volid"
}

# Writes LEN MiB of a byte (one character) or of `random` at OFFSET MiB of a
# disk of a stopped machine, behind the back of QEMU: node_vm_pattern VMID DEV BYTE OFFSET LEN.
node_vm_pattern() {
  set -euo pipefail
  local path
  path=$(node_vm_path "$1" "$2")
  if [ "$3" = random ]; then
    head -c "$(($5 * 1048576))" /dev/urandom
  else
    head -c "$(($5 * 1048576))" /dev/zero | tr '\0' "$3"
  fi | dd of="$path" bs=1M seek="$4" conv=notrunc oflag=direct status=none
}

# COUNT random chunks of LEN MiB, one at every STEP MiB from the start:
# node_vm_spread VMID DEV STEP LEN COUNT.
node_vm_spread() {
  set -euo pipefail
  local path i
  path=$(node_vm_path "$1" "$2")
  for i in $(seq 0 $(($5 - 1))); do
    head -c "$(($4 * 1048576))" /dev/urandom | dd of="$path" bs=1M seek=$((i * $3)) conv=notrunc oflag=direct status=none
  done
}

node_uuid() {
  cat /proc/sys/kernel/random/uuid
}

# The files the restore suites need on the node: the bridge, the storage `local`
# with snippets, the hook and the cloud-init file, an ISO.
node_restore_prepare() {
  set -euo pipefail
  ip link show vmbr0 >/dev/null 2>&1 || { ip link add vmbr0 type bridge; ip link set vmbr0 up; }
  pvesm set local --content iso,vztmpl,backup,snippets
  mkdir -p /var/lib/vz/snippets /var/lib/vz/template/iso
  printf '#!/usr/bin/perl\nexit 0;\n' >/var/lib/vz/snippets/lodestore-e2e-hook.pl
  chmod 0755 /var/lib/vz/snippets/lodestore-e2e-hook.pl
  printf '#cloud-config\nhostname: lodestore-e2e\n' >/var/lib/vz/snippets/lodestore-e2e-user.yaml
  head -c 1048576 /dev/urandom >/var/lib/vz/template/iso/e2e.iso
  pveversion
  echo "max_part=$(cat /sys/module/nbd/parameters/max_part 2>/dev/null || echo 'module not loaded')"
}

# A machine from the Debian image: serial console, no guest agent.
node_vm_from_image() {
  set -euo pipefail
  local vmid=$1 kvm=$2 uuid=$3 image=$4
  qm create "$vmid" --name "e2e$vmid" --memory 512 --cores 2 --scsihw virtio-scsi-single \
    --scsi0 "local-lvm:0,import-from=$image" --serial0 socket --vga serial0 \
    --boot order=scsi0 --net0 virtio,bridge=vmbr0 --agent 0 --kvm "$kvm" --smbios1 "uuid=$uuid" </dev/null
}

# Keys a restore must not carry over.
node_plant_hostile_vm_keys() {
  set -euo pipefail
  qm set "$1" --args '-smbios type=11,value=lodestore-e2e' --hookscript local:snippets/lodestore-e2e-hook.pl \
    --cicustom user=local:snippets/lodestore-e2e-user.yaml </dev/null
}

node_vm_snapshot() {
  set -euo pipefail
  qm snapshot "$1" "$2" </dev/null
}

node_vm_shutdown() {
  qm shutdown "$1" --timeout 120 </dev/null || qm stop "$1" --timeout 30 </dev/null
  [ "$(qm status "$1")" = "status: stopped" ]
}

# Reads the first serial port of a machine until the login prompt shows and
# prints `socket=PATH` and `login`. Proxmox VE puts the socket at
# /var/run/qemu-server/VMID.serial0; if that is no socket after 20 seconds, the
# one *.serial0 there is used.
node_wait_serial_login() {
  perl -e '
    use strict;
    use warnings;
    use IO::Socket::UNIX;
    use IO::Select;
    use Time::HiRes qw(time sleep);
    my ($vmid, $timeout) = @ARGV;
    my $start = time;
    my $path = "/var/run/qemu-server/$vmid.serial0";
    my ($sock, $buf, $nudge) = (undef, "", 0);
    while (time - $start < $timeout) {
      if (!$sock) {
        if (!-S $path && time - $start > 20) {
          my @all = glob("/var/run/qemu-server/*.serial0");
          my ($pick) = grep { index($_, "/$vmid.") >= 0 } @all;
          $pick = $all[0] if !$pick && @all == 1;
          $path = $pick if $pick;
        }
        $sock = IO::Socket::UNIX->new(Peer => $path, Type => SOCK_STREAM);
        if (!$sock) { sleep 1; next; }
        $sock->autoflush(1);
        print "socket=$path\n";
      }
      if (time - $nudge > 5) { print $sock "\r\n"; $nudge = time; }
      if (IO::Select->new($sock)->can_read(1)) {
        my $n = sysread($sock, my $chunk, 4096);
        if (!$n) { undef $sock; next; }
        $buf .= $chunk;
        $buf = substr($buf, -4096) if length($buf) > 8192;
        if ($buf =~ /login:/) { print "login\n"; exit 0; }
      }
    }
    print STDERR "no login prompt in $timeout s, last output:\n", substr($buf, -400), "\n";
    exit 1;
  ' "$1" "$2"
}

# ---- the restore suites: the runner side ---------------------------------

vm_kvm=1
login_socket=
login_secs=0
rjob=
rsecs=0

job_secs() {
  local detail started finished
  detail=$(api GET "/api/v1/jobs/$1")
  started=$(jq -r '.started_at // 0' <<<"$detail")
  finished=$(jq -r '.finished_at // 0' <<<"$detail")
  echo $(((finished - started) / 1000))
}

# Waits for the end of a job and prints its state; a failed job is not a failure here.
job_end() {
  local job=$1 state _
  for _ in $(seq 450); do
    state=$(api GET "/api/v1/jobs/$job" | jq -r .state)
    case $state in
      succeeded | warnings | failed | cancelled | interrupted)
        printf '%s' "$state"
        return 0
        ;;
    esac
    sleep 2
  done
  fail "job $job did not end within 15 minutes"
}

# The facts of an agent that the restore API shows are refreshed when the agent
# starts and every five minutes: restarts it and waits until the target VM VMID
# of the snapshot shows what PRED (a jq test of the target) says.
wait_target() {
  local snap=$1 vmid=$2 pred=$3 _
  node systemctl restart lodestore-agent
  for _ in $(seq 90); do
    if api GET "/api/v1/restore/guest-targets?snapshot_id=$snap" 2>/dev/null |
      jq -e --argjson v "$vmid" "[.replace[] | select(.vmid == \$v)][0] | . != null and ($pred)" >/dev/null 2>&1; then
      wait_for "pve1 to be online" host_named_online pve1
      return 0
    fi
    sleep 2
  done
  fail "the restore API does not show VM $vmid as expected ($pred) after 3 minutes"
}

vm_restore_prepare() {
  local out img
  scenario=prepare
  vm_kvm=$(on_node node_kvm_flag)
  out=$(on_node node_restore_prepare 2>&1) || { printf '%s\n' "$out" >&2; fail "the node could not be prepared"; }
  printf '%s\n' "$out"
  row prepare environment - - "KVM in the node: $vm_kvm" "$(grep -E '^pve-manager' <<<"$out" | head -n 1) $(grep '^max_part=' <<<"$out")" - -
  if [ "$suite" = vm-restore ]; then
    img=${PVE_WORKDIR:-$HOME/.cache/lodestore-nested-pve}/$(basename "$(sed -n 's/^DEBIAN_IMAGE_URL=//p' "$lab")")
    [ -f "$img" ] || fail "the Debian image $img is not in the cache of the lab"
    push "$img" "$DEBIAN_NODE_IMAGE" 0644
  fi
}

# Waits for the login prompt on the first serial port of a machine; sets
# login_socket and login_secs.
vm_login_wait() {
  local vmid=$1 t=180 out started=$SECONDS
  [ "$vm_kvm" = 1 ] || t=600
  out=$(remote 1 node_wait_serial_login "$vmid" "$t") || fail "VM $vmid showed no login prompt on serial0 in $t s"
  printf '%s\n' "$out" >&2
  login_socket=$(sed -n 's/^socket=//p' <<<"$out" | head -n 1)
  login_secs=$((SECONDS - started))
}

# Queues a restore of $last_snap as a new VM and waits; sets rjob and rsecs.
vm_restore_to() {
  local vmid=$1
  rjob=$(api POST /api/v1/restores/guest "$(jq -n --arg s "$last_snap" --arg h "$host1_id" --argjson v "$vmid" \
    '{snapshot_id: $s, target_host_id: $h, vmid: $v}')" | jq -r .job_id)
  [ -n "$rjob" ] && [ "$rjob" != null ] || fail "the restore as VM $vmid queued no job"
  wait_job "$rjob"
  rsecs=$(job_secs "$rjob")
}

# The MAC address of a net line and the SMBIOS uuid of a machine.
vm_mac() {
  node qm config "$1" | sed -n "s/^$2: [^=]*=\\([0-9A-Fa-f:]*\\).*/\\1/p"
}

vm_uuid() {
  node qm config "$1" | sed -n 's/^smbios1: .*uuid=\([0-9a-f-]*\).*/\1/p'
}

# ---- scenarios: suite vm-restore -----------------------------------------

# A Debian machine with hostile keys: it boots, is backed up stopped, comes back
# as a new VM with the same disk bytes, without the keys, and boots again.
vm_restore_new() {
  local src=950 new=951 p=vm950 uuid want got res config conf mac_old mac_new uuid_new reasons key
  uuid=$(on_node node_uuid)
  on_node node_vm_from_image "$src" "$vm_kvm" "$uuid" "$DEBIAN_NODE_IMAGE"
  on_node node_plant_hostile_vm_keys "$src"
  vm_start "$src"
  vm_login_wait "$src"
  row "$scenario" "baseline boot of VM $src" scsi0 local-lvm "serial socket $login_socket" "login prompt in $login_secs s (kvm $vm_kvm)" - "$login_secs"
  on_node node_vm_shutdown "$src"
  on_node node_vm_snapshot "$src" e2e
  vm_policy "$p" "$src"
  vm_backup "$p"
  want=$(volume_sum "$src" scsi0)
  vm_restore_to "$new"
  res=$(api GET "/api/v1/jobs/$rjob")
  jq '.restore_result.guest' <<<"$res"
  [ "$(node qm status "$new")" = "status: stopped" ] || fail "VM $new is not stopped after the restore"
  config=$(node qm config "$new")
  conf=$(node cat "/etc/pve/qemu-server/$new.conf")
  printf '%s\n' "$config"
  grep -qx 'onboot: 0' <<<"$config" || fail "VM $new has no onboot: 0"
  for key in args hookscript cicustom; do
    ! grep -q "^$key:" <<<"$conf" || fail "VM $new kept the key $key"
  done
  ! grep -Eq '^(\[|parent:|snaptime:)' <<<"$conf" || fail "VM $new kept a Proxmox snapshot section"
  mac_old=$(vm_mac "$src" net0)
  mac_new=$(vm_mac "$new" net0)
  [ -n "$mac_new" ] && [ "$mac_new" != "$mac_old" ] || fail "VM $new has the MAC address '$mac_new' of VM $src ('$mac_old')"
  uuid_new=$(vm_uuid "$new")
  [ -n "$uuid_new" ] && [ "$uuid_new" != "$uuid" ] || fail "VM $new has the smbios1 uuid '$uuid_new' of VM $src"
  reasons=$(jq -r '[.restore_result.guest.dropped[] | .reason] | join(",")' <<<"$res")
  # No `section`: vzdump stops copying the configuration at the first snapshot section, so the
  # snapshot has `parent:` but no section to drop; the configuration above is checked for both.
  for key in args hookscript snippet; do
    jq -e --arg r "$key" '.restore_result.guest.dropped | any(.reason == $r)' <<<"$res" >/dev/null ||
      fail "the job report names no dropped key for the reason $key (reasons: $reasons)"
  done
  got=$(volume_sum "$new" scsi0)
  [ "$got" = "$want" ] || fail "the disk of VM $new differs from VM $src before the first start (sha256 $got, $want)"
  row "$scenario" "restore as VM $new" scsi0 local-lvm "dropped: $reasons" "stopped, onboot 0, new MAC and uuid, sha256 equal" "${got:0:16}" "$rsecs"
  vm_start "$new"
  vm_login_wait "$new"
  row "$scenario" "boot of the restored VM $new" scsi0 local-lvm "serial socket $login_socket" "login prompt in $login_secs s (kvm $vm_kvm)" "${got:0:16}" "$login_secs"
}

# The parser of Proxmox VE against the filter, on the corpus of the format tests.
vm_filter_differential() {
  local out
  [ -s "$vm_corpus" ] || fail "no corpus at $vm_corpus"
  push "$vm_corpus" /root/vm-corpus.jsonl 0600
  push "$root/deploy/proxmox/t/check-filtered-vm-config.pl" /root/check-filtered-vm-config.pl 0755
  out=$(node perl /root/check-filtered-vm-config.pl /root/vm-corpus.jsonl 2>&1) || {
    printf '%s\n' "$out" >"$logs/vm-filter-violations.log"
    printf '%s\n' "$out" | tail -n 60 >&2
    fail "the filter of VM configurations has violations against the parser of Proxmox VE"
  }
  printf '%s\n' "$out" | tail -n 5
  row "$scenario" "filter_vm against PVE::QemuServer" - - "$(wc -l <"$vm_corpus") cases" "$(printf '%s\n' "$out" | tail -n 1 | sed 's/^checked [0-9]* configurations against PVE::QemuServer: //')" - -
}

# ---- the restore suites: replace, refusals, disks, guest LVM, slow and stalled bucket ----

# A stopped machine without a guest: node_vm_stopped VMID KVM qm-create-args...
node_vm_stopped() {
  set -euo pipefail
  local vmid=$1 kvm=$2
  shift 2
  qm create "$vmid" --name "e2e$vmid" --memory 128 --kvm "$kvm" "$@" </dev/null
}

# Builds a guest disk on the whole volume of scsi0: an LVM physical volume with
# volume group VG, one logical volume with a file system (a label, a uuid and
# 128 MiB of random data). LVM runs with a configuration of its own that sees
# only the loop device, and udev is told to leave the loop device alone, so the
# volume group never shows up in the LVM of the node.
node_guest_pv() {
  set -euo pipefail
  local vmid=$1 vg=$2 path dir=/var/tmp/e2e-guest-lvm img loop rule=/run/udev/rules.d/00-lodestore-e2e-loop.rules
  path=$(node_vm_path "$vmid" scsi0)
  rm -rf "$dir"
  mkdir -p "$dir/mnt" "$dir/dev" /run/udev/rules.d
  img=$dir/disk.img
  truncate -s "$(blockdev --getsize64 "$path")" "$img"
  printf 'SUBSYSTEM=="block", KERNEL=="loop*", ENV{SYSTEMD_READY}="0", ENV{UDISKS_IGNORE}="1", ENV{UDEV_DISABLE_PERSISTENT_STORAGE_RULES_FLAG}="1"\n' >"$rule"
  udevadm control --reload
  loop=$(losetup --find --show "$img")
  # A device folder of its own: vgcreate refuses a name for which /dev/NAME exists, and the node has /dev/pve.
  printf 'devices {\n  dir = "%s/dev"\n  filter = [ "a|^%s$|", "r|.*|" ]\n  use_devicesfile = 0\n  scan_lvs = 0\n}\nactivation {\n  udev_sync = 0\n  udev_rules = 0\n  verify_udev_operations = 0\n}\n' "$dir" "$loop" >"$dir/lvm.conf"
  export LVM_SYSTEM_DIR=$dir
  pvcreate -ff -y "$loop" >&2
  vgcreate "$vg" "$loop" >&2
  lvcreate -y -n e2eguestlv -l '60%FREE' "$vg" >&2
  mkfs.ext4 -q -L e2e-guest -U 3f0c2a52-9d7e-4a53-8c2b-0d1e2f3a4b5c "$dir/dev/$vg/e2eguestlv"
  mount "$dir/dev/$vg/e2eguestlv" "$dir/mnt"
  head -c 134217728 /dev/urandom >"$dir/mnt/data.bin"
  sync
  umount "$dir/mnt"
  vgchange -an "$vg" >&2 || dmsetup remove -f "$vg-e2eguestlv" >&2
  unset LVM_SYSTEM_DIR
  losetup -d "$loop"
  rm -f "$rule"
  udevadm control --reload
  dd if="$img" of="$path" bs=4M conv=notrunc oflag=direct status=none
  rm -rf "$dir"
}

# Samples the host while a restore runs until the stop file shows (or 15 minutes
# pass): by-* links to nbd, the udev properties of every attached device, the
# device-mapper names of the guest volume and what `vgs` says.
node_watch_nbd() {
  local stop=$1 log=$2 end=$((SECONDS + 900)) dev name props flag fs
  : >"$log"
  while [ ! -e "$stop" ] && [ "$SECONDS" -lt "$end" ]; do
    {
      echo "T $(date +%s)"
      find /dev/disk -lname '*nbd*' ! -path '/dev/disk/by-diskseq/*' 2>/dev/null | sed 's/^/LINK /'
      for dev in /sys/block/nbd*; do
        [ -e "$dev/pid" ] || continue
        name=${dev##*/}
        props=$(udevadm info --query=property --name="/dev/$name" 2>&1 || true)
        flag=$(grep -c '^UDEV_DISABLE_PERSISTENT_STORAGE_RULES_FLAG=1$' <<<"$props" || true)
        fs=$(sed -n 's/^ID_FS_TYPE=\(.*\)$/\1/p' <<<"$props")
        echo "NBD $name flag=$flag fstype=${fs:--} max_part=$(cat /sys/module/nbd/parameters/max_part)"
        find /dev -maxdepth 1 -name "${name}p*" 2>/dev/null | sed 's/^/PART /'
      done
      dmsetup ls 2>/dev/null | grep -E 'e2eguestlv' | sed 's/^/DM /'
      vgs --noheadings -o vg_name,vg_uuid 2>&1 | sed 's/^/VGS /'
    } >>"$log" 2>&1
    sleep 0.5
  done
}

node_has_nbd() {
  ls /sys/block/nbd*/pid >/dev/null 2>&1
}

node_dmesg_lines() {
  dmesg | wc -l
}

node_dmesg_nbd() {
  dmesg | tail -n +"$(($1 + 1))" | grep -iE 'nbd|stuck|timed out|I/O error' || true
}

node_lvm_state() {
  vgs --noheadings -o vg_name,vg_uuid 2>&1
  lvs --noheadings -o vg_name,lv_name 2>&1
  dmsetup ls
}

tcx() {
  if [ "$(id -u)" = 0 ]; then tc "$@"; else sudo tc "$@"; fi
}

# 300 ms more on every packet to the port of MinIO (the agent of the node reaches
# it through the loopback of this machine).
netem_on() {
  tcx qdisc add dev lo root handle 1: prio
  tcx qdisc add dev lo parent 1:3 handle 30: netem delay 300ms
  tcx filter add dev lo parent 1:0 protocol ip prio 3 u32 match ip dport 9000 0xffff flowid 1:3
  touch "$work/netem-on"
}

netem_off() {
  tcx qdisc del dev lo root 2>/dev/null
  rm -f "$work/netem-on"
  return 0
}

# Pauses MinIO for $1 seconds as soon as the node has an nbd device attached,
# unless job $2 ends first. Prints the epoch seconds of the pause and of its end.
stall_minio() {
  local secs=$1 job=$2 _
  trap 'kill -CONT "$minio_pid" 2>/dev/null' EXIT
  for _ in $(seq 1800); do
    if on_node node_has_nbd; then
      kill -STOP "$minio_pid"
      echo "paused $(date +%s)"
      sleep "$secs"
      kill -CONT "$minio_pid"
      echo "resumed $(date +%s)"
      return 0
    fi
    case $(api GET "/api/v1/jobs/$job" | jq -r .state) in
      succeeded | warnings | failed | cancelled | interrupted)
        echo "the job ended before a device was attached" >&2
        return 1
        ;;
    esac
    sleep 0.5
  done
  echo "no nbd device appeared" >&2
  return 1
}

# Posts a request without failing; sets api_code and api_body.
api_try() {
  local method=$1 path=$2 body=${3:-}
  local args=(-sS -o "$work/api-try.out" -w '%{http_code}' -X "$method" -b "$jar" -c "$jar" -H "x-csrf-token: $csrf")
  [ -z "$body" ] || args+=(-H 'content-type: application/json' --data "$body")
  api_code=$(curl "${args[@]}" "$base$path") || api_code=000
  api_body=$(cat "$work/api-try.out")
}

step_up() {
  api POST /api/v1/auth/step-up "$(jq -n --arg p "$admin_password" '{password: $p}')" >/dev/null
}

# replace_body SNAPSHOT VMID [STORAGE]
replace_body() {
  jq -n --arg s "$1" --arg h "$host1_id" --argjson v "$2" --arg st "${3:-}" \
    '{snapshot_id: $s, target_host_id: $h, replace_vmid: $v, confirm_other_guest: true}
      + (if $st == "" then {} else {storage: $st} end)'
}

# Queues a replace of VM $2 with snapshot $1 and prints the job id.
vm_replace() {
  step_up
  api_try POST /api/v1/restores/guest "$(replace_body "$1" "$2")"
  [ "${api_code:0:1}" = 2 ] || { echo "the replace was refused: HTTP $api_code $api_body" >&2; return 1; }
  jq -r .job_id <<<"$api_body"
}

# A replace the server or the agent must refuse with CODE: expect_refusal CODE SNAPSHOT VMID [STORAGE].
expect_refusal() {
  local code=$1 snap=$2 vmid=$3 job state ec
  refused_job=
  step_up
  api_try POST /api/v1/restores/guest "$(replace_body "$snap" "$vmid" "${4:-}")"
  if [ "${api_code:0:1}" = 2 ]; then
    job=$(jq -r .job_id <<<"$api_body")
    state=$(job_end "$job")
    ec=$(api GET "/api/v1/jobs/$job" | jq -r '.error_code // ""')
    [ "$state" = failed ] && [ "$ec" = "$code" ] ||
      fail "the replace of VM $vmid was queued and ended $state ($ec), expected a refusal $code"
    refused_job=$job
    echo "refused by the agent: $code"
  else
    grep -q "$code" <<<"$api_body" || fail "the replace of VM $vmid answered HTTP $api_code $api_body, expected $code"
    echo "refused by the server: HTTP $api_code $code"
  fi
}

# A restore of $last_snap as a new VM that is expected to fail; prints the job id.
vm_restore_to_async() {
  api_try POST /api/v1/restores/guest "$(jq -n --arg s "$last_snap" --arg h "$host1_id" --argjson v "$1" \
    '{snapshot_id: $s, target_host_id: $h, vmid: $v}')"
  [ "${api_code:0:1}" = 2 ] || { echo "the restore was refused: HTTP $api_code $api_body" >&2; return 1; }
  jq -r .job_id <<<"$api_body"
}

# ---- scenarios: suite vm-restore, replace and refusals --------------------

vm_restore_replace() {
  local src=960 tgt=961 p=vm960 mac_t=AA:BB:CC:00:00:02 uuid_t uuid_s want got unused_vol unused_sum conf job
  uuid_s=$(on_node node_uuid)
  uuid_t=$(on_node node_uuid)
  on_node node_vm_stopped "$src" "$vm_kvm" --scsi0 local-lvm:1 --net0 virtio=AA:BB:CC:00:00:01,bridge=vmbr0 --smbios1 "uuid=$uuid_s"
  remote 1 node_vm_pattern "$src" scsi0 A 4 4
  vm_policy "$p" "$src"
  vm_backup "$p"
  want=$(volume_sum "$src" scsi0)
  on_node node_vm_stopped "$tgt" "$vm_kvm" --scsi0 local-lvm:1 --scsi1 local-lvm:1 \
    --net0 "virtio=$mac_t,bridge=vmbr0" --smbios1 "uuid=$uuid_t"
  remote 1 node_vm_pattern "$tgt" scsi0 B 4 4
  remote 1 node_vm_pattern "$tgt" scsi1 C 0 8
  unused_vol=$(on_node node_volid "$tgt" scsi1)
  unused_sum=$(volume_sum "$tgt" scsi1)
  wait_target "$last_snap" "$tgt" '(.running | not) and (.has_snapshots | not)'
  job=$(vm_replace "$last_snap" "$tgt")
  [ -n "$job" ] && [ "$job" != null ] || fail "the replace of VM $tgt queued no job"
  wait_job "$job"
  rsecs=$(job_secs "$job")
  jq -e '.restore_result.guest.replaced' <<<"$(api GET "/api/v1/jobs/$job")" >/dev/null || fail "the job report does not say replaced"
  conf=$(node qm config "$tgt")
  printf '%s\n' "$conf"
  grep -q "^unused0: $unused_vol\$" <<<"$conf" || fail "the disk $unused_vol of VM $tgt is not unused0 after the replace (A10)"
  got=$(volume_sum "$tgt" scsi0)
  [ "$got" = "$want" ] || fail "scsi0 of VM $tgt differs from the snapshot (sha256 $got, $want)"
  [ "$(volume_sum "$tgt" unused0)" = "$unused_sum" ] || fail "unused0 of VM $tgt changed during the replace"
  [ "$(vm_mac "$tgt" net0 | tr a-f A-F)" = "$mac_t" ] || fail "VM $tgt lost its MAC address $mac_t"
  [ "$(vm_uuid "$tgt")" = "$uuid_t" ] || fail "VM $tgt lost its smbios1 uuid $uuid_t"
  row "$scenario" "replace of VM $tgt" scsi0 local-lvm "scsi1 kept as unused0 ($unused_vol), sha256 ${unused_sum:0:16}" "MAC and uuid of the target kept" "${got:0:16}" "$rsecs"
}

vm_restore_refusals() {
  local src=965 tgt=966 p=vm965 s0 snap uuid
  uuid=$(on_node node_uuid)
  on_node node_vm_stopped "$src" "$vm_kvm" --scsi0 local-lvm:1
  remote 1 node_vm_pattern "$src" scsi0 A 4 4
  vm_policy "$p" "$src"
  vm_backup "$p"
  snap=$last_snap
  on_node node_vm_stopped "$tgt" "$vm_kvm" --scsi0 local-lvm:1 --smbios1 "uuid=$uuid"
  remote 1 node_vm_pattern "$tgt" scsi0 B 4 4
  s0=$(volume_sum "$tgt" scsi0)

  vm_start "$tgt"
  wait_target "$snap" "$tgt" '.running'
  expect_refusal guest_running "$snap" "$tgt"
  vm_cmd "$tgt" qm stop "$tgt"
  [ "$(volume_sum "$tgt" scsi0)" = "$s0" ] || fail "the disk of VM $tgt changed after the refusal guest_running"
  row "$scenario" "target running" scsi0 - - guest_running "${s0:0:16}" -

  node ha-manager add "vm:$tgt" --state stopped
  wait_target "$snap" "$tgt" '.ha_managed'
  expect_refusal guest_ha_managed "$snap" "$tgt"
  node ha-manager remove "vm:$tgt"
  [ "$(volume_sum "$tgt" scsi0)" = "$s0" ] || fail "the disk of VM $tgt changed after the refusal guest_ha_managed"
  row "$scenario" "target in HA" scsi0 - - guest_ha_managed "${s0:0:16}" -

  node qm snapshot "$tgt" s1
  wait_target "$snap" "$tgt" '.has_snapshots'
  expect_refusal guest_target_has_snapshots "$snap" "$tgt"
  node qm delsnapshot "$tgt" s1
  [ "$(volume_sum "$tgt" scsi0)" = "$s0" ] || fail "the disk of VM $tgt changed after the refusal guest_target_has_snapshots"
  row "$scenario" "target with a snapshot" scsi0 - - guest_target_has_snapshots "${s0:0:16}" -

  node qm set "$tgt" --lock backup
  wait_target "$snap" "$tgt" '(.running | not)'
  expect_refusal guest_target_locked "$snap" "$tgt"
  no_qm "$refused_job"
  node qm unlock "$tgt"
  [ "$(volume_sum "$tgt" scsi0)" = "$s0" ] || fail "the disk of VM $tgt changed after the refusal guest_target_locked"
  row "$scenario" "target with lock: backup" scsi0 - "${refused_job:+agent, }no qm" guest_target_locked "${s0:0:16}" -
}

# Fails when job $1 (empty: refused by the server) ran qm.
no_qm() {
  [ -n "$1" ] || return 0
  api GET "/api/v1/jobs/$1/events" | jq -e '[.events[] | select(.kind == "qm_output")] | length == 0' >/dev/null ||
    fail "job $1 ran qm before it refused"
}

# The unit of the agent on the node: the drop-in of `pve install`, what systemd
# applies, and the mount of /proc/sys in the agent's namespace; then the same
# with the drop-in moved away (the unit of install.sh alone), and back.
node_agent_sandbox() {
  set -uo pipefail
  local f=/etc/systemd/system/lodestore-agent.service.d/pve.conf off=/root/e2e-pve.conf.off
  sandbox_state() {
    local pid
    pid=$(systemctl show -p MainPID --value lodestore-agent)
    printf '%s %s proc_sys=%s\n' "$1" "$(systemctl show -p ProtectKernelTunables lodestore-agent)" \
      "$(awk '$5 == "/proc/sys" {split($6, o, ","); print o[1]}' "/proc/$pid/mountinfo" | head -n 1)"
  }
  echo "dropin=$(tr '\n' ' ' <"$f")"
  sandbox_state with
  mv "$f" "$off"
  systemctl daemon-reload
  systemctl restart lodestore-agent
  sleep 2
  sandbox_state without
  mv "$off" "$f"
  systemctl daemon-reload
  systemctl restart lodestore-agent
  sleep 2
  sandbox_state restored
}

# `pve install` lifts ProtectKernelTunables for the agent on this node only,
# through a drop-in; without it the unit of install.sh keeps /proc/sys
# read-only. A stopped machine with a network card then backs up.
vm_restore_sandbox() {
  local out p=vm955
  out=$(on_node node_agent_sandbox)
  printf '%s\n' "$out"
  grep -qx 'dropin=\[Service\] ProtectKernelTunables=no ' <<<"$out" || fail "the drop-in of pve install is missing or differs"
  grep -Eqx 'with ProtectKernelTunables=no proc_sys=(rw)?' <<<"$out" ||
    fail "the agent does not run with ProtectKernelTunables=no and a writable /proc/sys"
  grep -qx 'without ProtectKernelTunables=yes proc_sys=ro' <<<"$out" || fail "without the drop-in the agent does not keep /proc/sys read-only"
  grep -Eqx 'restored ProtectKernelTunables=no proc_sys=(rw)?' <<<"$out" || fail "the agent did not get the drop-in back"
  wait_for "pve1 to be online" host_named_online pve1
  row "$scenario" "agent unit" - - "drop-in pve.conf: ProtectKernelTunables=no, /proc/sys writable" "without it: ProtectKernelTunables=yes, /proc/sys ro" - -
  on_node node_vm_stopped 955 "$vm_kvm" --scsi0 local-lvm:1 --net0 virtio,bridge=vmbr0
  remote 1 node_vm_pattern 955 scsi0 A 4 4
  vm_policy "$p" 955
  vm_backup "$p"
  check_snapshot "stopped VM with net0" 955 scsi0 '*'
}

# ---- scenarios: suite vm-restore-disks ------------------------------------

vm_restore_multi_disk() {
  local src=970 new=971 p=vm970 facts res conf want_s0 want_efi want_tpm got key efi_len
  on_node node_vm_stopped "$src" "$vm_kvm" --bios ovmf --efidisk0 local-lvm:1,efitype=4m,pre-enrolled-keys=0 \
    --tpmstate0 local-lvm:1,version=v2.0 --scsi0 local-lvm:1 --scsi1 local-lvm:1,backup=0 \
    --ide2 none,media=cdrom --ide0 local:iso/e2e.iso,media=cdrom --ide1 local-lvm:cloudinit \
    --ciuser e2euser --ipconfig0 ip=192.168.77.9/24
  remote 1 node_vm_pattern "$src" scsi0 A 4 4
  remote 1 node_vm_pattern "$src" efidisk0 E 0 1
  remote 1 node_vm_pattern "$src" tpmstate0 T 1 1
  remote 1 node_vm_pattern "$src" scsi1 Z 1 1
  vm_policy "$p" "$src"
  vm_backup "$p"
  facts=$(vm_facts "$last_snap")
  for key in scsi0 efidisk0 tpmstate0; do
    jq -e --arg k "$key" '[.disks[].name] | index($k) != null' <<<"$facts" >/dev/null || fail "the snapshot has no disk $key: $(jq -c '[.disks[].name]' <<<"$facts")"
  done
  ! jq -e '[.disks[].name] | index("scsi1") != null' <<<"$facts" >/dev/null || fail "the snapshot has the disk scsi1 (backup=0)"
  want_s0=$(volume_sum "$src" scsi0)
  # Proxmox VE gives QEMU only the size of the OVMF variables template of an EFI disk on a raw
  # volume (540672 bytes for efitype=4m), so vzdump reads that much of the 4 MiB volume and the
  # comparison covers the same bytes.
  efi_len=$(jq -r '.disks[] | select(.name == "efidisk0") | .size_bytes' <<<"$facts")
  [ "$efi_len" -gt 0 ] || fail "the snapshot gives efidisk0 no size"
  want_efi=$(volume_sum "$src" efidisk0 "$efi_len")
  want_tpm=$(volume_sum "$src" tpmstate0)
  vm_restore_to "$new"
  res=$(api GET "/api/v1/jobs/$rjob")
  jq '.restore_result.guest' <<<"$res"
  conf=$(node qm config "$new")
  printf '%s\n' "$conf"
  for key in efidisk0 tpmstate0 scsi0; do
    grep -q "^$key: local-lvm:vm-$new-disk-" <<<"$conf" || fail "VM $new has no $key on local-lvm"
  done
  ! grep -q '^scsi1:' <<<"$conf" || fail "VM $new has the disk scsi1 that was not in the snapshot"
  jq -e '.restore_result.guest.dropped | any(.key == "scsi1" and .reason == "not_in_snapshot")' <<<"$res" >/dev/null ||
    fail "the job report does not list scsi1 as not_in_snapshot"
  grep -qx 'ide2: none,media=cdrom' <<<"$conf" || fail "VM $new lost the empty cdrom"
  grep -q '^ide0: local:iso/e2e.iso,media=cdrom' <<<"$conf" || fail "VM $new lost the ISO"
  grep -q "^ide1: local-lvm:vm-$new-cloudinit,media=cdrom" <<<"$conf" || fail "VM $new has no new cloud-init disk on its own VMID"
  node lvs "pve/vm-$new-cloudinit" >/dev/null || fail "the volume vm-$new-cloudinit does not exist"
  grep -qx 'ciuser: e2euser' <<<"$conf" || fail "VM $new lost ciuser"
  grep -q '^ipconfig0: ip=192.168.77.9/24' <<<"$conf" || fail "VM $new lost ipconfig0"
  got=$(volume_sum "$new" scsi0)
  [ "$got" = "$want_s0" ] || fail "scsi0 of VM $new differs (sha256 $got, $want_s0)"
  [ "$(volume_sum "$new" efidisk0 "$efi_len")" = "$want_efi" ] || fail "the first $efi_len bytes of efidisk0 of VM $new differ from the original"
  [ "$(volume_sum "$new" tpmstate0)" = "$want_tpm" ] || fail "tpmstate0 of VM $new differs from the original"
  row "$scenario" "restore as VM $new" "scsi0 efidisk0 tpmstate0" local-lvm "scsi1 not_in_snapshot, cdrom, ISO, cloud-init recreated" "sha256 of three disks equal (efidisk0: the $efi_len bytes vzdump reads)" "${got:0:16}" "$rsecs"
}

# A disk with a physical volume on the whole disk: while it is attached to the
# node, no by-* link points at nbd, udev keeps its hands off, no volume of the
# guest is active, and the volume group is gone after the restore.
guest_lvm_case() {
  local vg=$1 src=$2 new=$3 p=vm$2 want got stop log t0 attached links noflag fst dm vgs_seen lvmerr parts journal status=ok
  local before_uuid before_lvs after_uuid after_lvs max_part
  local logfile=/var/tmp/e2e-watch-$3.log
  on_node node_vm_stopped "$src" "$vm_kvm" --scsi0 local-lvm:1
  remote 1 node_guest_pv "$src" "$vg"
  vm_policy "$p" "$src"
  vm_backup "$p"
  want=$(volume_sum "$src" scsi0)
  node vgs --noheadings -o vg_name | tr -d ' ' | grep -qx e2eguestvg && fail "the volume group e2eguestvg is visible to the node before the restore"
  before_uuid=$(node vgs --noheadings -o vg_uuid pve | tr -d ' ')
  before_lvs=$(node lvs --noheadings -o lv_name pve | tr -d ' ' | sort)
  [ "$(wc -l <<<"$before_uuid")" = 1 ] || fail "the node does not have exactly one volume group pve before the restore"
  max_part=$(node cat /sys/module/nbd/parameters/max_part 2>/dev/null || echo "module not loaded")
  stop=/var/tmp/e2e-watch-stop-$new
  node rm -f "$stop"
  t0=$(node date +%s)
  remote 1 node_watch_nbd "$stop" "$logfile" >/dev/null 2>&1 &
  vm_restore_to "$new"
  node touch "$stop"
  sleep 2
  node cat "$logfile" >"$logs/watch-$new.log"
  got=$(volume_sum "$new" scsi0)
  attached=$(grep -c '^NBD ' "$logs/watch-$new.log" || true)
  links=$(grep -c '^LINK ' "$logs/watch-$new.log" || true)
  noflag=$(grep '^NBD ' "$logs/watch-$new.log" | grep -vc 'flag=1' || true)
  fst=$(grep '^NBD ' "$logs/watch-$new.log" | grep -vc 'fstype=-' || true)
  dm=$(grep -c '^DM ' "$logs/watch-$new.log" || true)
  vgs_seen=$(grep '^VGS ' "$logs/watch-$new.log" | grep -c e2eguestvg || true)
  lvmerr=$(grep '^VGS ' "$logs/watch-$new.log" | grep -ciE 'warning|duplicate|cannot|error|not using' || true)
  parts=$(grep -c '^PART ' "$logs/watch-$new.log" || true)
  journal=$(node journalctl --no-pager --since "@$t0" | grep -E 'pvscan|vgchange' | grep -E 'nbd|43:[0-9]+' | head -n 5 || true)
  [ "$attached" -gt 0 ] || status="no sample caught the device attached"
  [ "$links" = 0 ] || status="$links by-* links pointed at nbd (A4)"
  [ "$noflag" = 0 ] || status="udev flag missing on $noflag samples (A4)"
  [ "$fst" = 0 ] || status="ID_FS_TYPE was set on $fst samples (A4)"
  [ "$dm" = 0 ] || status="a volume of the guest was active in $dm samples (A4)"
  [ "$parts" = 0 ] || status="partition devices of the guest appeared: $parts (max_part $max_part, A4)"
  [ -z "$journal" ] || status="the journal has pvscan or vgchange for nbd: $journal (A4)"
  [ "$got" = "$want" ] || status="sha256 of the restored disk differs ($got, $want)"
  node dmsetup ls | grep -q e2eguestlv && status="a volume of the guest is active after the restore (A4)"
  if [ "$vg" = pve ]; then
    after_uuid=$(node vgs --noheadings -o vg_uuid pve | tr -d ' ')
    after_lvs=$(node lvs --noheadings -o lv_name pve | tr -d ' ' | sort)
    [ "$after_uuid" = "$before_uuid" ] || status="the volume group pve of the node changed ($before_uuid, $after_uuid)"
    [ "$(comm -13 <(printf '%s\n' "$before_lvs") <(printf '%s\n' "$after_lvs") | tr '\n' ' ')" = "vm-$new-disk-0 " ] ||
      status="the volumes of pve changed by more than the new disk"
    [ -z "$(comm -23 <(printf '%s\n' "$before_lvs") <(printf '%s\n' "$after_lvs"))" ] || status="a volume of pve is gone"
  else
    ! node vgs --noheadings -o vg_name | tr -d ' ' | grep -qx "$vg" || status="the volume group $vg is visible after the restore (A4)"
  fi
  row "$scenario" "guest LVM, vg $vg" scsi0 local-lvm \
    "$attached samples attached, max_part $max_part, by-* links $links, no udev flag $noflag, ID_FS_TYPE $fst, active volumes $dm, partitions $parts" \
    "vgs showed the guest vg in $vgs_seen samples, LVM messages $lvmerr; $status" "${got:0:16}" "$rsecs"
  [ "$status" = ok ] || fail "$scenario: $status"
}

vm_restore_guest_lvm() {
  guest_lvm_case e2eguestvg 975 976
}

vm_restore_guest_lvm_pve() {
  guest_lvm_case pve 977 978
}

# A 4 GiB disk with data at the start, the middle and the end, and 300 ms more
# on every request to the bucket.
vm_restore_sparse_slow() {
  local src=985 new=986 p=vm985 want got off
  on_node node_vm_stopped "$src" "$vm_kvm" --scsi0 local-lvm:4
  for off in 0 2048 4092; do
    remote 1 node_vm_pattern "$src" scsi0 random "$off" 4
  done
  vm_policy "$p" "$src"
  vm_backup "$p"
  want=$(volume_sum "$src" scsi0)
  netem_on
  vm_restore_to "$new"
  netem_off
  got=$(volume_sum "$new" scsi0)
  [ "$got" = "$want" ] || fail "the 4 GiB disk of VM $new differs from the original (sha256 $got, $want)"
  row "$scenario" "restore of a 4 GiB sparse disk, +300 ms to the bucket" scsi0 local-lvm "data at 0, 2 GiB, 4 GiB - 4 MiB" "sha256 equal" "${got:0:16}" "$rsecs"
}

# MinIO is paused for 50 s as soon as the job has a device attached. A replace
# lives through it (its read deadline is ten minutes); a new VM either ends
# qm_restore_failed with nothing left behind or finishes with the original bytes.
vm_restore_stall() {
  local src=990 tgt=991 new=992 p=vm990 want got job state ec mark spid paused resumed fin left
  on_node node_vm_stopped "$src" "$vm_kvm" --scsi0 local-lvm:4
  remote 1 node_vm_spread "$src" scsi0 256 8 16
  vm_policy "$p" "$src"
  vm_backup "$p"
  want=$(volume_sum "$src" scsi0)

  on_node node_vm_stopped "$tgt" "$vm_kvm" --scsi0 local-lvm:1
  wait_target "$last_snap" "$tgt" '(.running | not)'
  mark=$(on_node node_dmesg_lines)
  job=$(vm_replace "$last_snap" "$tgt")
  [ -n "$job" ] && [ "$job" != null ] || fail "the replace queued no job"
  stall_minio 50 "$job" >"$logs/stall-replace.log" 2>&1 &
  spid=$!
  state=$(job_end "$job")
  wait "$spid" || true
  on_node node_dmesg_nbd "$mark" >"$logs/dmesg-stall-replace.log" 2>&1 || true
  rsecs=$(job_secs "$job")
  paused=$(sed -n 's/^paused //p' "$logs/stall-replace.log")
  resumed=$(sed -n 's/^resumed //p' "$logs/stall-replace.log")
  fin=$(($(api GET "/api/v1/jobs/$job" | jq -r '.finished_at // 0') / 1000))
  [ -n "$paused" ] && [ -n "$resumed" ] || fail "MinIO was not paused: $(cat "$logs/stall-replace.log")"
  # Only what comes before the agent detaches the device counts: after NBD_DISCONNECT the kernel
  # shuts the sockets and its rescan of the gone device logs I/O errors.
  sed '/NBD_DISCONNECT/,$d' "$logs/dmesg-stall-replace.log" | grep -iE 'connection timed out|dead connection|shutting down sockets|I/O error' &&
    fail "the kernel ended the nbd connection of the replace during the pause (A5 refuted)"
  grep -q 'NBD_DISCONNECT' "$logs/dmesg-stall-replace.log" || fail "the kernel log of the replace has no NBD_DISCONNECT of the agent"
  [ "$state" = succeeded ] || [ "$state" = warnings ] || fail "the replace did not live through a 50 s pause of the bucket: $state, $(api GET "/api/v1/jobs/$job" | jq -r '.error_code // ""') (A5 refuted)"
  [ "$fin" -ge "$resumed" ] || fail "the replace ended before MinIO resumed: the pause did not hit the copy"
  got=$(volume_sum "$tgt" scsi0)
  [ "$got" = "$want" ] || fail "scsi0 of VM $tgt differs after the pause (sha256 $got, $want)"
  row "$scenario" "replace, MinIO paused 50 s" scsi0 local-lvm "dmesg: $(wc -l <"$logs/dmesg-stall-replace.log") nbd lines, $(grep -ci 'stuck' "$logs/dmesg-stall-replace.log" || true) stuck-request" \
    "$state, pause at $((paused - fin + rsecs)) s of the job" "${got:0:16}" "$rsecs"

  mark=$(on_node node_dmesg_lines)
  job=$(vm_restore_to_async "$new")
  [ -n "$job" ] && [ "$job" != null ] || fail "the restore as VM $new queued no job"
  stall_minio 50 "$job" >"$logs/stall-new.log" 2>&1 &
  spid=$!
  state=$(job_end "$job")
  wait "$spid" || true
  on_node node_dmesg_nbd "$mark" >"$logs/dmesg-stall-new.log" 2>&1 || true
  rsecs=$(job_secs "$job")
  ec=$(api GET "/api/v1/jobs/$job" | jq -r '.error_code // ""')
  paused=$(sed -n 's/^paused //p' "$logs/stall-new.log")
  resumed=$(sed -n 's/^resumed //p' "$logs/stall-new.log")
  fin=$(($(api GET "/api/v1/jobs/$job" | jq -r '.finished_at // 0') / 1000))
  [ -n "$paused" ] || fail "MinIO was not paused: $(cat "$logs/stall-new.log")"
  # The agent answers a read of a new VM with EIO after 25 s. The first lab run showed the kernel
  # failing only a readahead with it and reading the page again after the pause, so the copy can
  # also finish; then its bytes must be the original ones.
  case $state/$ec in
    succeeded/ | warnings/)
      [ -n "$resumed" ] && [ "$fin" -ge "$resumed" ] || fail "the restore as VM $new ended before MinIO resumed: the pause did not hit the copy"
      got=$(volume_sum "$new" scsi0)
      [ "$got" = "$want" ] || fail "VM $new differs after the pause (sha256 $got, $want)"
      row "$scenario" "new VM, MinIO paused 50 s" scsi0 local-lvm "dmesg: $(wc -l <"$logs/dmesg-stall-new.log") nbd lines, $(grep -c 'I/O error' "$logs/dmesg-stall-new.log" || true) I/O error" \
        "$state $((fin - resumed)) s after the pause, sha256 equal to the source" "${got:0:16}" "$rsecs"
      return 0
      ;;
    failed/qm_restore_failed) ;;
    *) fail "the restore as a new VM ended $state ($ec) in a 50 s pause of the bucket, expected qm_restore_failed or the original bytes (A5)" ;;
  esac
  row "$scenario" "new VM, MinIO paused 50 s" scsi0 local-lvm "dmesg: $(wc -l <"$logs/dmesg-stall-new.log") nbd lines" \
    "$state $ec $((fin - paused)) s after the pause started" - "$rsecs"
  node test ! -e "/etc/pve/qemu-server/$new.conf" || fail "VMID $new is not free after the failed restore"
  for _ in $(seq 30); do
    left=$(node bash -c 'ls /sys/block/nbd*/pid 2>/dev/null; ls -A /run/lodestore/restore /var/lib/lodestore/pve-staging 2>/dev/null' || true)
    [ -z "$left" ] && break
    sleep 2
  done
  [ -z "$left" ] || fail "the failed restore left behind: $left"
}

# ---- scenarios: suite vm-restore-disks, the checks before a replace -------

# Holds /dev/nbd0 with a qemu-nbd of a scratch image and prints its pid.
node_hold_nbd0() {
  set -euo pipefail
  local _
  rm -f /var/tmp/e2e-hold.img
  truncate -s 16M /var/tmp/e2e-hold.img
  qemu-nbd -c /dev/nbd0 -f raw /var/tmp/e2e-hold.img
  for _ in $(seq 20); do
    [ -e /sys/block/nbd0/pid ] && break
    sleep 0.5
  done
  cat /sys/block/nbd0/pid
}

node_release_nbd0() {
  qemu-nbd -d /dev/nbd0 >/dev/null 2>&1 || true
  rm -f /var/tmp/e2e-hold.img
}

# Loads the nbd module again with max_part=N and prints what it has now.
node_nbd_max_part() {
  set -euo pipefail
  local _
  for _ in $(seq 20); do
    rmmod nbd 2>/dev/null && break
    [ -e /sys/module/nbd ] || break
    sleep 1
  done
  [ ! -e /sys/module/nbd ] || { echo "nbd cannot be unloaded: $(lsmod | grep '^nbd')" >&2; exit 1; }
  modprobe nbd "max_part=$1"
  cat /sys/module/nbd/parameters/max_part
}

# A replace attaches each of its disks once before qm, and passes over a
# busy device: /dev/nbd0 is held by a qemu-nbd of the test.
vm_restore_replace_probe() {
  local src=994 tgt=995 p=vm994 w0 w1 job ev probes before hold state
  on_node node_vm_stopped "$src" "$vm_kvm" --scsi0 local-lvm:1 --scsi1 local-lvm:1
  remote 1 node_vm_pattern "$src" scsi0 A 4 4
  remote 1 node_vm_pattern "$src" scsi1 B 8 4
  vm_policy "$p" "$src"
  vm_backup "$p"
  w0=$(volume_sum "$src" scsi0)
  w1=$(volume_sum "$src" scsi1)
  on_node node_vm_stopped "$tgt" "$vm_kvm" --scsi0 local-lvm:1 --scsi1 local-lvm:1
  remote 1 node_vm_pattern "$tgt" scsi0 C 0 4
  wait_target "$last_snap" "$tgt" '(.running | not)'
  hold=$(on_node node_hold_nbd0) || fail "cannot hold /dev/nbd0 with qemu-nbd"
  job=$(vm_replace "$last_snap" "$tgt") || { on_node node_release_nbd0; fail "the replace of VM $tgt was refused"; }
  state=$(job_end "$job")
  rsecs=$(job_secs "$job")
  [ "$(node cat /sys/block/nbd0/pid)" = "$hold" ] || { on_node node_release_nbd0; fail "/dev/nbd0 is no longer held by the qemu-nbd of the test ($hold)"; }
  on_node node_release_nbd0
  [ "$state" = succeeded ] || [ "$state" = warnings ] || job_done "$job"
  ev=$(api GET "/api/v1/jobs/$job/events")
  jq -c '.events[] | select(.kind != "qm_output") | {seq, kind, message}' <<<"$ev" >"$logs/events-replace-probe.jsonl"
  probes=$(jq -r '[.events[] | select(.kind == "restore_nbd_probe") | .message] | sort | join("; ")' <<<"$ev")
  echo "probes: $probes"
  [ "$(jq '[.events[] | select(.kind == "restore_nbd_probe")] | length' <<<"$ev")" = 2 ] ||
    fail "the replace did not attach each of its two disks once before qm: $probes"
  grep -Eq '^drive-scsi0: test attach on /dev/nbd[0-9]+ before qm; drive-scsi1: test attach on /dev/nbd[0-9]+ before qm$' <<<"$probes" ||
    fail "the test attaches are not one for each disk: $probes"
  ! grep -q '/dev/nbd0 ' <<<"$probes" || fail "a test attach used the busy /dev/nbd0: $probes"
  before=$(jq '([.events[] | select(.kind == "qm_output") | .seq] | min) as $q
    | [.events[] | select(.kind == "restore_nbd_probe" and ($q == null or .seq < $q))] | length' <<<"$ev")
  [ "$before" = 2 ] || fail "a test attach came after the output of qm"
  [ "$(volume_sum "$tgt" scsi0)" = "$w0" ] || fail "scsi0 of VM $tgt differs from the snapshot"
  [ "$(volume_sum "$tgt" scsi1)" = "$w1" ] || fail "scsi1 of VM $tgt differs from the snapshot"
  row "$scenario" "replace, /dev/nbd0 held by qemu-nbd" "scsi0 scsi1" local-lvm "$probes" "$state, scsi1 sha256 ${w1:0:16} equal" "${w0:0:16}" "$rsecs"
}

# A thin pool of its own, 128 MiB, in a volume group on a loop device.
node_thin_pool() {
  set -euo pipefail
  local loop
  truncate -s 512M /var/tmp/e2e-thin.img
  loop=$(losetup --find --show /var/tmp/e2e-thin.img)
  pvcreate -y "$loop" >&2
  vgcreate e2ethin "$loop" >&2
  lvcreate -y -L 128M -T e2ethin/pool >&2
  pvesm add lvmthin e2ethin --vgname e2ethin --thinpool pool --content images >&2
  pvesm status --storage e2ethin
}

node_thin_pool_remove() {
  local loop
  pvesm remove e2ethin 2>/dev/null || true
  vgremove -fy e2ethin >/dev/null 2>&1 || true
  for loop in $(losetup -j /var/tmp/e2e-thin.img -O NAME -n); do
    pvremove -fy "$loop" >/dev/null 2>&1 || true
    losetup -d "$loop"
  done
  rm -f /var/tmp/e2e-thin.img
}

# On lvmthin a replace needs room for the data of the snapshot whatever the
# replaced disks hold: 128 MiB of data against the ~110 MiB left in the pool is
# refused before qm, and the target keeps its disk. The source stays on
# local-lvm (vzdump fleeces a stopped machine on the storage of its disk, and
# the pool has no room for that); the replace names the pool as its storage.
vm_restore_replace_thin() {
  local src=998 tgt=999 p=vm998 s0 conf status msg
  status=$(on_node node_thin_pool) || { on_node node_thin_pool_remove; fail "cannot build the thin pool e2ethin"; }
  echo "$status"
  on_node node_vm_stopped "$src" "$vm_kvm" --scsi0 local-lvm:1
  remote 1 node_vm_pattern "$src" scsi0 random 0 128
  vm_policy "$p" "$src"
  vm_backup "$p"
  on_node node_vm_stopped "$tgt" "$vm_kvm" --scsi0 e2ethin:1
  remote 1 node_vm_pattern "$tgt" scsi0 E 0 16
  s0=$(volume_sum "$tgt" scsi0)
  conf=$(node cat "/etc/pve/qemu-server/$tgt.conf")
  status=$(node pvesm status --storage e2ethin | tail -n 1)
  echo "$status"
  wait_target "$last_snap" "$tgt" '(.running | not)'
  expect_refusal restore_storage_invalid "$last_snap" "$tgt" e2ethin
  no_qm "$refused_job"
  msg=$(api GET "/api/v1/jobs/$refused_job" | jq -r .error_message)
  echo "$msg"
  grep -q 'is lvmthin' <<<"$msg" || fail "the refusal does not say the storage is thin: $msg"
  [ "$(node cat "/etc/pve/qemu-server/$tgt.conf")" = "$conf" ] || fail "the configuration of VM $tgt changed after the refusal"
  [ "$(volume_sum "$tgt" scsi0)" = "$s0" ] || fail "the disk of VM $tgt changed after the refusal restore_storage_invalid"
  row "$scenario" "replace onto lvmthin, 128 MiB of data" scsi0 e2ethin "pool: $(awk '{print $4 " KiB, available " $6 " KiB"}' <<<"$status")" "agent, no qm: restore_storage_invalid" "${s0:0:16}" -
  remote 1 node_vm_cleanup >/dev/null
  on_node node_thin_pool_remove
}

# The nbd module loaded with max_part=8 (the kernel rounds it up to 15): the replace is refused before qm and
# the target keeps its disk; then the module is loaded with max_part=0 again.
vm_restore_nbd_max_part() {
  local src=996 tgt=997 p=vm996 s0 mp bad msg status=ok
  on_node node_vm_stopped "$src" "$vm_kvm" --scsi0 local-lvm:1
  remote 1 node_vm_pattern "$src" scsi0 A 4 4
  vm_policy "$p" "$src"
  vm_backup "$p"
  on_node node_vm_stopped "$tgt" "$vm_kvm" --scsi0 local-lvm:1
  remote 1 node_vm_pattern "$tgt" scsi0 D 0 4
  s0=$(volume_sum "$tgt" scsi0)
  mp=$(on_node node_nbd_max_part 8) || fail "cannot load nbd with max_part=8"
  bad=$mp
  [ "$bad" -gt 0 ] || { on_node node_nbd_max_part 0 || true; fail "nbd has max_part=$bad after modprobe nbd max_part=8"; }
  wait_target "$last_snap" "$tgt" '(.running | not)'
  (
    expect_refusal restore_nbd_unavailable "$last_snap" "$tgt"
    no_qm "$refused_job"
    [ -n "$refused_job" ] && api GET "/api/v1/jobs/$refused_job" | jq -r .error_message >"$work/max-part-msg"
  ) || status="no refusal restore_nbd_unavailable before qm"
  mp=$(on_node node_nbd_max_part 0) || fail "cannot load nbd with max_part=0 again"
  [ "$mp" = 0 ] || fail "nbd has max_part=$mp after the reload, expected 0"
  [ "$status" = ok ] || fail "$status"
  msg=$(cat "$work/max-part-msg")
  echo "$msg"
  grep -q "max_part=$bad" <<<"$msg" || fail "the refusal does not name max_part=$bad: $msg"
  [ "$(volume_sum "$tgt" scsi0)" = "$s0" ] || fail "the disk of VM $tgt changed after the refusal restore_nbd_unavailable"
  row "$scenario" "nbd loaded with max_part=8 (kernel: $bad)" scsi0 local-lvm "agent, no qm; module loaded again with max_part=0" restore_nbd_unavailable "${s0:0:16}" -
}

suite_vm_restore() {
  vm_restore_prepare
  run_scenario vm_restore_sandbox
  run_scenario vm_restore_new
  run_scenario vm_filter_differential
  run_scenario vm_restore_replace
  run_scenario vm_restore_refusals
  scenarios_finish
}

suite_vm_restore_disks() {
  vm_restore_prepare
  run_scenario vm_restore_multi_disk
  run_scenario vm_restore_guest_lvm
  run_scenario vm_restore_guest_lvm_pve
  run_scenario vm_restore_sparse_slow
  run_scenario vm_restore_stall
  run_scenario vm_restore_replace_probe
  run_scenario vm_restore_replace_thin
  run_scenario vm_restore_nbd_max_part
  scenarios_finish
}

# ---- suite ceph: one attempt --------------------------------------------

ceph_attempt() {
  local step p=vm940
  if ! on_node node_ceph_setup >"$logs/ceph-setup.log" 2>&1; then
    step=$(grep '^>>> ' "$logs/ceph-setup.log" | tail -n 1)
    tail -n 40 "$logs/ceph-setup.log" >&2
    row "$scenario" "Ceph RBD" - - - "failed: ${step#>>> }" - -
    fail "Ceph did not come up at: ${step#>>> }"
  fi
  vm_new 940 rbd-lab:1
  vm_policy "$p" 940
  vm_write 940 scsi0 4 0xa1
  bc "full" "$p" 940 scsi0 full
  vm_write 940 scsi0 0 0xa2
  expect_read=4194304 bc "increment" "$p" 940 scsi0 incremental
  row "$scenario" "Ceph RBD" - rbd-lab - "verified on nested PVE" - -
}

suite_ceph() {
  run_scenario ceph_attempt
  scenarios_finish
}
