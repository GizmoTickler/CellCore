#!/usr/bin/env bash
# Repeatable measurements of a running cellcored on a STAGING modem.
#
#   scripts/dev/bench-modem.sh <ssh-host> [section ...]
#
# Sections (default: all of them, in this order):
#   info     daemon version, pid, age, binary size, RSS, threads, fds
#   http     host-side TLS handshake and GET / timings (curl -k, 10 samples)
#   idle     CPU ticks, syscalls, wakeups and forks over IDLE_SECS, no client
#   ipcload  the same window with one `cellctl status` IPC call per second
#            (the forks in system_forks are then the client's own)
#   scrape   the same window with one metrics IPC call every 15 s (a scraper)
#   ipc      on-device `cellctl status` wall time (N runs) and exec-only cost
#
# A metrics scrape (the `scrape` and `ipc` sections, and `at` on a daemon
# without `cellctl metrics --at`) puts the daemon in its "watched" polling
# cadence for five minutes. For an unwatched `idle` figure run that section
# first, at least five minutes after the last scrape or dashboard session.
#   at       AT round trips per second and the latency histogram (via IPC)
#   bench    `cellctl bench` (serialisation timings inside the daemon)
#
# Environment: IDLE_SECS (default 60), IPC_RUNS (default 50), HTTP_RUNS (10).
#
# Everything is read-only: /proc on the device, IPC to the running daemon and
# HTTPS GETs. It never starts a daemon, never writes a file on the device
# outside /tmp, and refuses the production unit.
set -euo pipefail

HOST="${1:-}"
if [ -z "$HOST" ]; then
  sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'
  exit 2
fi
shift
SECTIONS=("$@")
[ ${#SECTIONS[@]} -eq 0 ] && SECTIONS=(info http idle ipcload scrape ipc at bench)

IDLE_SECS="${IDLE_SECS:-60}"
IPC_RUNS="${IPC_RUNS:-50}"
HTTP_RUNS="${HTTP_RUNS:-10}"
PROD_IP="192.168.224.1"

die() { echo "bench-modem: $*" >&2; exit 1; }

# --- never the production modem ---------------------------------------------
# Refuse by name, by the address ssh would really connect to, and (after
# connecting) by the LAN address the unit itself reports.
case "$HOST" in
  *"$PROD_IP"*|mgw1|mgateway1|*@mgw1|*@mgateway1) die "refusing the production modem ($HOST)" ;;
esac
RESOLVED="$(ssh -G "$HOST" 2>/dev/null | awk '$1=="hostname"{print $2}')"
[ -n "$RESOLVED" ] || die "cannot resolve ssh host '$HOST'"
[ "$RESOLVED" = "$PROD_IP" ] && die "refusing the production modem ($HOST resolves to $PROD_IP)"

SSH=(ssh -o BatchMode=yes -o ConnectTimeout=8 -o LogLevel=ERROR "$HOST")
dev() { "${SSH[@]}" "$@"; }

LAN_ADDRS="$(dev "ip -4 addr show br-lan 2>/dev/null | awk '/inet /{print \$2}'")" || die "ssh to $HOST failed"
case " $(echo "$LAN_ADDRS" | tr '\n' ' ')" in
  *" $PROD_IP/"*) die "refusing: $HOST has the production LAN address $PROD_IP" ;;
esac
LAN_IP="$(echo "$LAN_ADDRS" | head -1 | cut -d/ -f1)"
[ -n "$LAN_IP" ] || die "no br-lan IPv4 address on $HOST"
echo "# bench-modem host=$HOST resolved=$RESOLVED lan=$LAN_IP date=$(date -u +%FT%TZ)"

# --- on-device helpers (busybox ash) -----------------------------------------
# `snap` prints one line per fact; two snaps are diffed on the host.
read -r -d '' DEV_LIB <<'EOF' || true
sysstat() { awk '/^processes/{print "sys_forks", $2} /^ctxt/{print "sys_ctxt", $2}' /proc/stat; }
snap() {
  # snap <a|b>: the closing sample (b) reads the system-wide counters first
  # and the opening one (a) reads them last, so the sampler's own forks stay
  # out of the window.
  [ "$1" = b ] && sysstat
  P=$(pidof cellcored | awk '{print $1}')
  [ -n "$P" ] || { echo "nopid 1"; return; }
  echo "pid $P"
  awk '{print "up_cs", int($1*100)}' /proc/uptime
  awk '{print "cpu_ticks", $14+$15; print "child_ticks", $16+$17; print "threads", $20}' /proc/$P/stat
  awk '/^syscr|^syscw|^rchar|^wchar/{sub(":","",$1); print $1, $2}' /proc/$P/io
  v=0; n=0; s=0
  for t in /proc/$P/task/*; do
    c=$(cat $t/comm 2>/dev/null) || continue
    set -- $(cat $t/schedstat 2>/dev/null)
    vc=$(awk '/^voluntary/{print $2}' $t/status 2>/dev/null)
    nc=$(awk '/^nonvoluntary/{print $2}' $t/status 2>/dev/null)
    echo "thr ${t##*/} $c $1 $3 ${vc:-0} ${nc:-0}"
    v=$((v + ${vc:-0})); n=$((n + ${nc:-0})); s=$((s + ${3:-0}))
  done
  echo "vol_ctxt $v"; echo "invol_ctxt $n"; echo "timeslices $s"
  awk '/^VmRSS|^VmHWM|^RssAnon|^RssFile|^VmData/{sub(":","",$1); print $1"_kb", $2}' /proc/$P/status
  echo "fds $(ls /proc/$P/fd | wc -l)"
  [ "$1" = a ] && sysstat
  return 0
}
ipcbin() {
  # argv0 dispatch: these are IPC clients of the running daemon, never a daemon.
  [ -e /tmp/cc-bench-r10 ] || ln -sf /usr/sbin/cellcored /tmp/cc-bench-r10
  [ -e /tmp/r10-modem-ctl ] || ln -sf /usr/sbin/cellcored /tmp/r10-modem-ctl
}
at_total() {
  # at_total <allow-scrape 0|1>
  # `cellctl metrics --at` (3.0.1+) reads the AT counters without counting as
  # a metrics scrape. The Prometheus text does count (it puts the daemon in
  # its "watched" cadence for 5 minutes), so it is only used when allowed.
  ipcbin
  if cellctl metrics --at >/tmp/cc-bench-at 2>/dev/null && grep -q '^at_commands' /tmp/cc-bench-at; then
    awk '/^at_commands |^at_lat_count |^at_lat_sum_us /{print $1, $2}' /tmp/cc-bench-at
  elif [ "$1" = 1 ]; then
    /tmp/r10-modem-ctl metrics 2>/dev/null | awk '
      /^cellcore_at_commands_total/ {c+=$2}
      /^cellcore_at_latency_seconds_count/ {n+=$2}
      /^cellcore_at_latency_seconds_sum/ {s+=$2}
      END {printf "at_commands %d\nat_lat_count %d\nat_lat_sum_us %d\n", c, n, s*1000000}'
  fi
  rm -f /tmp/cc-bench-at
}
EOF

# Diff two snaps. Prints per-window deltas and per-second rates.
diff_snaps() {
  local label="$1" a="$2" b="$3"
  awk -v label="$label" '
    FNR==NR { if ($1=="thr") { ta[$2]=$4; tw[$2]=$5; tv[$2]=$6; } else a[$1]=$2; next }
    { if ($1=="thr") { tn[$2]=$3; tb[$2]=$4; tx[$2]=$5; ty[$2]=$6; } else b[$1]=$2 }
    END {
      if (a["pid"]!=b["pid"]) { print label ": daemon restarted during the window (pid " a["pid"] " -> " b["pid"] ")"; exit }
      secs=(b["up_cs"]-a["up_cs"])/100.0
      printf "%s window_s=%.1f\n", label, secs
      printf "%s cpu_ticks=%d (%.2f%% of one core) child_ticks=%d\n", label, b["cpu_ticks"]-a["cpu_ticks"], (b["cpu_ticks"]-a["cpu_ticks"])/secs, b["child_ticks"]-a["child_ticks"]
      printf "%s syscr=%d (%.2f/s) syscw=%d (%.2f/s) rchar=%d wchar=%d\n", label, b["syscr"]-a["syscr"], (b["syscr"]-a["syscr"])/secs, b["syscw"]-a["syscw"], (b["syscw"]-a["syscw"])/secs, b["rchar"]-a["rchar"], b["wchar"]-a["wchar"]
      printf "%s wakeups(vol_ctxt)=%d (%.2f/s) invol_ctxt=%d timeslices=%d (%.2f/s)\n", label, b["vol_ctxt"]-a["vol_ctxt"], (b["vol_ctxt"]-a["vol_ctxt"])/secs, b["invol_ctxt"]-a["invol_ctxt"], b["timeslices"]-a["timeslices"], (b["timeslices"]-a["timeslices"])/secs
      printf "%s system_forks=%d (all processes on the unit, incl. one ssh login) system_ctxt=%d\n", label, b["sys_forks"]-a["sys_forks"], b["sys_ctxt"]-a["sys_ctxt"]
      if (("at_commands" in a) && ("at_commands" in b)) printf "%s at_commands=%d (%.3f/s)\n", label, b["at_commands"]-a["at_commands"], (b["at_commands"]-a["at_commands"])/secs
      for (t in tb) if (t in ta) {
        d=tx[t]-tw[t]; if (d>0) printf "%s   thread %-16s tid=%s slices=%d (%.2f/s) run_ms=%.1f wakeups=%d\n", label, tn[t], t, d, d/secs, (tb[t]-ta[t])/1e6, ty[t]-tv[t]
      }
    }' "$a" "$b" | sort -t= -k1,1 -s
}

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

window() {
  # window <label> <scrape-allowed 0|1> <device-side load loop or empty>
  local label="$1" scrape="$2" load="$3"
  dev "$DEV_LIB
at_total $scrape; snap a" >"$TMP/$label.a"
  # One sleep for the whole window: the sampler itself must not fork or wake.
  dev "$DEV_LIB
ipcbin
$load
sleep $IDLE_SECS" >/dev/null 2>&1 || true
  dev "$DEV_LIB
snap b; at_total $scrape" >"$TMP/$label.b"
  diff_snaps "$label" "$TMP/$label.a" "$TMP/$label.b"
}

for sec in "${SECTIONS[@]}"; do
  case "$sec" in
    info)
      dev "$DEV_LIB
P=\$(pidof cellcored | awk '{print \$1}')
echo \"info version=\$(/usr/sbin/cellcored --version 2>/dev/null | head -1)\"
echo \"info binary_bytes=\$(wc -c </usr/sbin/cellcored)\"
st=\$(awk '{print \$22}' /proc/\$P/stat); up=\$(awk '{print int(\$1*100)}' /proc/uptime)
echo \"info pid=\$P daemon_age_s=\$(( (up - st) / 100 ))\"
snap a | awk '/_kb|^threads|^fds/{printf \"info %s=%s\n\", \$1, \$2}'
awk '/MemAvailable/{print \"info mem_available_kb=\" \$2}' /proc/meminfo"
      ;;
    http)
      for path in / /api/v1/auth/status; do
        : >"$TMP/http"
        for _ in $(seq "$HTTP_RUNS"); do
          curl -sk -o /dev/null --max-time 10 \
            -w '%{time_connect} %{time_appconnect} %{time_starttransfer} %{time_total} %{http_code} %{size_download}\n' \
            "https://$LAN_IP$path" >>"$TMP/http" || true
        done
        awk '{printf "%.3f %.3f %s %s\n", ($2-$1)*1000, $4*1000, $5, $6}' "$TMP/http" >"$TMP/http.ms"
        sort -n -k1 "$TMP/http.ms" | awk -v p="$path" '{t[NR]=$1; code=$3; size=$4}
          END {if (NR) printf "http path=%s n=%d tls_handshake_ms med=%.1f min=%.1f max=%.1f status=%s bytes=%s\n", p, NR, t[int((NR+1)/2)], t[1], t[NR], code, size}'
        sort -n -k2 "$TMP/http.ms" | awk -v p="$path" '{t[NR]=$2}
          END {if (NR) printf "http path=%s n=%d total_ms med=%.1f min=%.1f max=%.1f\n", p, NR, t[int((NR+1)/2)], t[1], t[NR]}'
      done
      ;;
    ipc)
      dev "$DEV_LIB
ipcbin
t0=\$(awk '{print int(\$1*100)}' /proc/uptime)
i=0; while [ \$i -lt $IPC_RUNS ]; do cellctl status >/dev/null 2>&1; i=\$((i+1)); done
t1=\$(awk '{print int(\$1*100)}' /proc/uptime)
i=0; while [ \$i -lt $IPC_RUNS ]; do cellctl version >/dev/null 2>&1; i=\$((i+1)); done
t2=\$(awk '{print int(\$1*100)}' /proc/uptime)
i=0; while [ \$i -lt $IPC_RUNS ]; do /tmp/r10-modem-ctl metrics >/dev/null 2>&1; i=\$((i+1)); done
t3=\$(awk '{print int(\$1*100)}' /proc/uptime)
echo \"ipc runs=$IPC_RUNS cellctl_status_ms_avg=\$(( (t1 - t0) * 10 / $IPC_RUNS )).\$(( (t1 - t0) * 100 / $IPC_RUNS % 10 ))\"
echo \"ipc runs=$IPC_RUNS exec_only_ms_avg(cellctl version)=\$(( (t2 - t1) * 10 / $IPC_RUNS )).\$(( (t2 - t1) * 100 / $IPC_RUNS % 10 ))\"
echo \"ipc runs=$IPC_RUNS ipc_metrics_ms_avg=\$(( (t3 - t2) * 10 / $IPC_RUNS )).\$(( (t3 - t2) * 100 / $IPC_RUNS % 10 ))\"
cellctl status 2>&1 | head -3 | sed 's/^/ipc status: /'"
      ;;
    idle)    window idle 0 "" ;;
    scrape)  window scrape 1 "( n=\$(( $IDLE_SECS / 15 )); while [ \$n -gt 0 ]; do /tmp/r10-modem-ctl metrics >/dev/null 2>&1; sleep 15; n=\$((n-1)); done ) >/dev/null 2>&1 &" ;;
    ipcload) window ipcload 0 "( n=$IDLE_SECS; while [ \$n -gt 1 ]; do cellctl status >/dev/null 2>&1; sleep 1; n=\$((n-1)); done ) >/dev/null 2>&1 &" ;;
    at)
      dev "$DEV_LIB
ipcbin
# \`cellctl metrics --at\` does not count as a scrape; the Prometheus text
# (a daemon without it) does, and puts the daemon in its watched cadence.
if cellctl metrics --at >/tmp/cc-bench-at 2>/dev/null && grep -q '^at_commands' /tmp/cc-bench-at; then
  sed 's/^/at /' /tmp/cc-bench-at
else
  /tmp/r10-modem-ctl metrics 2>/dev/null | grep -E '^cellcore_at_(latency_seconds|commands_total|errors_total|timeouts_total|port_opens)' | sed 's/^/at /'
fi"
      ;;
    bench)
      dev "cellctl bench 2>&1 | sed 's/^/bench /'" || true
      ;;
    *) die "unknown section '$sec'" ;;
  esac
done
