#!/usr/bin/env bash
# Linux end-to-end: burrow-service driving the *patched* VPN daemon inside an
# isolated network namespace, without a VPN account. Verifies what can be
# verified without a connected tunnel: fail-closed boot and lockdown at the
# wire, the daemon's product-neutral nftables table, mesh routing rules,
# crash/restart behaviour, the socket ACL and the CLI refusals.
#
# Never touches the host network stack: every interface, rule and process
# lives in the namespaces created here, which are deleted on exit.
#
# Usage (root): tests/linux/ci/e2e.sh --daemon PATH --tailscaled PATH \
#                 --service PATH --cli PATH [--out DIR]
set -uo pipefail

DAEMON="" TAILSCALED="" SERVICE="" CLI="" OUT="${TMPDIR:-/tmp}/burrow-e2e-out"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --daemon) DAEMON="$2"; shift 2 ;;
    --tailscaled) TAILSCALED="$2"; shift 2 ;;
    --service) SERVICE="$2"; shift 2 ;;
    --cli) CLI="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
for v in DAEMON TAILSCALED SERVICE CLI; do
  [[ -x "${!v}" ]] || { echo "missing executable for --${v,,}: '${!v}'" >&2; exit 2; }
done
[[ "$(id -u)" -eq 0 ]] || { echo "must run as root" >&2; exit 2; }

NS=burrow-e2e-c
UL=burrow-e2e-u
RUN=/run/burrow-e2e
STATE=/var/lib/burrow-e2e
SOCK="$RUN/burrow.sock"
CLI_SHARED=/usr/local/bin/burrow-e2e-cli
mkdir -p "$OUT"
LOG="$OUT/service.log"
: >"$LOG"
FAILS=0 PASSES=0
SVC_PID=""
LISTENER_PID=""

pass() { PASSES=$((PASSES + 1)); echo "PASS $1: $2"; }
fail() { FAILS=$((FAILS + 1)); echo "FAIL $1: $2"; echo "::error::FAIL $1: $2"; }
check() { local name="$1" detail="$2"; shift 2; if "$@"; then pass "$name" "$detail"; else fail "$name" "$detail"; fi; }

b() { BURROW_SOCKET="$SOCK" "$CLI" "$@"; }
in_ns() { ip netns exec "$NS" "$@"; }

cleanup() {
  [[ -n "$SVC_PID" ]] && kill -TERM "$SVC_PID" 2>/dev/null
  sleep 2
  [[ -n "$SVC_PID" ]] && kill -9 "$SVC_PID" 2>/dev/null
  local d; d=$(daemon_pid 2>/dev/null); [[ -n "$d" ]] && kill -9 "$d" 2>/dev/null
  [[ -n "$LISTENER_PID" ]] && kill "$LISTENER_PID" 2>/dev/null
  # Everything left in the namespaces (listeners, nc) goes with them.
  ip netns pids "$UL" 2>/dev/null | xargs -r kill -9 2>/dev/null
  ip netns pids "$NS" 2>/dev/null | xargs -r kill -9 2>/dev/null
  ip netns del "$NS" 2>/dev/null
  ip netns del "$UL" 2>/dev/null
  rm -rf "$RUN" "$STATE" "$CLI_SHARED"
}
trap cleanup EXIT

# --- topology: client netns <-> veth <-> uplink netns (v4 + v6) -------------
ip netns add "$NS"
ip netns add "$UL"
ip link add e2e-phys netns "$NS" type veth peer name e2e-lan netns "$UL"
in_ns ip link set lo up
ip -n "$UL" link set lo up
in_ns ip addr add 192.0.2.2/24 dev e2e-phys
ip -n "$UL" addr add 192.0.2.1/24 dev e2e-lan
HAVE_V6=0
if in_ns ip -6 addr add 2001:db8:1::2/64 dev e2e-phys nodad 2>/dev/null \
  && ip -n "$UL" -6 addr add 2001:db8:1::1/64 dev e2e-lan nodad 2>/dev/null; then
  HAVE_V6=1
fi
in_ns ip link set e2e-phys up
ip -n "$UL" link set e2e-lan up
in_ns ip route add default via 192.0.2.1
[[ $HAVE_V6 -eq 1 ]] && in_ns ip -6 route add default via 2001:db8:1::1
# Listeners in the uplink so "allowed" traffic has something to reach.
ip netns exec "$UL" sh -c 'while :; do nc -l -p 443 >/dev/null 2>&1; done' </dev/null >/dev/null 2>&1 &
LISTENER_PID=$!
echo "topology: v4 yes, v6 $([[ $HAVE_V6 -eq 1 ]] && echo yes || echo no)"

reach_v4() { in_ns ping -c1 -W1 192.0.2.1 >/dev/null 2>&1; }
reach_tcp() { in_ns timeout 3 nc -z -w2 192.0.2.1 443 >/dev/null 2>&1; }
reach_v6() { in_ns ping -6 -c1 -W1 2001:db8:1::1 >/dev/null 2>&1; }
blocked_all() { ! reach_v4 && ! reach_tcp && { [[ $HAVE_V6 -eq 0 ]] || ! reach_v6; }; }
open_all() { reach_v4 && reach_tcp && { [[ $HAVE_V6 -eq 0 ]] || reach_v6; }; }
wait_for() { local t="$1"; shift; for _ in $(seq "$t"); do "$@" && return 0; sleep 1; done; return 1; }
table_present() { in_ns nft list tables 2>/dev/null | grep -q 'inet burrow_vpnd'; }
mesh_rules_v4() { [[ $(in_ns ip rule | grep -cE '^520[0-3]:') -ge 4 ]]; }
no_mesh_rules() { ! in_ns ip rule | grep -qE '^520[0-9]:' && ! in_ns ip -6 rule 2>/dev/null | grep -qE '^520[0-9]:'; }
daemon_pid() { grep -o 'VPN daemon started pid=[0-9]*' "$LOG" | tail -1 | cut -d= -f2; }
state_is() { b --json status 2>/dev/null | jq -e --arg s "$1" '.state == $s' >/dev/null; }

# The daemon's own API endpoint, which its firewall deliberately permits for
# root-owned TCP/443 so it can log in while everything else is blocked.
api_endpoint() {
  in_ns nft list table inet burrow_vpnd 2>/dev/null \
    | sed -n 's/.*ip daddr \([0-9.]*\) tcp dport 443 meta skuid 0 accept.*/\1/p' | head -1
}

# Counts client-originated packets on the wire (uplink side), excluding ARP,
# IPv6 neighbour discovery and the permitted API endpoint, while probes run.
wire_count() {
  local cap="$OUT/$1.pcap" filter apis
  # The daemon rotates its API address, so collect it before and after.
  apis=$(api_endpoint)
  filter='(src host 192.0.2.2 or src host 2001:db8:1::2) and not arp and not (icmp6 and ip6[40] >= 133 and ip6[40] <= 137)'
  ip netns exec "$UL" timeout 12 tcpdump -i e2e-lan -n -U -w "$cap" "$filter" \
    >/dev/null 2>&1 &
  local tp=$!
  sleep 2
  reach_v4; reach_tcp; [[ $HAVE_V6 -eq 1 ]] && reach_v6
  in_ns sh -c 'echo x | timeout 2 nc -u -w1 192.0.2.1 53' >/dev/null 2>&1
  in_ns sh -c 'echo x | timeout 2 nc -u -w1 192.0.2.1 51820' >/dev/null 2>&1
  sleep 1
  kill "$tp" 2>/dev/null; wait "$tp" 2>/dev/null
  # A capture that never ran must not read as "0 packets".
  if [[ ! -s "$cap" ]] || ! tcpdump -n -r "$cap" >/dev/null 2>&1; then echo "no-capture"; return; fi
  apis=$(printf '%s\n%s\n' "$apis" "$(api_endpoint)" | sort -u | grep . || true)
  local permitted="" a
  for a in $apis; do permitted="$permitted and not (dst host $a and tcp dst port 443)"; done
  echo "$apis" | tr '\n' ' ' >"$OUT/$1.api-endpoints"
  tcpdump -n -r "$cap" "ip or ip6 $permitted" 2>/dev/null | wc -l
}

start_service() {
  # Not through the in_ns function: `$!` would then be a bash subshell.
  # `ip netns exec` and `env` both exec, so `$!` is burrow-service itself.
  ip netns exec "$NS" env BURROW_LOG=info "$SERVICE" --socket "$SOCK" --state-dir "$STATE" \
    --run-dir "$RUN" --mullvad-bin "$DAEMON" --tailscaled-bin "$TAILSCALED" --no-network-watch \
    >>"$LOG" 2>&1 &
  SVC_PID=$!
  wait_for 60 b status || return 1
  # The answering service must be the one just started (not a survivor).
  [[ "$(readlink "/proc/$SVC_PID/exe")" == "$(readlink -f "$SERVICE")" ]]
}
service_alive() { kill -0 "$SVC_PID" 2>/dev/null; }
# Gone: no process, or only an unreaped zombie (kill -0 succeeds on those).
gone() { [[ ! -e "/proc/$1" ]] || [[ "$(awk '{print $3}' "/proc/$1/stat" 2>/dev/null)" == Z ]]; }

# --- setup --------------------------------------------------------------------
check sanity-open "client reaches the uplink before Burrow runs" wait_for 15 open_all
# Positive control: the same capture sees client traffic when nothing blocks.
n=$(wire_count control)
check capture-positive-control "wire capture sees client packets before Burrow runs (got $n)" bash -c "[[ '$n' =~ ^[0-9]+$ ]] && [ '$n' -gt 0 ]"
getent group burrow >/dev/null || groupadd burrow
id e2e-op >/dev/null 2>&1 || useradd -M -G burrow e2e-op
id e2e-other >/dev/null 2>&1 || useradd -M e2e-other
# Always a fresh install: no state from an earlier (aborted) run.
rm -rf "$RUN" "$STATE"
mkdir -p "$RUN" "$STATE"; chmod 755 "$RUN"; chmod 700 "$STATE"
install -m 0755 "$CLI" "$CLI_SHARED"

# --- 1. fresh boot is fail-closed --------------------------------------------
check service-starts "burrow-service answers on its socket" start_service
check daemon-supervised "service started the patched daemon" test -n "$(daemon_pid)"
check boot-blocks "fresh boot (Mode A, lockdown on) blocks v4/TCP/v6" wait_for 20 blocked_all
check product-neutral-table "daemon firewall is table inet burrow_vpnd" table_present
n=$(wire_count boot)
check boot-wire-silent "0 client packets on the wire while blocked (got $n)" test "$n" = 0
check tailnet-up-refused "tailnet up refused before the policy is verified" bash -c "! BURROW_SOCKET=$SOCK $CLI tailnet up >/dev/null 2>&1"
out=$(b mode set B --confirm-weaker 2>&1); rc=$?
check mode-b-refused "mode B refused as unsupported (exit $rc): $out" test "$rc" -ne 0
check mode-stays-a "mode unchanged after refusal" bash -c "[ \"\$(BURROW_SOCKET=$SOCK $CLI mode get)\" = A ]"
out=$(b lockdown off --confirm-weaker 2>&1); rc=$?
check lockdown-off-refused-in-a "lockdown off refused in Mode A (exit $rc)" test "$rc" -ne 0

# --- 2. socket ACL ----------------------------------------------------------
check acl-member-read "burrow-group member can read status" su e2e-op -s /bin/sh -c "BURROW_SOCKET=$SOCK $CLI_SHARED status >/dev/null"
check acl-other-denied "non-member is refused" su e2e-other -s /bin/sh -c "! BURROW_SOCKET=$SOCK $CLI_SHARED status >/dev/null 2>&1"

# --- 3. lockdown off really unblocks; on re-blocks ---------------------------
b mode set C --confirm-weaker >/dev/null
out=$(b lockdown off --confirm-weaker 2>&1); rc=$?
check lockdown-off "lockdown off in Mode C (exit $rc)" test "$rc" -eq 0
check lockdown-off-unblocks "traffic flows after lockdown off (disconnected)" wait_for 15 open_all
check lockdown-off-no-table "daemon firewall table removed" bash -c "! ip netns exec $NS nft list tables | grep -q burrow_vpnd"
b lockdown on >/dev/null
check lockdown-on-blocks "lockdown on blocks again" wait_for 15 blocked_all
b mode set A >/dev/null

# --- 4. connect without an account: blocked, mesh rules applied --------------
b connect --timeout 5 >/dev/null 2>&1
sleep 3
check no-account-not-connected "state is connecting/blocked, never connected" bash -c "BURROW_SOCKET=$SOCK $CLI --json status | jq -e '.state == \"connecting\" or .state == \"blocked\" or .state == \"error\"' >/dev/null"
check no-account-blocks "traffic blocked while trying to connect" blocked_all
check mesh-rules-applied "mesh routing rules 5200-5203 installed" wait_for 10 mesh_rules_v4
in_ns ip rule >"$OUT/ip-rule-connecting.txt"; in_ns ip -6 rule >"$OUT/ip6-rule-connecting.txt" 2>&1
n=$(wire_count connecting)
check connecting-wire-silent "0 client packets on the wire while connecting, apart from the daemon's API endpoint(s) $(cat "$OUT/connecting.api-endpoints") on 443 (got $n)" test "$n" = 0
b disconnect >/dev/null 2>&1
check mesh-rules-withdrawn "mesh rules withdrawn on disconnect" wait_for 10 no_mesh_rules
check disconnected-still-locked "still blocked after disconnect (lockdown on)" blocked_all
check disconnected-state "state disconnected" wait_for 10 state_is disconnected

# --- 5. split tunnel and diagnostics ----------------------------------------
out=$(b split-tunnel create --action exclude --path "$TAILSCALED" 2>&1); rc=$?
check split-tunnel-protects-tailscaled "excluding tailscaled refused (exit $rc)" test "$rc" -ne 0
out=$(b split-tunnel create --action exclude --path "$DAEMON" 2>&1); rc=$?
check split-tunnel-protects-daemon "excluding the VPN daemon refused (exit $rc)" test "$rc" -ne 0
check split-tunnel-allows-app "excluding an ordinary app works" b split-tunnel create --action exclude --path /usr/bin/curl --label curl
b diagnostics export --output "$OUT/diagnostics.txt" >/dev/null 2>&1
check diagnostics-redacted "diagnostics export contains no client addresses" bash -c "test -s $OUT/diagnostics.txt && ! grep -qE '192\.0\.2\.|2001:db8' $OUT/diagnostics.txt"

# --- 6. crashes -------------------------------------------------------------
old=$(daemon_pid)
kill -9 "$old"
sleep 0.3
check daemon-kill-table-stays "firewall table survives SIGKILL of the daemon" table_present
check daemon-kill-still-blocked "traffic blocked while the daemon is down" blocked_all
check daemon-restarted "service restarts the daemon" wait_for 30 bash -c "[ -n \"\$(grep -o 'VPN daemon started pid=[0-9]*' $LOG | tail -1 | cut -d= -f2)\" ] && [ \"\$(grep -o 'VPN daemon started pid=[0-9]*' $LOG | tail -1 | cut -d= -f2)\" != $old ]"
check service-answers-after-restart "service still answers" wait_for 15 b status
svc=$SVC_PID; dmn=$(daemon_pid)
kill -9 "$svc" "$dmn" 2>/dev/null
SVC_PID=""
sleep 0.5
wait "$svc" 2>/dev/null
check all-killed-really-dead "service ($svc) and daemon ($dmn) are both gone" bash -c "$(declare -f gone); gone $svc && gone $dmn"
check all-killed-table-stays "firewall table survives SIGKILL of service and daemon" table_present
check all-killed-still-blocked "traffic blocked with nothing running" blocked_all
check service-restarts-clean "a new service process starts and answers after the crash" start_service
check after-crash-new-daemon "the new service started a new daemon" wait_for 30 bash -c "[ \"\$(grep -o 'VPN daemon started pid=[0-9]*' $LOG | tail -1 | cut -d= -f2)\" != $dmn ]"
check after-crash-blocked "still blocked after the restart" blocked_all
svc=$SVC_PID; dmn=$(daemon_pid)
kill -TERM "$svc"
for _ in $(seq 40); do gone "$svc" && break; sleep 0.5; done
SVC_PID=""
check sigterm-received "service logged its SIGTERM shutdown" grep -q "shutting down: stopping tailscaled and holding the VPN daemon blocked" "$LOG"
wait "$svc" 2>/dev/null
check sigterm-exits "SIGTERM: service ($svc) exited" gone "$svc"
check sigterm-daemon-stops "SIGTERM: the supervised daemon ($dmn) stops too" wait_for 30 gone "$dmn"
check sigterm-table-stays "SIGTERM: firewall persists after exit" table_present
check sigterm-still-blocked "SIGTERM: machine stays blocked" blocked_all

cp "$LOG" "$OUT/" 2>/dev/null
echo "linux e2e: $PASSES passed, $FAILS failed"
[[ $FAILS -eq 0 ]]
