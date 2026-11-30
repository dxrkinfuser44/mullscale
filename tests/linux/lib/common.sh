#!/usr/bin/env bash
# Common helpers, root guard, ip netns exec wrappers, EXIT trap cleanup, and JUnit XML emitter.

set -euo pipefail

# Unique run ID so concurrent CI jobs never collide
BURROW_TEST_RUN_ID="${BURROW_TEST_RUN_ID:-$$-$(date +%s)}"
NS_CLIENT="${NS_CLIENT:-burrow-c-${BURROW_TEST_RUN_ID}}"
NS_UNDERLAY="${NS_UNDERLAY:-burrow-u-${BURROW_TEST_RUN_ID}}"

CLIENT_IF="veth-phys"
UNDERLAY_IF="veth-lan"

RELAY_IP="198.51.100.10"
RELAY_PORT="51820"
RELAY_ENDPOINT="${RELAY_IP}:${RELAY_PORT}"

TAILNET_PEER_IP="100.64.0.2"
TAILNET_PEER_PORT="8080"

DNS_UNDERLAY_IP="192.0.2.53"
DNS_CLEARNET_IP="203.0.113.53"
CLEARNET_IPV4="203.0.113.50"
CLEARNET_IPV6="2001:db8:2::50"

TEST_WORKDIR="${TEST_WORKDIR:-}"
BURROW_BIN="${BURROW_BIN:-burrow}"
SERVICE_BIN="${SERVICE_BIN:-burrow-service}"
MULLVAD_BIN="${MULLVAD_BIN:-mullvad-daemon}"
TAILSCALED_BIN="${TAILSCALED_BIN:-tailscaled}"

ANALYZER_PY="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/analyzer/pcap_analyzer.py"

_CLEANUP_PIDS=()
_CAPTURE_PID=""
_SERVICE_PID=""
_CLEANUP_DONE=0

log_info() {
  printf '[INFO] %s\n' "$*"
}

log_warn() {
  printf '[WARN] %s\n' "$*" >&2
}

log_err() {
  printf '[ERROR] %s\n' "$*" >&2
}

require_root() {
  if [[ "$(id -u)" -ne 0 ]]; then
    log_err "This harness must be run as root (for isolated ip netns operations). Host network is never modified."
    exit 1
  fi
}

ns_client_exec() {
  ip netns exec "$NS_CLIENT" "$@"
}

ns_underlay_exec() {
  ip netns exec "$NS_UNDERLAY" "$@"
}

register_pid() {
  _CLEANUP_PIDS+=("$1")
}

init_workdir() {
  if [[ -z "$TEST_WORKDIR" ]]; then
    TEST_WORKDIR="$(mktemp -d "/tmp/burrow-netns-${BURROW_TEST_RUN_ID}.XXXXXX")"
  else
    mkdir -p "$TEST_WORKDIR"
  fi
  export BURROW_RUN_DIR="${TEST_WORKDIR}/run"
  export BURROW_STATE_DIR="${TEST_WORKDIR}/state"
  export BURROW_SOCKET="${BURROW_RUN_DIR}/burrow.sock"
  mkdir -p "$BURROW_RUN_DIR" "$BURROW_STATE_DIR" "${TEST_WORKDIR}/pcaps" "${TEST_WORKDIR}/logs"
}

cleanup_all() {
  if [[ "$_CLEANUP_DONE" -eq 1 ]]; then
    return 0
  fi
  _CLEANUP_DONE=1

  set +e
  if [[ -n "$_CAPTURE_PID" ]] && kill -0 "$_CAPTURE_PID" 2>/dev/null; then
    kill -INT "$_CAPTURE_PID" 2>/dev/null || true
    wait "$_CAPTURE_PID" 2>/dev/null || true
  fi

  if [[ -n "$_SERVICE_PID" ]] && kill -0 "$_SERVICE_PID" 2>/dev/null; then
    kill -TERM "$_SERVICE_PID" 2>/dev/null || true
    wait "$_SERVICE_PID" 2>/dev/null || true
  fi

  local pid
  for pid in "${_CLEANUP_PIDS[@]}"; do
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      kill -TERM "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done

  if ip netns list 2>/dev/null | grep -qw "$NS_CLIENT"; then
    ip netns pids "$NS_CLIENT" 2>/dev/null | xargs -r kill -KILL 2>/dev/null || true
    ip netns del "$NS_CLIENT" 2>/dev/null || true
  fi
  if ip netns list 2>/dev/null | grep -qw "$NS_UNDERLAY"; then
    ip netns pids "$NS_UNDERLAY" 2>/dev/null | xargs -r kill -KILL 2>/dev/null || true
    ip netns del "$NS_UNDERLAY" 2>/dev/null || true
  fi

  if [[ -n "${TEST_WORKDIR:-}" && -d "$TEST_WORKDIR" && "${KEEP_TEST_WORKDIR:-0}" -ne 1 ]]; then
    rm -rf "$TEST_WORKDIR"
  fi
}

install_cleanup_trap() {
  trap cleanup_all EXIT INT TERM
}

burrow_cli() {
  ns_client_exec "$BURROW_BIN" --socket "$BURROW_SOCKET" "$@"
}

start_burrow_service() {
  local log_file="${TEST_WORKDIR}/logs/burrow-service.log"
  if ! command -v "$SERVICE_BIN" >/dev/null 2>&1 && [[ ! -x "$SERVICE_BIN" ]]; then
    log_err "burrow-service binary not found/executable: $SERVICE_BIN"
    return 1
  fi

  ns_client_exec "$SERVICE_BIN" \
    --socket "$BURROW_SOCKET" \
    --state-dir "$BURROW_STATE_DIR" \
    --run-dir "$BURROW_RUN_DIR" \
    --mullvad-bin "$MULLVAD_BIN" \
    --tailscaled-bin "$TAILSCALED_BIN" \
    >"$log_file" 2>&1 &
  _SERVICE_PID=$!

  local i
  for i in $(seq 1 50); do
    if [[ -S "$BURROW_SOCKET" ]]; then
      return 0
    fi
    if ! kill -0 "$_SERVICE_PID" 2>/dev/null; then
      log_err "burrow-service exited prematurely. Log:"
      cat "$log_file" >&2 || true
      return 1
    fi
    sleep 0.1
  done

  log_err "Timed out waiting for burrow-service socket: $BURROW_SOCKET"
  return 1
}

stop_burrow_service() {
  local sig="${1:-TERM}"
  if [[ -n "$_SERVICE_PID" ]] && kill -0 "$_SERVICE_PID" 2>/dev/null; then
    kill "-${sig}" "$_SERVICE_PID" 2>/dev/null || true
    wait "$_SERVICE_PID" 2>/dev/null || true
  fi
  _SERVICE_PID=""
}

start_capture() {
  local pcap_file="$1"
  local log_file="${pcap_file}.tcpdump.log"
  rm -f "$pcap_file"

  ns_underlay_exec tcpdump -i "$UNDERLAY_IF" -n -U -s 0 -w "$pcap_file" \
    >"$log_file" 2>&1 &
  _CAPTURE_PID=$!

  local i
  for i in $(seq 1 30); do
    if [[ -f "$pcap_file" ]] && [[ $(wc -c <"$pcap_file") -ge 24 ]]; then
      return 0
    fi
    sleep 0.1
  done
  log_warn "tcpdump capture file header not yet flushed, continuing"
}

stop_capture() {
  if [[ -n "$_CAPTURE_PID" ]] && kill -0 "$_CAPTURE_PID" 2>/dev/null; then
    kill -INT "$_CAPTURE_PID" 2>/dev/null || true
    wait "$_CAPTURE_PID" 2>/dev/null || true
  fi
  _CAPTURE_PID=""
}

run_pcap_analyzer() {
  local pcap_file="$1"
  local mode="$2"
  shift 2
  python3 -I "$ANALYZER_PY" \
    --pcap "$pcap_file" \
    --mode "$mode" \
    --relay "$RELAY_ENDPOINT" \
    "$@"
}

# --- JUnit XML helpers ---
JUNIT_CASES=()
JUNIT_TOTAL=0
JUNIT_FAILURES=0
JUNIT_SKIPPED=0

xml_escape() {
  local s="$1"
  s="${s//&/&amp;}"
  s="${s//</&lt;}"
  s="${s//>/&gt;}"
  s="${s//\"/&quot;}"
  printf '%s' "$s"
}

junit_record() {
  local name="$1"
  local status="$2" # pass | fail | skip
  local duration="$3"
  local message="${4:-}"
  local details="${5:-}"

  JUNIT_TOTAL=$((JUNIT_TOTAL + 1))
  local esc_name esc_msg esc_det
  esc_name="$(xml_escape "$name")"
  esc_msg="$(xml_escape "$message")"
  esc_det="$(xml_escape "$details")"

  local entry="  <testcase classname=\"burrow.linux.leak\" name=\"${esc_name}\" time=\"${duration}\">"
  case "$status" in
    pass)
      entry+=$'\n  </testcase>'
      ;;
    fail)
      JUNIT_FAILURES=$((JUNIT_FAILURES + 1))
      entry+=$'\n'"    <failure message=\"${esc_msg}\">${esc_det}</failure>"$'\n  </testcase>'
      ;;
    skip)
      JUNIT_SKIPPED=$((JUNIT_SKIPPED + 1))
      entry+=$'\n'"    <skipped message=\"${esc_msg}\" />"$'\n  </testcase>'
      ;;
  esac
  JUNIT_CASES+=("$entry")
}

junit_write() {
  local out_path="$1"
  local suite_name="$2"
  mkdir -p "$(dirname "$out_path")"
  {
    printf '<?xml version="1.0" encoding="UTF-8"?>\n'
    printf '<testsuites>\n'
    printf '<testsuite name="%s" tests="%d" failures="%d" skipped="%d">\n' \
      "$(xml_escape "$suite_name")" "$JUNIT_TOTAL" "$JUNIT_FAILURES" "$JUNIT_SKIPPED"
    local c
    for c in "${JUNIT_CASES[@]}"; do
      printf '%s\n' "$c"
    done
    printf '</testsuite>\n'
    printf '</testsuites>\n'
  } >"$out_path"
}
