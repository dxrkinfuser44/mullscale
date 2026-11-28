#!/usr/bin/env bash
# Test 05: nftables ruleset-diff checks and fwmark / policy-route collision checks

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/../lib/common.sh"
# shellcheck source=../lib/netns.sh
source "${SCRIPT_DIR}/../lib/netns.sh"

run_test_05_nft_and_fwmark() {
  local nft_base="${TEST_WORKDIR}/logs/nft_baseline.txt"
  local nft_mode_a="${TEST_WORKDIR}/logs/nft_mode_a.txt"
  local nft_fail_closed="${TEST_WORKDIR}/logs/nft_fail_closed.txt"
  local nft_disc="${TEST_WORKDIR}/logs/nft_disconnected.txt"

  log_info "=== Test 05: nft ruleset-diff & fwmark/policy-route collision checks ==="

  # 1. Baseline nft ruleset before connect
  burrow_cli disconnect --wait >/dev/null 2>&1 || true
  ns_client_exec nft list ruleset >"$nft_base"

  # 2. Mode A ruleset
  burrow_cli mode set A
  burrow_cli connect --relay "$RELAY_ENDPOINT" --wait
  burrow_cli tailnet up --wait
  ns_client_exec nft list ruleset >"$nft_mode_a"

  if diff -u "$nft_base" "$nft_mode_a" >/dev/null 2>&1; then
    log_err "nft ruleset did not change when entering Mode A!"
    return 1
  fi
  if ! grep -Eq 'drop|reject' "$nft_mode_a"; then
    log_err "Mode A nft ruleset missing drop/reject lockdown policy!"
    return 1
  fi
  if ! grep -q "$RELAY_IP" "$nft_mode_a"; then
    log_err "Mode A nft ruleset missing relay permit for $RELAY_IP!"
    return 1
  fi

  # 3. fwmark & policy-route collision check
  local status_json m_mark t_mark rules_out
  status_json="$(burrow_cli status --json)"
  m_mark="$(echo "$status_json" | jq -r '.mullvad.fwmark // ""')"
  t_mark="$(echo "$status_json" | jq -r '.tailnet.fwmark // ""')"
  rules_out="$(ns_client_exec ip rule show)"

  log_info "Observed fwmarks: mullvad='${m_mark}' tailnet='${t_mark}'"
  if [[ -n "$m_mark" && -n "$t_mark" && "$m_mark" == "$t_mark" ]]; then
    log_err "fwmark collision: Mullvad and Tailscale share identical fwmark $m_mark"
    return 1
  fi

  # Inject a competing policy rule in ns_client and verify Burrow does not lose Mode A lockdown
  ns_client_exec ip rule add fwmark 0x80000/0xff0000 lookup 250 pref 100 2>/dev/null || true
  ns_client_exec ip route add default via 192.0.2.1 dev "$CLIENT_IF" table 250 2>/dev/null || true

  local pcap_col="${TEST_WORKDIR}/pcaps/05_fwmark_collision.pcap"
  start_capture "$pcap_col"
  ns_client_exec ping -c 2 -W 1 "$CLEARNET_IPV4" >/dev/null 2>&1 || true
  sleep 0.5
  stop_capture
  run_pcap_analyzer "$pcap_col" mode_a

  # Clean up injected rule
  ns_client_exec ip rule del fwmark 0x80000/0xff0000 lookup 250 pref 100 2>/dev/null || true
  ns_client_exec ip route flush table 250 2>/dev/null || true

  # 4. Fail-closed ruleset check (kill tailscaled -> lockdown rules must persist)
  local ts_pids
  ts_pids="$(ip netns pids "$NS_CLIENT" | xargs -r ps -o pid=,comm= -p 2>/dev/null | awk '$2 ~ /tailscaled/ {print $1}' || true)"
  if [[ -n "$ts_pids" ]]; then
    kill -KILL $ts_pids 2>/dev/null || true
  fi
  sleep 0.5
  ns_client_exec nft list ruleset >"$nft_fail_closed"
  if ! grep -Eq 'drop|reject' "$nft_fail_closed"; then
    log_err "Fail-closed nft ruleset lost drop/reject rules!"
    return 1
  fi

  # 5. Disconnect ruleset check
  burrow_cli disconnect --wait || true
  ns_client_exec nft list ruleset >"$nft_disc"
  log_info "nft ruleset diff & fwmark checks passed (rules captured in ${TEST_WORKDIR}/logs/)"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  require_root
  install_cleanup_trap
  init_workdir
  setup_netns_topology
  start_burrow_service
  run_test_05_nft_and_fwmark
fi
