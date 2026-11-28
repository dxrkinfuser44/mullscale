# Mullvad fork: patch analysis

Base: `2026.6` / `c1d8b33d` (see `PINNED_REV`). Series: `patches/mullvad/` (7 patches).

| # | Patch | Change | Rebase risk |
|---|---|---|---|
| 1 | product-neutral names | Service, IPC endpoint, data/log dirs, nftables table, cgroup, WFP/Hyper-V display names → `burrow-vpnd`. WFP GUIDs unchanged (side-by-side with official app unsupported). | Medium: touches path/name constants upstream sometimes moves. |
| 2 | IPC restricted | Management socket 0o600 (group 0o760 opt-in); Windows pipe uses default DACL. | Low–medium: `mullvad-management-interface/src/lib.rs` listener code. |
| 3 | `talpid_types::net::mesh` | New module: `MeshPolicy`, validation, firewall/routing planners + tests. | Low: new file. |
| 4 | Linux routing | Fixed priorities for tunnel rules; `set_mesh_routing_rules` (5200–5203). | **High**: `talpid-routing/src/unix/linux.rs` changes often. |
| 5 | Linux nftables | Mesh guard + connected-state tailnet permits in `firewall/linux.rs`. | **High**: rule ordering in `PolicyBatch` is security-relevant; re-review on every rebase. |
| 6 | Windows WFP | `WinFw_SetMeshPolicy`, `rules/mesh/*` (guard at weight Class12 in baseline sublayer, permits on mesh LUID, DNS sublayer permit), Rust FFI + LUID checks. | Medium–high: `fwcontext.cpp` policy composition and `winfw.h` ABI. |
| 7 | `MeshIntegration` setting | `Settings::mesh_integration` (serde default, off), conversion to validated `MeshPolicy`, `normalize()`. No `SettingsVersion` bump. | Low: one field + new file. |

## Not yet in the series (open)

* **`SetMeshIntegration` / `GetMeshIntegration` RPCs** (proto + `management_interface.rs` + `DaemonCommand`) and the
  **tunnel-state-machine wiring** (`TunnelCommand::SetMeshPolicy` → `Firewall::set_mesh_policy` + re-apply of the
  current state's policy + `set_mesh_routing_rules`; on failure transition to the error/blocked state; report
  `enforced` only after a successful apply). Until these land, nothing calls the firewall/routing mesh APIs, and
  burrow-service gets `UNIMPLEMENTED`, which it already treats as a policy failure (fail closed).
* Name contract: `crates/burrow-service/src/mullvad/mesh_ext.rs` calls `SetMeshIntegration` and
  `GetMeshIntegrationStatus` (fields 1–9 of `MeshIntegrationSettings`, `{settings, enforced}` status). The daemon RPC
  must match that path exactly, or `mesh_ext.rs` must be changed to `GetMeshIntegration`. The setting type in patch 7
  mirrors these fields 1:1 so the status can round-trip (burrow-service compares it for equality).
* `normalize()` is not yet called on settings load.

## Upstream-drift notes

* Settings: upstream bumps `SettingsVersion` with migrations; patch 7 deliberately avoids a version bump. If upstream
  ever adds a field named `mesh_integration`, rename ours.
* Routing priorities 32764/32765 and the 5200–5203 range must be re-checked against upstream and tailscaled
  (which uses 5210+) on every rebase.
* WFP: new upstream filters with weight ≥ Class12 in the baseline sublayer could override the tailnet guard.
* Windows split tunneling (driver) traffic still passes WFP and is subject to the guard; re-verify if upstream changes this.
