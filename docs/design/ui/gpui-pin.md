# GPUI & `gpui-component` Pin Record

## Pinned revisions

| Dependency | Pin | Where |
|---|---|---|
| `gpui`, `gpui_macros` | git `https://github.com/zed-industries/zed`, `rev = "69e2130295c2649963eb639fc70b4f2ee8ea1624"` (committed 2025-10-22 03:22 UTC, crate version `0.2.2`) | root `Cargo.toml` `[workspace.dependencies]` **and** `[patch.crates-io]` |
| `gpui-component` | crates.io `0.5.1` (repository `longbridge/gpui-component`) | root `Cargo.toml` |
| `tray-icon` | crates.io `0.26.1`, `default-features = false`; `burrow-ui` enables `ksni` | root `Cargo.toml`, `crates/burrow-ui/Cargo.toml` |

`Cargo.lock` records the resolved `gpui` source as `git+…?rev=69e2130…#69e2130…`.

## Why this revision

1. **It is the exact source of the `gpui` release `gpui-component` targets.** `gpui-component 0.5.1` depends on crates.io `gpui = "0.2.2"`. That crate's `.cargo_vcs_info.json` records `sha1 = 69e2130295c2649963eb639fc70b4f2ee8ea1624`, `path_in_vcs = crates/gpui`. Pinning that commit gives the same API `gpui-component` was built and tested against, while still building from an exact, auditable git revision instead of a semver range.
2. **One `gpui` in the graph.** `[patch.crates-io]` points crates.io `gpui` / `gpui_macros` at the same git revision, so `burrow-ui` and `gpui-component` share one set of `App`, `Window`, `Context<T>` and `Render` types. Without the patch, Cargo would build two incompatible `gpui` crates.
3. **Platforms.** This revision has the DirectX/Win32 backend (Windows) and Wayland/X11 backends (Linux).
4. **Small, known upgrade surface.** All `gpui-component` imports live in `crates/burrow-ui/src/ui.rs`. Views use GPUI layout primitives and `ui::*` widgets only.

### `tray-icon` backend

`tray-icon`'s default Linux backend (`libappindicator`) needs a running GTK main loop, and GPUI does not run one. The KSNI backend runs its D-Bus service on a worker thread and needs no GTK. The workspace therefore disables default features and `burrow-ui` enables `ksni`. On Windows the tray is created on the main thread, where GPUI runs the Win32 message loop.

## Upgrade procedure

1. Pick a `gpui-component` release and read the `gpui` version it requires.
2. Find that `gpui` crate's published commit in its `.cargo_vcs_info.json` (or Zed's release tag) and use that exact SHA.
3. Update `rev = "…"` in both root `Cargo.toml` tables, then `cargo update -p gpui -p gpui_macros`.
4. Fix `crates/burrow-ui/src/ui.rs` (and only then views) for API changes.
5. Run `cargo fmt --check`, `cargo clippy -p burrow-ui --all-targets -- -D warnings` and `cargo test -p burrow-ui`, and update this record.
