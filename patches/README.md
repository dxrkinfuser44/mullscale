# Patch series

`patches/mullvad/` is the Burrow patch series on top of the pinned upstream revision in
[`docs/upstream/PINNED_REV`](../docs/upstream/PINNED_REV) (tag `2026.6`, `c1d8b33d`).
The submodule `third_party/mullvadvpn-app` (branch `burrow/patch-series`) is the working copy;
the `.patch` files are the reviewable, exported form. Analysis: [`docs/upstream/mullvad-analysis.md`](../docs/upstream/mullvad-analysis.md).

## Workflow

1. Commit changes inside the submodule as small logical commits (one concern each).
2. Run `bash scripts/refresh-patches.sh` (or `scripts/refresh-patches.ps1`). It re-exports
   `git format-patch <pinned>..HEAD` into `patches/mullvad/` and verifies that the series applies
   cleanly with `git am` to a fresh temporary worktree of the pinned commit and reproduces the
   submodule's tree exactly.
3. Review and commit the regenerated patches. Do **not** commit the submodule pointer: it stays at
   the pristine upstream commit in `PINNED_REV`, because nobody else can fetch the local patch
   commits. Builds reconstruct the patched tree from that commit plus these files.

## Series notes

* `0012`: Windows: separate WFP, adapter and split-tunnel resources from a stock Mullvad install,
  so burrow-vpnd and the installed app can coexist on one machine.
* `0013`: daemon device lease (`AdoptDevice` / `TakeDeviceLease`, design doc §9): adopt an existing
  device id without creating a device, take it with a fresh key before connecting, never delete it
  on logout, timed rotation off, and a concurrent-use tripwire (>2 takeovers while connected in
  24 h ⇒ `STALE`, tunnel blocked).
* `0014`: `AdoptDevice` checks and key PUT run inside the account manager actor (no race); `LeaveDeviceShare` with an empty id clears an unusable record only when logged out/revoked, never calling the API.
* `0015`: Linux: skip IPv6 mesh routing rules when the kernel has no IPv6 (`ipv6.disable=1`); `SetMeshIntegration` failed outright with EAFNOSUPPORT there. Found by running the service against the patched daemon in a network namespace on an IPv6-less kernel.

## Building the daemon

`bash scripts/build-mullvad-daemon.sh` (Linux) checks that the recorded submodule commit equals
`PINNED_REV`, applies the series with `git am` to a temporary clone, builds `mullvad-daemon` with
`--locked`, and writes `target/bundle/<target>/burrow-mullvad-daemon` with a `.attestation` file
(pinned commit, patched tree, series hash, compiler, digest). Copy the digest into
`packaging/checksums.toml` only after review. `--apply-only` checks the series without building.
There is no Windows build script yet: the Windows daemon also needs upstream's native modules.

## Rebasing to a new upstream tag

1. Pick the tag per `selection_rule` in `PINNED_REV`; `git fetch --tags` in the submodule.
2. `git rebase --onto <new-commit> <old-pinned> burrow/patch-series`; resolve conflicts.
3. Update `PINNED_REV` (tag, commit, dates) and `upstream.mullvad_daemon.version` in
   `packaging/checksums.toml`, run the refresh script, re-run checks and the
   Linux/Windows leak gates, and update the drift notes in `mullvad-analysis.md`.
