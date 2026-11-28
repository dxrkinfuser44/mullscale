# Patch series

`patches/mullvad/` is the Burrow patch series on top of the pinned upstream revision in
[`docs/upstream/PINNED_REV`](../docs/upstream/PINNED_REV) (tag `2026.6`, `c1d8b33d`).
The submodule `third_party/mullvadvpn-app` (branch `burrow/patch-series`) is the working copy;
the `.patch` files are the reviewable, exported form. Analysis: [`docs/upstream/mullvad-analysis.md`](../docs/upstream/mullvad-analysis.md).

## Workflow

1. Commit changes inside the submodule as small logical commits (one concern each).
2. Run `scripts/refresh-patches.sh` (or `scripts/refresh-patches.ps1`). It re-exports
   `git format-patch <pinned>..HEAD` into `patches/mullvad/` and verifies that the series applies
   cleanly with `git am` to a fresh temporary worktree of the pinned commit and reproduces the
   submodule's tree exactly.
3. Review and commit the regenerated patches together with the submodule pointer.

## Rebasing to a new upstream tag

1. Pick the tag per `selection_rule` in `PINNED_REV`; `git fetch --tags` in the submodule.
2. `git rebase --onto <new-commit> <old-pinned> burrow/patch-series`; resolve conflicts.
3. Update `PINNED_REV` (tag, commit, dates), run the refresh script, re-run checks and the
   Linux/Windows leak gates, and update the drift notes in `mullvad-analysis.md`.
