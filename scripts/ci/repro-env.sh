#!/usr/bin/env bash
# Source this file before release Cargo builds:
#   source scripts/ci/repro-env.sh
#   cargo build --release --locked

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
  echo "Source this script instead of executing it: source scripts/ci/repro-env.sh" >&2
  exit 1
fi

_REPRO_REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

if [[ -z "${SOURCE_DATE_EPOCH:-}" ]]; then
  if command -v git >/dev/null 2>&1 && git -C "$_REPRO_REPO_ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    SOURCE_DATE_EPOCH="$(git -C "$_REPRO_REPO_ROOT" log -1 --format=%ct)"
  else
    SOURCE_DATE_EPOCH="1700000000"
  fi
fi
export SOURCE_DATE_EPOCH

export CARGO_INCREMENTAL=0
export TZ=UTC
export LC_ALL=C

_CARGO_HOME_DIR="${CARGO_HOME:-${HOME}/.cargo}"
_RUSTC_SYSROOT="$(rustc --print sysroot 2>/dev/null || true)"

_REMAP_FLAGS="--remap-path-prefix=${_REPRO_REPO_ROOT}=/build/burrow"
_REMAP_FLAGS="${_REMAP_FLAGS} --remap-path-prefix=${_CARGO_HOME_DIR}=/build/cargo"
if [[ -n "$_RUSTC_SYSROOT" ]]; then
  _REMAP_FLAGS="${_REMAP_FLAGS} --remap-path-prefix=${_RUSTC_SYSROOT}=/build/rustc"
fi

export RUSTFLAGS="${RUSTFLAGS:+${RUSTFLAGS} }${_REMAP_FLAGS}"
export BURROW_CARGO_LOCKED="--locked"

unset _REPRO_REPO_ROOT _CARGO_HOME_DIR _RUSTC_SYSROOT _REMAP_FLAGS
