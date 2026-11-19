#!/usr/bin/env bash
# Re-creates the vendored MNX source tree at harnesses/mnx/src (git-ignored).
# The clone is ~78 MB with build output, so it is re-fetched, never committed.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$HERE/src"
REPO="https://github.com/mnx-markets/contracts.git"
# Commit that carries the published source for the 2026-11-11 deployed build.
PIN="${MNX_COMMIT:-5401316f5cacb0021e3e75033b5944ca180290a1}"

if [ ! -d "$SRC/.git" ]; then
  git clone "$REPO" "$SRC"
fi
cd "$SRC"
git fetch --all --tags
git checkout "$PIN"
git submodule update --init --recursive
