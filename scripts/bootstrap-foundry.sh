#!/usr/bin/env bash
# Bootstrap the Foundry harness's dependency (forge-std) reproducibly.
#
# The harness under blackheart/harness/foundry/ intentionally does not vendor
# forge-std in git (see .gitignore). Run this once after cloning, or let install.sh
# call it. It pins forge-std to a specific commit so builds are reproducible.
#
# Usage: scripts/bootstrap-foundry.sh [--force]

set -u
set -o pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HARNESS="$HERE/blackheart/harness/foundry"
LIB="$HARNESS/lib/forge-std"
# Pinned so the harness compiles identically across sandboxes.
FORGE_STD_REPO="https://github.com/foundry-rs/forge-std"
FORGE_STD_REF="${FORGE_STD_REF:-v1.9.6}"

log() { printf '\033[1;34m[bootstrap-foundry]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[bootstrap-foundry]\033[0m %s\n' "$*" >&2; exit 1; }

[ -d "$HARNESS" ] || die "harness directory not found: $HARNESS"

if [ "${1:-}" = "--force" ]; then rm -rf "$LIB"; fi

if [ -f "$LIB/src/Test.sol" ]; then
    log "forge-std already present at $LIB"
    exit 0
fi

mkdir -p "$HARNESS/lib"
log "cloning forge-std @ $FORGE_STD_REF"
if ! git clone --quiet --depth 1 --branch "$FORGE_STD_REF" "$FORGE_STD_REPO" "$LIB"; then
    log "tag $FORGE_STD_REF unavailable; falling back to default branch"
    git clone --quiet --depth 1 "$FORGE_STD_REPO" "$LIB" || die "clone failed"
fi

[ -f "$LIB/src/Test.sol" ] || die "forge-std clone incomplete (src/Test.sol missing)"
log "done: $(git -C "$LIB" rev-parse --short HEAD 2>/dev/null || echo 'unknown revision')"
