#!/usr/bin/env bash
# BLACKHEART updater. Pulls the latest repository and reinstalls.
#
#   ./update.sh            git pull (if a repo) + reinstall (skills/agents/CLI + tools)
#   ./update.sh --no-tools reinstall skills/agents/CLI only
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib.sh
. "$HERE/scripts/lib.sh"

NO_TOOLS=0
while [ $# -gt 0 ]; do
  case "$1" in
    --no-tools) NO_TOOLS=1 ;;
    -h|--help)  sed -n '2,6p' "$0"; exit 0 ;;
    *) bh_warn "unknown arg: $1" ;;
  esac
  shift
done

bh_head "BLACKHEART update"
if [ -d "$HERE/.git" ]; then
  bh_log "git pull --ff-only"
  git -C "$HERE" pull --ff-only || bh_warn "git pull failed (local changes?); continuing with current tree"
else
  bh_log "not a git checkout; using current tree"
fi

args=(--yes)
[ "$NO_TOOLS" = "1" ] && args+=(--no-tools)
bash "$HERE/install.sh" "${args[@]}"
