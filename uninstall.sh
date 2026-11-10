#!/usr/bin/env bash
# BLACKHEART uninstall. Removes ONLY files BLACKHEART created, as recorded in the
# install manifest ($BH_HOME/state/manifest.tsv). Never touches unrelated files.
#
#   ./uninstall.sh            remove the toolkit (keeps user research under research/private)
#   ./uninstall.sh --purge    also remove the whole BLACKHEART_HOME
#   ./uninstall.sh --dry-run  show what would be removed
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib.sh
. "$HERE/scripts/lib.sh"

PURGE=0; DRY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --purge)   PURGE=1 ;;
    --dry-run) DRY=1 ;;
    -h|--help) sed -n '2,8p' "$0"; exit 0 ;;
    *) bh_warn "unknown arg: $1" ;;
  esac
  shift
done

MANIFEST="$BH_STATE/manifest.tsv"
bh_head "BLACKHEART uninstall"
if [ ! -f "$MANIFEST" ]; then
  bh_warn "no manifest at $MANIFEST — nothing recorded to remove."
  bh_log "If you installed with --link, the repo itself was not modified; remove it manually."
  exit 0
fi

remove() { # path
  [ -e "$1" ] || [ -L "$1" ] || return 0
  if [ "$DRY" = "1" ]; then bh_log "would remove: $1"; return 0; fi
  rm -rf -- "$1" && bh_ok "removed $1"
}

# 1. Reverse the manifest (skills/agents symlinks, CLI link, binaries, apt pkgs, rc blocks).
while IFS=$'\t' read -r kind path; do
  [ -z "$kind" ] && continue
  case "$kind" in
    skill|agent|bin|cli|symlink|file|sysprofile)
      remove "$path" ;;
    rcblock)
      if [ "$DRY" = "1" ]; then bh_log "would strip blackheart block from $path"
      elif [ -f "$path" ]; then
        python3 - "$path" <<'PY'
import re,sys
p=sys.argv[1]; s=open(p).read()
s2=re.sub(r"\n?# >>> blackheart >>>.*?# <<< blackheart <<<\n?","\n",s,flags=re.S)
if s2!=s:
    open(p,"w").write(s2)
    print("stripped block from",p)
PY
      fi ;;
    apt)
      # apt packages are system packages: do NOT auto-remove (could break other tools).
      bh_warn "leaving system package '$path' installed (remove manually if unwanted)" ;;
  esac
done <"$MANIFEST"

# 2. Remove the HOME payload dirs we created (never research/private).
if [ "$PURGE" = "1" ]; then
  remove "$BH_HOME"
else
  for d in skills agents policy registry scripts bin docs config; do
    remove "$BH_HOME/$d"
  done
  remove "$BH_HOME/AGENTS.md"
  remove "$BH_HOME/README.md"
fi

if [ "$DRY" = "0" ]; then
  : >"$MANIFEST"
  bh_ok "uninstall complete"
  bh_log "User research under research/private was left untouched."
else
  bh_log "(dry run — nothing changed)"
fi
