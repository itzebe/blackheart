#!/usr/bin/env bash
# BLACKHEART installer.
#
#   git clone https://github.com/itzebe/blackheart.git
#   cd blackheart
#   ./install.sh
#
# Installs the toolkit under $BLACKHEART_HOME (default ~/.blackheart), symlinks the
# skills and agents into the OpenHands discovery directories, installs the `blackheart`
# CLI, and installs + functionally verifies the security toolchain.
#
# Options:
#   --project          install skills/agents into ./.openhands (this repo) instead of $HOME
#   --no-tools         install skills/agents/CLI only (skip the toolchain)
#   --tools-only       install/refresh the toolchain only
#   --link             symlink the repo instead of copying (development)
#   --yes              non-interactive
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib.sh
. "$HERE/scripts/lib.sh"

PROJECT_MODE=0; DO_TOOLS=1; TOOLS_ONLY=0; LINK_MODE=0; ASSUME_YES=0
while [ $# -gt 0 ]; do
  case "$1" in
    --project)    PROJECT_MODE=1 ;;
    --no-tools)   DO_TOOLS=0 ;;
    --tools-only) TOOLS_ONLY=1 ;;
    --link)       LINK_MODE=1 ;;
    --yes|-y)     ASSUME_YES=1 ;;
    -h|--help)    sed -n '2,20p' "$0"; exit 0 ;;
    *)            bh_warn "unknown arg: $1" ;;
  esac
  shift
done

bh_need bash git || exit 1
mkdir -p "$BH_HOME" "$BH_BIN" "$BH_LOGS" "$BH_STATE" "$BH_REGISTRY_DIR"
bh_open_log install
bh_manifest_reset
mkdir -p "$BH_STATE"

# Discovery roots for skills / agents.
if [ "$PROJECT_MODE" = "1" ]; then
  SKILLS_ROOT="$HERE/.openhands/skills"
  AGENTS_ROOT="$HERE/.openhands/agents"
else
  SKILLS_ROOT="$HOME/.openhands/skills"
  AGENTS_ROOT="$HOME/.openhands/agents"
fi

bh_head "BLACKHEART install — $bh_os/$bh_arch"
bh_log "repo:      $HERE"
bh_log "home:      $BH_HOME"
bh_log "skills ->  $SKILLS_ROOT"
bh_log "agents ->  $AGENTS_ROOT"

if [ "$TOOLS_ONLY" = "0" ]; then
  # 1. Copy the toolkit payload into BH_HOME (independent of the clone).
  if [ "$LINK_MODE" = "1" ]; then
    bh_log "--link: using repo in place (no copy)"
  else
    for d in skills agents policy registry scripts bin docs config; do
      [ -e "$HERE/$d" ] || continue
      # Never wipe installed tool binaries on a reinstall: the payload's bin/ holds only
      # the CLI, while BH_HOME/bin also holds every tool the installer put there.
      if [ "$d" = "bin" ] && { bh_manifest_has bin || bh_manifest_has symlink; }; then
        cp -a "$HERE/bin/." "$BH_HOME/bin/"
        continue
      fi
      rm -rf "$BH_HOME/$d"
      cp -a "$HERE/$d" "$BH_HOME/$d"
    done
    cp -a "$HERE/README.md" "$BH_HOME/README.md" 2>/dev/null || true
    bh_ok "payload copied to $BH_HOME"
  fi

  # 2. Symlink skills + agents into the OpenHands discovery dirs.
  mkdir -p "$SKILLS_ROOT" "$AGENTS_ROOT"
  for sd in "$BH_HOME"/skills/*/; do
    [ -f "$sd/SKILL.md" ] || continue
    name="$(basename "$sd")"
    ln -sfn "$sd" "$SKILLS_ROOT/$name"
    bh_manifest_add skill "$SKILLS_ROOT/$name"
    bh_ok "skill -> $name"
  done
  for af in "$BH_HOME"/agents/*.md; do
    [ -f "$af" ] || continue
    name="$(basename "$af")"
    ln -sfn "$af" "$AGENTS_ROOT/$name"
    bh_manifest_add agent "$AGENTS_ROOT/$name"
    bh_ok "agent -> $name"
  done

  # 3. CLI.
  install -m 0755 "$HERE/bin/blackheart" "$BH_BIN/blackheart"
  bh_manifest_add bin "$BH_BIN/blackheart"
  CLI_LINK_DIR=""
  for d in "$HOME/.local/bin" "/usr/local/bin"; do
    case ":$PATH:" in *":$d:"*) CLI_LINK_DIR="$d"; break ;; esac
  done
  [ -z "$CLI_LINK_DIR" ] && CLI_LINK_DIR="$HOME/.local/bin"
  mkdir -p "$CLI_LINK_DIR" 2>/dev/null || true
  if ln -sfn "$BH_BIN/blackheart" "$CLI_LINK_DIR/blackheart" 2>/dev/null; then
    bh_manifest_add cli "$CLI_LINK_DIR/blackheart"
    bh_ok "cli -> $CLI_LINK_DIR/blackheart"
  else
    bh_warn "could not link CLI into $CLI_LINK_DIR (use $BH_BIN/blackheart directly)"
  fi

  # 4. Environment profile: export BLACKHEART_HOME and PATH.
  PROFILE_BLOCK="$(cat <<EOF
# >>> blackheart >>>
export BLACKHEART_HOME="$BH_HOME"
case ":\$PATH:" in *":$BH_BIN:"*) ;; *) export PATH="$BH_BIN:\$PATH" ;; esac
# <<< blackheart <<<
EOF
)"
  for rc in "$HOME/.bashrc" "$HOME/.profile"; do
    [ -e "$rc" ] || touch "$rc"
    if ! grep -q '# >>> blackheart >>>' "$rc" 2>/dev/null; then
      printf '\n%s\n' "$PROFILE_BLOCK" >>"$rc"
      bh_manifest_add rcblock "$rc"
      bh_ok "profile block added to $rc"
    else
      bh_log "profile block already present in $rc"
    fi
  done
  # System-wide profile (optional; needs sudo).
  if bh_have sudo || [ "$(id -u)" -eq 0 ]; then
    if printf '%s\n' "$PROFILE_BLOCK" | bh_sudo tee /etc/profile.d/blackheart.sh >/dev/null 2>&1; then
      bh_sudo chmod 0644 /etc/profile.d/blackheart.sh 2>/dev/null || true
      bh_manifest_add sysprofile "/etc/profile.d/blackheart.sh"
      bh_ok "profile -> /etc/profile.d/blackheart.sh"
    fi
  fi

  # 5. AGENTS.md so any agent working in BH_HOME knows the layout.
  cat >"$BH_HOME/AGENTS.md" <<EOF
# BLACKHEART — agent notes

BLACKHEART_HOME = $BH_HOME (the installed toolkit; default ~/.blackheart).
Everything the toolkit needs lives here: skills/, agents/, policy/, registry/, docs/.

- Authorization policy (mandatory before any testing): policy/AUTHORIZATION_POLICY.md
- Tool registry (source of truth): registry/tool-registry.json
- CLI: $BH_BIN/blackheart  (also on PATH when the profile block is sourced)
- Skills and agents are symlinked into the OpenHands discovery dirs
  ($SKILLS_ROOT, $AGENTS_ROOT).
- Never commit target evidence to the public repository. Private evidence: research/private/.

Health: \`blackheart doctor\` and \`blackheart tools check\`.
EOF
  bh_manifest_add file "$BH_HOME/AGENTS.md"
fi

# 6. Toolchain.
if [ "$DO_TOOLS" = "1" ]; then
  bh_head "Installing + verifying toolchain"
  bash "$HERE/scripts/install-tools.sh" --all || bh_warn "toolchain install reported failures (see log)"
else
  bh_log "--no-tools: skipping toolchain"
fi

bh_head "Done"
bh_log "Run:  source ~/.bashrc   (or open a new shell)"
bh_log "Then: blackheart doctor"
bh_log "Log:  $BH_LOG_FILE"
