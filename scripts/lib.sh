#!/usr/bin/env bash
# BLACKHEART shared library. Sourced by install.sh, uninstall.sh, update.sh and bin/blackheart.
# Portable: no fixed home path, no sandbox/conversation dependence.

# --- locations (all overridable, nothing hard-coded to a machine) -----------------
BH_HOME="${BLACKHEART_HOME:-$HOME/.blackheart}"
BH_BIN="$BH_HOME/bin"
BH_VENV="$BH_HOME/venv"
BH_LOGS="$BH_HOME/logs"
BH_STATE="$BH_HOME/state"
BH_REGISTRY_DIR="$BH_HOME/registry"
# Repo root, when lib.sh is sourced from a checkout (scripts/lib.sh).
BH_REPO="${BH_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." 2>/dev/null && pwd)}"

# --- colours (disabled when not a tty) -------------------------------------------
if [ -t 1 ]; then
  C_RESET=$'\033[0m'; C_DIM=$'\033[2m'; C_RED=$'\033[31m'
  C_GREEN=$'\033[32m'; C_YELLOW=$'\033[33m'; C_CYAN=$'\033[36m'; C_BOLD=$'\033[1m'
else
  C_RESET=; C_DIM=; C_RED=; C_GREEN=; C_YELLOW=; C_CYAN=; C_BOLD=
fi

bh_log()  { printf '%s\n' "${C_DIM}[blackheart]${C_RESET} $*"; }
bh_ok()   { printf '%s\n' "${C_GREEN}[ ok ]${C_RESET} $*"; }
bh_warn() { printf '%s\n' "${C_YELLOW}[warn]${C_RESET} $*" >&2; }
bh_err()  { printf '%s\n' "${C_RED}[fail]${C_RESET} $*" >&2; }
bh_head() { printf '\n%s\n' "${C_BOLD}${C_CYAN}$*${C_RESET}"; }

# --- logging to a file -----------------------------------------------------------
BH_LOG_FILE=""
bh_open_log() {
  mkdir -p "$BH_LOGS"
  BH_LOG_FILE="$BH_LOGS/$1-$(date -u +%Y%m%dT%H%M%SZ).log"
  : >"$BH_LOG_FILE"
  bh_log "logging to $BH_LOG_FILE"
}
bh_tolog() { [ -n "$BH_LOG_FILE" ] && printf '%s\n' "$*" >>"$BH_LOG_FILE"; }

# --- environment detection -------------------------------------------------------
bh_detect_os() {
  case "$(uname -s)" in
    Linux)  echo linux ;;
    Darwin) echo darwin ;;
    *)      echo unknown ;;
  esac
}
bh_detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo amd64 ;;
    aarch64|arm64) echo arm64 ;;
    armv7l) echo armv7 ;;
    *) echo "$(uname -m)" ;;
  esac
}
bh_os="$(bh_detect_os)"
bh_arch="$(bh_detect_arch)"

# --- capability probes -----------------------------------------------------------
bh_have() { command -v "$1" >/dev/null 2>&1; }
bh_need() {
  for c in "$@"; do
    if ! bh_have "$c"; then bh_err "missing required command: $c"; return 1; fi
  done
}
bh_sudo() {
  if [ "$(id -u)" -eq 0 ]; then "$@"; return $?; fi
  if bh_have sudo && sudo -n true 2>/dev/null; then sudo "$@"; return $?; fi
  return 127
}

# --- registry --------------------------------------------------------------------
# Resolve the registry file: prefer the installed copy, fall back to the repo.
bh_registry_file() {
  if [ -f "$BH_REGISTRY_DIR/tool-registry.json" ]; then
    echo "$BH_REGISTRY_DIR/tool-registry.json"
  elif [ -n "${BH_REPO:-}" ] && [ -f "$BH_REPO/registry/tool-registry.json" ]; then
    echo "$BH_REPO/registry/tool-registry.json"
  else
    echo ""
  fi
}
# bh_registry_rows -> TSV: name<TAB>category<TAB>required<TAB>install_via<TAB>pin<TAB>version_cmd
bh_registry_rows() {
  local f; f="$(bh_registry_file)"
  [ -n "$f" ] || { bh_err "tool registry not found"; return 1; }
  jq -r '.tools[] | [.name, .category, (.required|tostring), .install_via, (.pin // ""), .version_cmd] | @tsv' "$f"
}
bh_registry_field() { # name field
  local f; f="$(bh_registry_file)"
  jq -r --arg n "$1" --arg k "$2" '.tools[] | select(.name==$n) | .[$k] // empty' "$f"
}

# --- tool status -----------------------------------------------------------------
# bh_tool_version <version_cmd> -> a version-looking line, or empty
bh_tool_version() {
  local cmd="$1" out
  out="$(timeout 30 bash -c "$cmd" 2>&1 | tr -d '\r' | sed 's/\x1b\[[0-9;]*m//g')"
  # Prefer the first line that carries a number and is not a warning/banner/traceback.
  printf '%s\n' "$out" | grep -viE 'warning|deprecat|traceback|error:|requires a minimum' | grep -m1 -E '[0-9]' \
    || printf '%s\n' "$out" | grep -m1 -v '^[[:space:]]*$'
}
bh_tool_present() { bh_have "$1"; }

# --- downloads -------------------------------------------------------------------
bh_download() { # url dest
  local url="$1" dest="$2"
  if bh_have curl; then
    curl -fsSL --retry 3 --connect-timeout 20 -o "$dest" "$url"
  elif bh_have wget; then
    wget -q -O "$dest" "$url"
  else
    bh_err "need curl or wget to download"; return 1
  fi
}
bh_extract() { # archive destdir
  local a="$1" d="$2"
  mkdir -p "$d"
  case "$a" in
    *.tar.gz|*.tgz) tar -xzf "$a" -C "$d" ;;
    *.tar.xz)       tar -xJf "$a" -C "$d" ;;
    *.tar.bz2)      tar -xjf "$a" -C "$d" ;;
    *.tar)          tar -xf  "$a" -C "$d" ;;
    *.zip)
      if bh_have unzip; then unzip -o -q "$a" -d "$d"
      else python3 -c "import sys,zipfile;zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])" "$a" "$d"; fi ;;
    *) bh_err "unknown archive type: $a"; return 1 ;;
  esac
}
bh_install_binary_from_dir() { # srcdir binname -> installs first match into BH_BIN
  local src="$1" name="$2" found
  found="$(find "$src" -type f -name "$name" -perm -u+x 2>/dev/null | head -n1)"
  [ -z "$found" ] && found="$(find "$src" -type f -name "$name" 2>/dev/null | head -n1)"
  [ -z "$found" ] && return 1
  install -m 0755 "$found" "$BH_BIN/$name"
}

# --- managed-file manifest (for safe uninstall) ----------------------------------
BH_MANIFEST="$BH_STATE/manifest.tsv"
bh_manifest_reset() { mkdir -p "$BH_STATE"; : >"$BH_MANIFEST"; }
bh_manifest_add()  { printf '%s\t%s\n' "$1" "$2" >>"$BH_MANIFEST"; }  # kind path
# bh_manifest_has <kind> -> true if an entry of that kind exists (e.g. a tool was installed).
bh_manifest_has() { [ -f "$BH_MANIFEST" ] && grep -q "^$1"$'\t' "$BH_MANIFEST"; }
