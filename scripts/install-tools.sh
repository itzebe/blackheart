#!/usr/bin/env bash
# BLACKHEART toolchain installer. Idempotent. Detects OS/arch, downloads prebuilt
# binaries or pip/apt installs, and functionally verifies each tool.
#
# Usage: install-tools.sh [--all] [--core] [--only a,b,c] [--skip x,y] [--no-apt]
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
. "$HERE/lib.sh"

DO_ALL=0; DO_ONLY=""; DO_SKIP=""; ALLOW_APT=1
while [ $# -gt 0 ]; do
  case "$1" in
    --all)     DO_ALL=1 ;;
    --core)    DO_ALL=0 ;;
    --only)    DO_ONLY="$2"; shift ;;
    --skip)    DO_SKIP="$2"; shift ;;
    --no-apt)  ALLOW_APT=0 ;;
    -h|--help) sed -n '2,6p' "$0"; exit 0 ;;
    *) bh_warn "unknown arg: $1" ;;
  esac
  shift
done

bh_need jq python3 || exit 1
mkdir -p "$BH_HOME" "$BH_BIN" "$BH_LOGS" "$BH_STATE" "$BH_REGISTRY_DIR" "$BH_HOME/src"
bh_open_log install
mkdir -p "$BH_REGISTRY_DIR"
cp -f "$HERE/../registry/tool-registry.json" "$BH_REGISTRY_DIR/tool-registry.json" 2>/dev/null || true
bh_manifest_reset

export PATH="$BH_BIN:$PATH"

bh_want() { # name required -> 0 if should install
  local name="$1" req="$2"
  case ",$DO_ONLY," in *",$name,"*) return 0 ;; esac
  case ",$DO_SKIP," in *",$name,"*) return 1 ;; esac
  if [ -n "$DO_ONLY" ]; then return 1; fi
  [ "$req" = "true" ] && return 0
  [ "$DO_ALL" = "1" ] && return 0
  return 1
}

# --- venv for pip-installed tools ------------------------------------------------
ensure_venv() {
  if [ ! -x "$BH_VENV/bin/python" ]; then
    bh_log "creating python venv at $BH_VENV"
    python3 -m venv "$BH_VENV" >>"$BH_LOG_FILE" 2>&1 || { bh_err "venv creation failed"; return 1; }
  fi
  "$BH_VENV/bin/python" -m pip install --quiet --upgrade pip >>"$BH_LOG_FILE" 2>&1 || true
  # Mythril's eth-* deps still import pkg_resources, removed from setuptools >= 81.
  "$BH_VENV/bin/pip" install --quiet "setuptools<81" >>"$BH_LOG_FILE" 2>&1 || true
  # Share the crytic toolchain on PATH: echidna/medusa/wake shell out to these.
  bh_venv_symlink crytic-compile || true
  bh_venv_symlink solc || true
  bh_venv_symlink solc-select || true
}
bh_venv_symlink() { # binname
  local b="$1"
  [ -x "$BH_VENV/bin/$b" ] || return 1
  ln -sf "$BH_VENV/bin/$b" "$BH_BIN/$b"
  bh_manifest_add symlink "$BH_BIN/$b"
}

# --- installers ------------------------------------------------------------------
install_pip() { # name package
  local name="$1" pkg="$2"
  ensure_venv || return 1
  bh_log "pip install $pkg"
  if ! "$BH_VENV/bin/pip" install --quiet "$pkg" >>"$BH_LOG_FILE" 2>&1; then
    bh_err "pip install $pkg failed (see log)"; return 1
  fi
  bh_venv_symlink "$name" || { bh_err "$name entrypoint not found after pip install"; return 1; }
  bh_venv_symlink crytic-compile || true
  bh_ok "$name installed via pip"
}

install_apt() { # name package
  local name="$1" pkg="$2"
  if [ "$ALLOW_APT" != "1" ]; then bh_warn "$name: apt disabled"; return 1; fi
  if ! bh_have apt-get; then bh_warn "$name: apt-get unavailable"; return 1; fi
  bh_log "apt-get install $pkg"
  if ! bh_sudo apt-get update -qq >>"$BH_LOG_FILE" 2>&1; then bh_warn "$name: apt-get update failed"; fi
  if ! bh_sudo apt-get install -y -qq "$pkg" >>"$BH_LOG_FILE" 2>&1; then
    bh_err "$name: apt-get install $pkg failed"; return 1
  fi
  bh_manifest_add apt "$pkg"
  bh_ok "$name installed via apt"
}

# github_release_url <repo> <pin|latest> <asset-regex> -> prints asset browser_download_url
github_release_url() {
  local repo="$1" pin="$2" re="$3" url
  local api
  if [ "$pin" = "latest" ] || [ -z "$pin" ]; then
    api="https://api.github.com/repos/$repo/releases/latest"
  else
    api="https://api.github.com/repos/$repo/releases/tags/$pin"
  fi
  local hdr=(-H "Accept: application/vnd.github+json")
  [ -n "${GITHUB_TOKEN:-}" ] && hdr+=(-H "Authorization: Bearer $GITHUB_TOKEN")
  url="$(curl -fsSL "${hdr[@]}" "$api" 2>/dev/null | jq -r --arg re "$re" '.assets[]? | select(.name|test($re)) | .browser_download_url' | head -n1)"
  echo "$url"
}

install_github_release() { # name repo assetregex
  local name="$1" repo="$2" asset="$3"
  local pin; pin="$(bh_registry_field "$name" pin)"
  [ -z "$pin" ] && pin="latest"
  local url; url="$(github_release_url "$repo" "$pin" "^${asset//./\\.}$")"
  if [ -z "$url" ]; then
    bh_warn "$name: asset '$asset' not found for $pin in $repo; trying linux_amd64 pattern"
    url="$(github_release_url "$repo" "$pin" "linux.*(amd64|x86_64|x64)")"
  fi
  [ -z "$url" ] && { bh_err "$name: no release asset for $bh_os/$bh_arch"; return 1; }
  local tmp; tmp="$(mktemp -d "$BH_HOME/src/$name.XXXX")"
  local file="$tmp/$(basename "$url")"
  bh_log "download $url"
  if ! bh_download "$url" "$file"; then bh_err "$name: download failed"; return 1; fi
  case "$file" in
    *.tar.*|*.tgz|*.zip) bh_extract "$file" "$tmp/x" || { bh_err "$name: extract failed"; return 1; } ;;
    *) mkdir -p "$tmp/x"; cp "$file" "$tmp/x/$name" ;;
  esac
  if bh_install_binary_from_dir "$tmp/x" "$name"; then
    bh_manifest_add bin "$BH_BIN/$name"
    bh_ok "$name installed from release $pin"
  else
    bh_err "$name: binary '$name' not found in archive"; return 1
  fi
  rm -rf "$tmp"
}

install_foundry() {
  local pin; pin="$(bh_registry_field forge pin)"; [ -z "$pin" ] && pin="v1.9.0"
  local asset="foundry_${pin}_linux_amd64.tar.gz"
  local url; url="$(github_release_url "foundry-rs/foundry" "$pin" "^foundry_${pin}_linux_amd64\\.tar\\.gz$")"
  [ -z "$url" ] && { bh_err "forge: foundry release asset not found"; return 1; }
  local tmp; tmp="$(mktemp -d "$BH_HOME/src/foundry.XXXX")"
  bh_log "download $url"
  bh_download "$url" "$tmp/f.tar.gz" || { bh_err "forge: download failed"; return 1; }
  bh_extract "$tmp/f.tar.gz" "$tmp/x" || { bh_err "forge: extract failed"; return 1; }
  local b ok=0
  for b in forge cast anvil chisel; do
    if bh_install_binary_from_dir "$tmp/x" "$b"; then bh_manifest_add bin "$BH_BIN/$b"; ok=1; fi
  done
  rm -rf "$tmp"
  [ "$ok" = "1" ] && bh_ok "foundry installed from $pin" || { bh_err "forge: binaries not found"; return 1; }
}

# --- driver ----------------------------------------------------------------------
install_one() { # name install_via required
  local name="$1" via="$2"
  if bh_have "$name"; then bh_log "$name already present, refreshing install anyway"; fi
  case "$via" in
    pip)             install_pip "$name" "$(bh_registry_field "$name" package)" ;;
    apt)             install_apt "$name" "$(bh_registry_field "$name" package)" ;;
    github-release)  install_github_release "$name" "$(bh_registry_field "$name" repo)" "$(bh_registry_field "$name" asset)" ;;
    foundry-release) install_foundry ;;
    *)               bh_warn "$name: unknown install_via '$via'"; return 1 ;;
  esac
}

bh_head "BLACKHEART toolchain install ($bh_os/$bh_arch)"
RESULTS="$BH_STATE/tool-results.tsv"; : >"$RESULTS"
# Deduplicate foundry trio: install once when any of forge/cast/anvil is wanted.
foundry_done=0
while IFS=$'\t' read -r name category required via pin vcmd; do
  [ -z "$name" ] && continue
  if [ "$via" = "foundry-release" ]; then
    if [ "$foundry_done" = "0" ]; then
      if bh_want forge "$required"; then
        install_one forge foundry-release; rc=$?
        printf 'forge\t%s\n' "$rc" >>"$RESULTS"
      fi
      foundry_done=1
    fi
    continue
  fi
  bh_want "$name" "$required" || { bh_log "skip $name"; continue; }
  install_one "$name" "$via"; rc=$?
  printf '%s\t%s\n' "$name" "$rc" >>"$RESULTS"
done < <(bh_registry_rows)

bh_head "Installed tool versions"
{ printf 'tool\tversion\n'
  while IFS=$'\t' read -r name category required via pin vcmd; do
    [ -z "$name" ] && continue
    v="$(bh_tool_version "$vcmd")"
    [ -z "$v" ] && v="MISSING"
    printf '%s\t%s\n' "$name" "$v"
  done < <(bh_registry_rows)
} >"$BH_STATE/tool-versions.tsv"
column -t -s $'\t' "$BH_STATE/tool-versions.tsv" 2>/dev/null || cat "$BH_STATE/tool-versions.tsv"

bh_ok "toolchain install complete. Run 'blackheart tools check' to verify."
