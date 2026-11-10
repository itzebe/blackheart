#!/usr/bin/env bash
# BLACKHEART portable installer.
#
# Installs the free/open-source security toolchain and wires the OpenHands
# extension, then verifies every tool. Repeatable and idempotent: re-running it
# only installs what is missing. No paid services or keys are required.
#
# Usage:  ./install/install.sh [--tools-only] [--plugin-only] [--verify-only]
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export BLACKHEART_HOME="$ROOT"

BIN_DIR="$HOME/.local/bin"
GO_DIR="$HOME/.local/go"
FOUNDRY_DIR="$HOME/.foundry"
mkdir -p "$BIN_DIR" "$ROOT/.blackheart-state/logs"
LOGFILE="$ROOT/.blackheart-state/logs/install.log"
: > "$LOGFILE"

# Pinned versions where practical.
GO_VERSION="${GO_VERSION:-1.23.4}"
ECHIDNA_VERSION="${ECHIDNA_VERSION:-2.4.0}"
ADERYN_VERSION="${ADERYN_VERSION:-0.6.8}"
TRIVY_VERSION="${TRIVY_VERSION:-0.76.2}"
SOLC_VERSION="${SOLC_VERSION:-0.8.26}"
ZAP_VERSION="${ZAP_VERSION:-2.16.0}"

log() { echo "[$(date +%H:%M:%S)] $*" | tee -a "$LOGFILE"; }
have() { command -v "$1" >/dev/null 2>&1; }

export PATH="$BIN_DIR:$GO_DIR/bin:$FOUNDRY_DIR/bin:$PATH"

DO_TOOLS=1; DO_PLUGIN=1; VERIFY_ONLY=0
for arg in "$@"; do
  case "$arg" in
    --tools-only) DO_PLUGIN=0 ;;
    --plugin-only) DO_TOOLS=0 ;;
    --verify-only) VERIFY_ONLY=1 ;;
  esac
done

# --- base packages (best effort; needs sudo) --------------------------------
install_base() {
  if ! have apt-get; then log "apt-get unavailable; skipping base packages"; return; fi
  # rizin is not packaged on Debian 13; it is left optional (see registry).
  local pkgs=(curl git jq unzip tar xz-utils ca-certificates nmap)
  if have sudo && sudo -n true 2>/dev/null; then
    log "installing base packages via apt-get: ${pkgs[*]}"
    sudo apt-get update -qq >>"$LOGFILE" 2>&1 || true
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${pkgs[@]}" >>"$LOGFILE" 2>&1 || true
  else
    log "no passwordless sudo; skipping apt packages (install manually if needed)"
  fi
}

# --- Foundry ----------------------------------------------------------------
install_foundry() {
  if have forge; then log "foundry present: $(forge --version | head -1)"; return; fi
  log "installing foundry (stable) via foundryup"
  curl -sL https://foundry.paradigm.xyz -o /tmp/foundry_install.sh 2>>"$LOGFILE"
  bash /tmp/foundry_install.sh >>"$LOGFILE" 2>&1 || true
  export PATH="$PATH:$FOUNDRY_DIR/bin"
  foundryup -i stable >>"$LOGFILE" 2>&1 || foundryup >>"$LOGFILE" 2>&1 || true
  # link into ~/.local/bin
  for b in forge cast anvil chisel; do
    [ -x "$FOUNDRY_DIR/bin/$b" ] && ln -sf "$FOUNDRY_DIR/bin/$b" "$BIN_DIR/$b"
  done
}

# --- Go toolchain -----------------------------------------------------------
install_go() {
  if have go; then log "go present: $(go version)"; return; fi
  log "installing go $GO_VERSION"
  curl -sSL -o /tmp/go.tar.gz "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz" 2>>"$LOGFILE"
  rm -rf "$GO_DIR"; mkdir -p "$(dirname "$GO_DIR")"
  tar -C "$(dirname "$GO_DIR")" -xzf /tmp/go.tar.gz >>"$LOGFILE" 2>&1 || true
  [ -x "$GO_DIR/bin/go" ] && ln -sf "$GO_DIR/bin/go" "$BIN_DIR/go"
}

go_install() {  # name module [install_as]
  local name="$1" module="$2" as="${3:-$1}"
  if have "$as"; then log "$as present"; return; fi
  log "go install $name"
  GOBIN="$BIN_DIR" go install "$module" >>"$LOGFILE" 2>&1 || log "WARN: go install $name failed"
  # Install under a distinct name when the default collides with another tool.
  [ "$as" != "$name" ] && [ -x "$BIN_DIR/$name" ] && mv "$BIN_DIR/$name" "$BIN_DIR/$as"
}

install_go_tools() {
  have go || { log "go missing; skipping go tools"; return; }
  go_install medusa   "github.com/crytic/medusa@latest"
  go_install nuclei   "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
  # httpx-pd avoids colliding with the Python httpx library binary of the same name.
  go_install httpx    "github.com/projectdiscovery/httpx/cmd/httpx@latest" "httpx-pd"
  go_install subfinder "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
  go_install katana   "github.com/projectdiscovery/katana/cmd/katana@latest"
  go_install ffuf     "github.com/ffuf/ffuf/v2@latest"
  # gitleaks: the module path moved (zricethezav -> gitleaks); use the release binary.
  install_gitleaks
}

install_gitleaks() {
  have gitleaks && { log "gitleaks present"; return; }
  log "installing gitleaks 8.30.1 (release binary)"
  local url="https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz"
  curl -sSL -o /tmp/gl.tar.gz "$url" 2>>"$LOGFILE" \
    && tar -xzf /tmp/gl.tar.gz -C /tmp gitleaks 2>>"$LOGFILE" \
    && install -m755 /tmp/gitleaks "$BIN_DIR/gitleaks" || log "WARN: gitleaks install failed"
}

# --- prebuilt release binaries ---------------------------------------------
fetch_tar() {  # url dest_dir
  local url="$1" dest="$2"
  curl -sSL -o /tmp/bh_dl.tar.gz "$url" 2>>"$LOGFILE" && mkdir -p "$dest" && \
    tar -xf /tmp/bh_dl.tar.gz -C "$dest" >>"$LOGFILE" 2>&1
}

install_echidna() {
  have echidna && { log "echidna present"; return; }
  log "installing echidna $ECHIDNA_VERSION"
  local url="https://github.com/crytic/echidna/releases/download/v${ECHIDNA_VERSION}/echidna-${ECHIDNA_VERSION}-x86_64-linux.tar.gz"
  if fetch_tar "$url" /tmp/echidna; then
    find /tmp/echidna -name echidna -type f -exec install -m755 {} "$BIN_DIR/echidna" \; 2>/dev/null || true
  fi
}

install_aderyn() {
  have aderyn && { log "aderyn present"; return; }
  log "installing aderyn $ADERYN_VERSION"
  local url="https://github.com/Cyfrin/aderyn/releases/download/aderyn-v${ADERYN_VERSION}/aderyn-x86_64-unknown-linux-gnu.tar.xz"
  if curl -sSL -o /tmp/aderyn.tar.xz "$url" 2>>"$LOGFILE"; then
    mkdir -p /tmp/aderyn && tar -xf /tmp/aderyn.tar.xz -C /tmp/aderyn >>"$LOGFILE" 2>&1 || true
    find /tmp/aderyn -name aderyn -type f -exec install -m755 {} "$BIN_DIR/aderyn" \; 2>/dev/null || true
  fi
}

install_trivy() {
  have trivy && { log "trivy present"; return; }
  log "installing trivy $TRIVY_VERSION"
  local url="https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"
  if fetch_tar "$url" /tmp/trivy; then
    find /tmp/trivy -name trivy -type f -exec install -m755 {} "$BIN_DIR/trivy" \; 2>/dev/null || true
  fi
}

install_zap() {
  have zap.sh && { log "zap present"; return; }
  [ "${BLACKHEART_INSTALL_ZAP:-1}" = "1" ] || { log "zap install disabled"; return; }
  log "installing OWASP ZAP $ZAP_VERSION (needs a JVM)"
  if ! have java; then
    have sudo && sudo -n true 2>/dev/null \
      && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq default-jre-headless >>"$LOGFILE" 2>&1 || true
  fi
  local url="https://github.com/zaproxy/zaproxy/releases/download/v${ZAP_VERSION}/ZAP_${ZAP_VERSION}_Linux.tar.gz"
  if curl -sSL -o /tmp/zap.tar.gz "$url" 2>>"$LOGFILE"; then
    mkdir -p "$HOME/.local/opt"
    tar -xzf /tmp/zap.tar.gz -C "$HOME/.local/opt" >>"$LOGFILE" 2>&1 || true
    local zdir; zdir=$(find "$HOME/.local/opt" -maxdepth 1 -name 'ZAP_*' -type d | head -1)
    [ -n "$zdir" ] && ln -sf "$zdir/zap.sh" "$BIN_DIR/zap.sh"
  fi
}

# --- python tools -----------------------------------------------------------
pip_install() {  # name pkg
  local name="$1" pkg="$2"
  have "$name" && { log "$name present"; return; }
  log "pip install $pkg"
  python3 -m pip install --user --quiet --disable-pip-version-check "$pkg" >>"$LOGFILE" 2>&1 \
    || log "WARN: pip install $pkg failed"
}

install_python_tools() {
  pip_install pipx pipx
  pip_install slither slither-analyzer
  pip_install halmos halmos
  pip_install semgrep semgrep
  pip_install myth mythril
  pip_install checkov checkov
  pip_install solc-select solc-select
  # mythril's eth dependency imports pkg_resources, removed in setuptools>=81.
  log "pinning setuptools<81 (pkg_resources for mythril)"
  python3 -m pip install --user --quiet --disable-pip-version-check "setuptools<81" >>"$LOGFILE" 2>&1 || true
  # solc binaries via solc-select
  if have solc-select; then
    log "installing solc $SOLC_VERSION via solc-select"
    solc-select install "$SOLC_VERSION" >>"$LOGFILE" 2>&1 || true
    solc-select use "$SOLC_VERSION" >>"$LOGFILE" 2>&1 || true
  fi
  # mythril's solcx looks for solc under ~/.solcx (it would otherwise try to
  # download it). Seed it from the solc-select/foundry copy so `myth analyze`
  # works fully offline.
  local solc_src="$HOME/.svm/$SOLC_VERSION/solc-$SOLC_VERSION"
  [ -x "$solc_src" ] || solc_src="$HOME/.solc-select/artifacts/solc-$SOLC_VERSION/solc-$SOLC_VERSION"
  if [ -x "$solc_src" ]; then
    mkdir -p "$HOME/.solcx"
    install -m755 "$solc_src" "$HOME/.solcx/solc-v$SOLC_VERSION" 2>/dev/null || true
    log "seeded ~/.solcx/solc-v$SOLC_VERSION for mythril"
  fi
}

# --- OpenHands extension wiring --------------------------------------------
install_plugin() {
  log "wiring the OpenHands extension"
  # Project scope: agents and skills are discovered from the workspace itself.
  mkdir -p "$ROOT/.agents/agents" "$ROOT/.agents/skills"
  cp -f "$ROOT"/agents/*.md "$ROOT/.agents/agents/" 2>/dev/null || true
  for d in "$ROOT"/skills/*/; do
    [ -f "$d/SKILL.md" ] && cp -rf "$d" "$ROOT/.agents/skills/" 2>/dev/null || true
  done
  # User scope: makes the agents/skills available in every workspace in this sandbox.
  mkdir -p "$HOME/.agents/agents" "$HOME/.openhands/skills"
  cp -f "$ROOT"/agents/*.md "$HOME/.agents/agents/" 2>/dev/null || true
  for d in "$ROOT"/skills/*/; do
    [ -f "$d/SKILL.md" ] && cp -rf "$d" "$HOME/.openhands/skills/" 2>/dev/null || true
  done
  log "  agents  -> $HOME/.agents/agents/ and $ROOT/.agents/agents/"
  log "  skills  -> $HOME/.openhands/skills/ and $ROOT/.agents/skills/"
  log "  plugin  : curl -X POST -H 'X-Session-API-Key: \$SESSION_API_KEY' \\"
  log "            -d '{\"source\":\"github:itzebe/blackheart\"}' <server>/api/plugins/install"
}

# --- verification -----------------------------------------------------------
verify() {
  log "verifying toolchain (deep)"
  python3 "$ROOT/bin/blackheart" tools check --deep | tee -a "$LOGFILE"
}

main() {
  log "BLACKHEART install -> $ROOT"
  if [ "$VERIFY_ONLY" = "0" ] && [ "$DO_TOOLS" = "1" ]; then
    install_base
    install_foundry
    install_go
    install_go_tools
    install_echidna
    install_aderyn
    install_trivy
    install_python_tools
    install_zap
  fi
  [ "$DO_PLUGIN" = "1" ] && install_plugin
  verify
  log "done. Add to PATH: export PATH=\"$BIN_DIR:$FOUNDRY_DIR/bin:$GO_DIR/bin:\$PATH\""
}

main "$@"
