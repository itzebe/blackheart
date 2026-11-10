#!/usr/bin/env bash
# BLACKHEART portable installer.
#
# Installs the security toolchain, verifies each tool actually executes, and wires the
# BLACKHEART skills and specialist agents into an OpenHands project (or user) config.
#
# Usage:
#   ./install.sh                 # tools + project skills/agents (.agents/, .openhands/)
#   ./install.sh --tools-only    # install and verify the toolchain only
#   ./install.sh --project DIR   # install skills/agents into DIR (default: repo root)
#   ./install.sh --user          # install skills/agents into ~/.agents and ~/.openhands
#   ./install.sh --no-tools      # wire skills/agents only; skip tool installation
#   ./install.sh --verify        # verify the toolchain and print the report; install nothing
#
# Everything installed here is free and open source. No paid account or API key is used.

set -u
set -o pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODE="full"
PROJECT_DIR="$REPO_DIR"
TOOLS_ONLY=0
NO_TOOLS=0
VERIFY_ONLY=0

while [ $# -gt 0 ]; do
    case "$1" in
        --tools-only) TOOLS_ONLY=1 ;;
        --no-tools) NO_TOOLS=1 ;;
        --verify) VERIFY_ONLY=1 ;;
        --project) shift; PROJECT_DIR="${1:-$REPO_DIR}" ;;
        --user) MODE="user" ;;
        -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
    shift
done

log()  { printf '\033[1;34m[blackheart]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[blackheart]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[blackheart]\033[0m %s\n' "$*" >&2; exit 1; }

need_cmd() { command -v "$1" >/dev/null 2>&1; }

install_foundry() {
    if need_cmd forge && need_cmd cast && need_cmd anvil; then
        log "foundry already present"
        return 0
    fi
    log "installing foundry (official installer)"
    curl -sL https://foundry.paradigm.xyz -o /tmp/blackheart-foundry-install.sh \
        && bash /tmp/blackheart-foundry-install.sh \
        && "$HOME/.foundry/bin/foundryup"
}

install_pip_tools() {
    local py="$1"
    log "installing slither, semgrep, solc-select via pip --user"
    "$py" -m pip install --quiet --user --upgrade slither-analyzer semgrep solc-select \
        || warn "pip install reported an error; continuing to verification"
}

install_echidna() {
    if need_cmd echidna; then log "echidna already present"; return 0; fi
    local version="2.4.0" url dest
    url="https://github.com/crytic/echidna/releases/download/v${version}/echidna-${version}-x86_64-linux.tar.gz"
    dest="$HOME/.local/opt/echidna"
    log "installing echidna v${version}"
    mkdir -p "$dest" "$HOME/.local/bin" || return 0
    if curl -sL --max-time 240 "$url" -o /tmp/echidna.tar.gz; then
        tar xzf /tmp/echidna.tar.gz -C "$dest" \
            && cp "$dest/echidna" "$HOME/.local/bin/echidna" \
            && chmod +x "$HOME/.local/bin/echidna" \
            || warn "echidna extraction failed"
    else
        warn "echidna download failed (no network or release moved)"
    fi
}

install_solc() {
    if ! need_cmd solc-select; then return 0; fi
    log "installing solc 0.8.26"
    solc-select install 0.8.26 >/dev/null 2>&1 || true
    solc-select use 0.8.26 >/dev/null 2>&1 || true
}

# Fetch a single binary from a GitHub release tarball/zip into ~/.local/bin.
# $1 name, $2 url, $3 member name inside the archive, $4 archive type (tar.gz|tar.xz|zip)
install_release_binary() {
    local name="$1" url="$2" member="$3" kind="${4:-tar.gz}"
    if need_cmd "$name"; then log "$name already present"; return 0; fi
    local tmp="/tmp/blackheart-$name"
    log "installing $name from release"
    mkdir -p "$HOME/.local/bin" "$tmp" || return 0
    if ! curl -sL --max-time 240 "$url" -o "$tmp/archive"; then
        warn "$name download failed; skipping"
        return 0
    fi
    case "$kind" in
        tar.gz) tar xzf "$tmp/archive" -C "$tmp" ;;
        tar.xz) tar xJf "$tmp/archive" -C "$tmp" ;;
        zip)    python3 -c "import zipfile,sys; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])" "$tmp/archive" "$tmp" ;;
    esac
    local found; found="$(find "$tmp" -name "$member" -type f | head -1)"
    if [ -n "$found" ]; then
        cp "$found" "$HOME/.local/bin/$name" && chmod +x "$HOME/.local/bin/$name" \
            || warn "$name install failed"
    else
        warn "$name: '$member' not found in archive"
    fi
}

install_recon_tools() {
    install_release_binary nuclei \
        "https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_linux_amd64.zip" \
        nuclei zip
    install_release_binary httpx \
        "https://github.com/projectdiscovery/httpx/releases/download/v1.12.0/httpx_1.12.0_linux_amd64.zip" \
        httpx zip
    install_release_binary subfinder \
        "https://github.com/projectdiscovery/subfinder/releases/download/v2.17.0/subfinder_2.17.0_linux_amd64.zip" \
        subfinder zip
    install_release_binary katana \
        "https://github.com/projectdiscovery/katana/releases/download/v1.8.0/katana_1.8.0_linux_amd64.zip" \
        katana zip
    install_release_binary medusa \
        "https://github.com/crytic/medusa/releases/download/v1.5.1/medusa-linux-x64.tar.gz" \
        medusa tar.gz
    install_release_binary aderyn \
        "https://github.com/Cyfrin/aderyn/releases/download/aderyn-v0.6.8/aderyn-x86_64-unknown-linux-gnu.tar.xz" \
        aderyn tar.xz
}

install_more_pip_tools() {
    local py="$1"
    log "installing halmos and mythril via pip --user"
    "$py" -m pip install --quiet --user halmos || warn "halmos install reported an error"
    "$py" -m pip install --quiet --user mythril || warn "mythril install reported an error"
    # mythril's eth dependency imports pkg_resources, removed in setuptools>=81.
    "$py" -m pip install --quiet --user 'setuptools<81' || true
}

install_nmap() {
    if need_cmd nmap; then log "nmap already present"; return 0; fi
    if need_cmd apt-get; then
        log "installing nmap via apt-get"
        sudo apt-get update -qq >/dev/null 2>&1 || true
        sudo apt-get install -y -qq nmap >/dev/null 2>&1 || warn "nmap install failed"
    else
        warn "nmap not installed and apt-get unavailable"
    fi
}

install_zap() {
    if need_cmd zap.sh; then log "zap.sh already present"; return 0; fi
    if ! need_cmd java; then
        if need_cmd apt-get; then
            log "installing a headless JRE for ZAP"
            sudo apt-get install -y -qq default-jre-headless >/dev/null 2>&1 \
                || warn "JRE install failed; ZAP will not run"
        else
            warn "no JRE and no apt-get; skipping ZAP"
            return 0
        fi
    fi
    local ver="2.17.0"
    local dir="$HOME/.local/opt/ZAP_${ver}"
    if [ ! -x "$dir/zap.sh" ]; then
        log "downloading OWASP ZAP ${ver}"
        mkdir -p "$HOME/.local/opt"
        curl -sL "https://github.com/zaproxy/zaproxy/releases/download/v${ver}/ZAP_${ver}_Linux.tar.gz" \
            | tar xz -C "$HOME/.local/opt" || { warn "ZAP download failed"; return 0; }
    fi
    mkdir -p "$HOME/.local/bin"
    ln -sf "$dir/zap.sh" "$HOME/.local/bin/zap.sh"
    log "linked zap.sh into ~/.local/bin"
}

install_tools() {
    local py="${BLACKHEART_PYTHON:-python3}"
    need_cmd "$py" || die "python3 is required"
    install_foundry
    install_pip_tools "$py"
    install_more_pip_tools "$py"
    install_echidna
    install_recon_tools
    install_nmap
    install_zap
    export PATH="$HOME/.local/bin:$HOME/.foundry/bin:$PATH"
    install_solc
    log "tool installation finished"
}

verify_tools() {
    local py="${BLACKHEART_PYTHON:-python3}"
    export PATH="$HOME/.local/bin:$HOME/.foundry/bin:$PATH"
    log "verifying the toolchain (functional checks, not just presence)"
    ( cd "$REPO_DIR" && PYTHONPATH="$REPO_DIR" "$py" -m blackheart.cli tools \
        --out "$REPO_DIR/research/public/toolchain/verified-tools.json" )
}

bootstrap_harness() {
    if [ -x "$REPO_DIR/scripts/bootstrap-foundry.sh" ]; then
        log "bootstrapping the Foundry harness dependency"
        "$REPO_DIR/scripts/bootstrap-foundry.sh" || warn "harness bootstrap failed"
    fi
}

wire_skills() {
    local base="$1"
    log "wiring skills into $base"
    mkdir -p "$base/.agents/skills" "$base/.openhands/skills"
    for skill_dir in "$REPO_DIR"/skills/*/; do
        [ -d "$skill_dir" ] || continue
        local name; name="$(basename "$skill_dir")"
        rm -rf "$base/.agents/skills/$name" "$base/.openhands/skills/$name"
        cp -R "$skill_dir" "$base/.agents/skills/$name"
        cp -R "$skill_dir" "$base/.openhands/skills/$name"
    done
}

wire_agents() {
    local base="$1"
    log "wiring specialist agents into $base"
    mkdir -p "$base/.agents/agents" "$base/.openhands/agents"
    for agent in "$REPO_DIR"/agents/*.md; do
        [ -f "$agent" ] || continue
        cp "$agent" "$base/.agents/agents/"
        cp "$agent" "$base/.openhands/agents/"
    done
}

if [ "$VERIFY_ONLY" = "1" ]; then
    verify_tools
    exit $?
fi

[ "$NO_TOOLS" = "1" ] || install_tools
bootstrap_harness
verify_tools

if [ "$TOOLS_ONLY" = "1" ]; then
    log "tools-only: skipping skills/agents wiring"
    exit 0
fi

if [ "$MODE" = "user" ]; then
    wire_skills "$HOME"
    wire_agents "$HOME"
else
    wire_skills "$PROJECT_DIR"
    wire_agents "$PROJECT_DIR"
fi

log "done. add \$HOME/.local/bin and \$HOME/.foundry/bin to PATH if they are not already."
