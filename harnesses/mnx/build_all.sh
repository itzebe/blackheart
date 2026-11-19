#!/usr/bin/env bash
# Builds every profile the MNX verify script compares against, then runs it.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE/src"
export PATH="$PATH:$HOME/.foundry/bin"
forge build
FOUNDRY_PROFILE=forwarder forge build contracts/MinimalForwarder.sol
FOUNDRY_PROFILE=deployed-2026-08-06 forge build
FOUNDRY_PROFILE=deployed-2026-07-18 forge build
python3 scripts/verify-mainnet.py
