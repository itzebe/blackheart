#!/usr/bin/env bash
# Vendor the Mission 13 external target for the EVM harness: Resupply Finance
# (resupplyfi/resupply), and build it.
#
# Target (public, third-party, live production protocol -- an Ethereum CDP
# stablecoin system with savings vaults). Everything vendored/built here is
# git-ignored and re-created by this script. Idempotent: re-running reuses the
# existing checkout and re-enforces the pin. No paid service, no key, no network
# beyond the public git remote and npm.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENDOR="$HERE/vendor"
TARGET="$VENDOR/resupply"

REPO="https://github.com/resupplyfi/resupply.git"
PIN="${RESUPPLY_COMMIT:-bd47cb72a1eee6a5e1927f2636fb92acf7dfde3a}"

export PATH="${PATH}:/home/openhands/.foundry/bin"

if [ ! -d "$TARGET/.git" ]; then
  mkdir -p "$VENDOR"
  echo "  fetching $REPO -> $TARGET"
  git clone --quiet "$REPO" "$TARGET"
else
  echo "  present: $TARGET"
fi

# Enforce the pin unconditionally, not only on first clone: a checkout left on
# another branch must not silently change the code under test.
cd "$TARGET"
git fetch --all --tags --quiet
git checkout --quiet "$PIN"
git submodule update --init --recursive --quiet

echo "  installing JS deps"
npm install --no-audit --no-fund --silent

echo "  building"
forge build --quiet

echo "resupply ready: $TARGET (pin $PIN)"
