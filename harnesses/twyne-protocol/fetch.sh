#!/usr/bin/env bash
# Vendor the real, in-scope Twyne protocol source and its pinned dependencies so
# adversarial and sequence-fuzz tests run against the actual audited contracts
# on a local mainnet fork.
#
# Target (public, in-scope under the Twyne Immunefi program):
#   https://github.com/0xTwyne/twyne-contracts-v1
#   pinned commit  beb4bf15a70b1a8abcf7e17e8a08f556ee5f84ab (tag 1.0.7)
#
# Everything vendored here is git-ignored and re-created by this script.
# Idempotent: re-running reuses an existing checkout. No paid service, no key.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENDOR="$HERE/vendor"

TWYNE_REPO="https://github.com/0xTwyne/twyne-contracts-v1.git"
TWYNE_PIN="beb4bf15a70b1a8abcf7e17e8a08f556ee5f84ab"

if [ -d "$VENDOR/twyne/.git" ]; then
  echo "[twyne-protocol] reusing existing checkout at $VENDOR/twyne"
else
  echo "[twyne-protocol] cloning $TWYNE_REPO @ $TWYNE_PIN (with submodules)"
  git clone --quiet "$TWYNE_REPO" "$VENDOR/twyne"
  git -C "$VENDOR/twyne" checkout --quiet "$TWYNE_PIN"
  git -C "$VENDOR/twyne" submodule update --init --recursive --quiet
fi

echo "[twyne-protocol] fetch: done -> $VENDOR/twyne"
