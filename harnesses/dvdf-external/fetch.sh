#!/usr/bin/env bash
# Vendor the external, independently-maintained target for the mission-03 EVM
# harness: Damn Vulnerable DeFi v4.1.0, and build both the vulnerable upstream
# bytecode and the differential *control* contracts.
#
# Target (public, third-party, deliberately vulnerable -- a standard educational
# suite, NOT a production protocol):
#   https://github.com/tinchoabbate/damn-vulnerable-defi  @ tag v4.1.0
#     -> commit 64fddf9f96de2782f8868898d68673acb295119c
#
# Everything vendored/built here is git-ignored and re-created by this script.
# Idempotent: re-running reuses the existing checkout. No paid service, no key,
# no network beyond the two public git remotes.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENDOR="$HERE/vendor"
DVDF="$VENDOR/dvdf"

DVDF_REPO="https://github.com/tinchoabbate/damn-vulnerable-defi.git"
DVDF_PIN="v4.1.0"

export PATH="${PATH}:/home/openhands/.foundry/bin"

if [ ! -d "$DVDF/.git" ]; then
  mkdir -p "$VENDOR"
  echo "  fetching $DVDF_REPO @ $DVDF_PIN -> $DVDF"
  git clone --quiet --recurse-submodules --branch "$DVDF_PIN" "$DVDF_REPO" "$DVDF"
  git -C "$DVDF" checkout --quiet "$DVDF_PIN"
else
  echo "  present: $DVDF"
fi
echo "  DVDF at $(git -C "$DVDF" rev-parse HEAD) ($(git -C "$DVDF" describe --tags 2>/dev/null || echo "$DVDF_PIN"))"

# lib/ submodules carry the challenge dependencies (openzeppelin, solmate, ...).
if [ ! -d "$DVDF/lib/openzeppelin-contracts/contracts" ]; then
  echo "  initialising DVDF submodules"
  git -C "$DVDF" submodule update --init --recursive --quiet
fi

echo "  building vulnerable upstream bytecode"
(cd "$DVDF" && forge build --quiet)

# The controls reuse the vendored tree's dependency remappings, but their lib/ is
# one level up; rewrite the `lib/` prefix to point into the vendor tree. Generated
# (not committed) so it can never drift from the vendored dependencies.
sed 's#=lib/#=../vendor/dvdf/lib/#g' "$DVDF/remappings.txt" > "$HERE/controls/remappings.txt"

echo "  building differential control contracts"
(cd "$HERE/controls" && forge build --quiet)

echo "dvdf-external ready: $DVDF (pin $DVDF_PIN) + controls"
