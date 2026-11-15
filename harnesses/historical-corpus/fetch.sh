#!/usr/bin/env bash
# Fetch the build dependency for the historical-corpus harness. forge-std is not
# committed (see the repository .gitignore); this script is idempotent.
set -euo pipefail
cd "$(dirname "$0")"
if [ ! -d lib/forge-std ]; then
  forge install foundry-rs/forge-std
fi
echo "forge-std present at lib/forge-std"
