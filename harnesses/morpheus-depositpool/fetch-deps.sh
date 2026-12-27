#!/bin/sh
# forge-std is gitignored in this repository; fetch it for this harness only.
set -e
cd "$(dirname "$0")"
forge install foundry-rs/forge-std --no-git
