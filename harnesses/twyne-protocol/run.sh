#!/usr/bin/env bash
# Run the BLACKHEART Twyne-protocol adversarial + sequence-fuzz tests against
# the real, in-scope source on a local mainnet fork.
#
# Everything runs in-process: no transaction is broadcast, no production state
# is written, and no paid RPC key is used (keyless public endpoint by default).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$HERE/vendor/twyne"
TESTDIR="$SRC/test/twyne/mainnet/aave"

if [ ! -d "$SRC" ]; then
  echo "source not vendored; run ./fetch.sh first" >&2
  exit 1
fi

# Drop the BLACKHEART tests into the protocol's own mainnet test tree so they
# inherit its real-fork test base (real CollateralVaultFactory, real Aave V3).
cp "$HERE/test/BlackheartCVTrustBoundary.t.sol" "$TESTDIR/"
cp "$HERE/test/BlackheartSequenceFuzz.t.sol" "$TESTDIR/"
cp "$HERE/test/BlackheartVaultManagerExploit.t.sol" "$TESTDIR/"
cp "$HERE/test/BlackheartLifecycleHandler.sol" "$TESTDIR/"
cp "$HERE/test/BlackheartLifecycleInvariant.t.sol" "$TESTDIR/"

export FOUNDRY_PROFILE=mainnet
export ETH_RPC_URL="${BLACKHEART_ETH_RPC:-https://ethereum-rpc.publicnode.com}"
export DIFFERENTIAL_FUZZ="${DIFFERENTIAL_FUZZ:-0}"

cd "$SRC"
echo "[twyne-protocol] running adversarial CV trust-boundary tests"
forge test --match-path "test/twyne/mainnet/aave/BlackheartCVTrustBoundary.t.sol" -vv

echo "[twyne-protocol] running sequence-fuzz solvency search (${FUZZ_RUNS:-300} runs)"
forge test --match-path "test/twyne/mainnet/aave/BlackheartSequenceFuzz.t.sol" --fuzz-runs "${FUZZ_RUNS:-300}"

echo "[twyne-protocol] running VaultManager economic-exploit hunt (${FUZZ_RUNS:-300} runs)"
forge test --match-path "test/twyne/mainnet/aave/BlackheartVaultManagerExploit.t.sol" --fuzz-runs "${FUZZ_RUNS:-300}" -vv

echo "[twyne-protocol] running stateful lifecycle invariants"
FOUNDRY_INVARIANT_RUNS="${INVARIANT_RUNS:-25}" FOUNDRY_INVARIANT_DEPTH="${INVARIANT_DEPTH:-25}" \
  forge test --match-path "test/twyne/mainnet/aave/BlackheartLifecycleInvariant.t.sol"

# Mission 03: cross-vault value extraction. These use the Euler integration on the
# shared intermediate-vault credit pool, so they live in the euler test tree.
EULERDIR="$SRC/test/twyne/mainnet/euler"
cp "$HERE/test/BlackheartTwoBorrowerBase.t.sol" "$EULERDIR/"
cp "$HERE/test/BlackheartTwoBorrowerHandler.sol" "$EULERDIR/"
cp "$HERE/test/BlackheartTwoBorrowerInvariant.t.sol" "$EULERDIR/"
cp "$HERE/test/BlackheartCrossVaultTest.t.sol" "$EULERDIR/"
cp "$HERE/test/BlackheartCrossVaultExtLiq.t.sol" "$EULERDIR/"
cp "$HERE/test/BlackheartCashManipTest.t.sol" "$EULERDIR/"

echo "[twyne-protocol] running cross-borrower isolation tests"
forge test --match-path "test/twyne/mainnet/euler/BlackheartCrossVaultTest.t.sol" -vv

echo "[twyne-protocol] running cross-borrower external-liquidation / socialization test"
forge test --match-path "test/twyne/mainnet/euler/BlackheartCrossVaultExtLiq.t.sol" -vv

echo "[twyne-protocol] running shared-cash manipulation tests"
forge test --match-path "test/twyne/mainnet/euler/BlackheartCashManipTest.t.sol" -vv

echo "[twyne-protocol] running two-borrower cross-account invariants"
FOUNDRY_INVARIANT_RUNS="${INVARIANT_RUNS:-25}" FOUNDRY_INVARIANT_DEPTH="${INVARIANT_DEPTH:-25}" \
  forge test --match-path "test/twyne/mainnet/euler/BlackheartTwoBorrowerInvariant.t.sol"
