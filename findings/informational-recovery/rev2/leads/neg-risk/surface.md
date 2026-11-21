# Attack-surface ingestion

Root: `/tmp/neg-risk/src`

Scanned 26 file(s), 34 contract(s), 65 function(s); 4 candidate lead(s).

> These are leads, not findings. Each entry is a source line that matches a known weakness shape. None is a vulnerability until an attacker sequence reproduces a real impact under the mission's scope.

## Leads

| severity | rule | category | location | function |
|---|---|---|---|---|
| low | `self-balance-pricing` | `accounting-manipulation` | `/tmp/neg-risk/src/NegRiskAdapter.sol:218` | `NegRiskAdapter.redeemPositions` |
| info | `timestamp-comparison` | `ordering-timing` | `/tmp/neg-risk/src/NegRiskOperator.sol:180` | `NegRiskOperator.resolveQuestion` |
| info | `timestamp-comparison` | `ordering-timing` | `/tmp/neg-risk/src/NegRiskOperator.sol:218` | `NegRiskOperator.emergencyResolveQuestion` |
| info | `mint-without-transfer` | `unbacked-debt` | `/tmp/neg-risk/src/WrappedCollateral.sol:84` | `WrappedCollateral.mint` |

## Detail

### `self-balance-pricing` - NegRiskAdapter.redeemPositions

- Category: `accounting-manipulation` (severity hint: low)
- Location: `/tmp/neg-risk/src/NegRiskAdapter.sol:218`
- Why it fired: Pricing off the contract's own token balance invites donation/inflation attacks.
- Evidence: `nt256 payout = wcol.balanceOf(address(this)); if (payout > 0) { wcol.u`
- Attacker question: Can I donate tokens to skew this balance and change the price?

### `timestamp-comparison` - NegRiskOperator.resolveQuestion

- Category: `ordering-timing` (severity hint: info)
- Location: `/tmp/neg-risk/src/NegRiskOperator.sol:180`
- Why it fired: A block.timestamp comparison is miner-influenceable within a small window.
- Evidence: `able(); if (block.timestamp < reportedAt_ + DELAY_PERIOD) { revert Del`
- Attacker question: Can I shift the outcome by a few seconds of timestamp control?

### `timestamp-comparison` - NegRiskOperator.emergencyResolveQuestion

- Category: `ordering-timing` (severity hint: info)
- Location: `/tmp/neg-risk/src/NegRiskOperator.sol:218`
- Why it fired: A block.timestamp comparison is miner-influenceable within a small window.
- Evidence: `gged(); if (block.timestamp < flaggedAt_ + DELAY_PERIOD) { revert Dela`
- Attacker question: Can I shift the outcome by a few seconds of timestamp control?

### `mint-without-transfer` - WrappedCollateral.mint

- Category: `unbacked-debt` (severity hint: info)
- Location: `/tmp/neg-risk/src/WrappedCollateral.sol:84`
- Why it fired: A mint in a path with no visible collateral intake; verify the backing.
- Evidence: `_mint(msg.sender, _amount);`
- Attacker question: Can I mint more than I paid in, or mint against someone else's collateral?

