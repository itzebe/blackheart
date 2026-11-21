# Attack-surface ingestion

Root: `/tmp/m2/master_src`

Scanned 6 file(s), 6 contract(s), 46 function(s); 2 candidate lead(s).

> These are leads, not findings. Each entry is a source line that matches a known weakness shape. None is a vulnerability until an attacker sequence reproduces a real impact under the mission's scope.

## Leads

| severity | rule | category | location | function |
|---|---|---|---|---|
| low | `self-balance-pricing` | `accounting-manipulation` | `/tmp/m2/master_src/src/reporters/OOReporter.sol:626` | `OOReporter._prepareReward` |
| info | `timestamp-comparison` | `ordering-timing` | `/tmp/m2/master_src/src/reporters/OOReporter.sol:571` | `OOReporter._shouldAttemptAutomaticRerequest` |

## Detail

### `self-balance-pricing` - OOReporter._prepareReward

- Category: `accounting-manipulation` (severity hint: low)
- Location: `/tmp/m2/master_src/src/reporters/OOReporter.sol:626`
- Why it fired: Pricing off the contract's own token balance invites donation/inflation attacks.
- Evidence: `balance = currency.balanceOf(address(this)); if (balance < amount) revert Insuffi`
- Attacker question: Can I donate tokens to skew this balance and change the price?

### `timestamp-comparison` - OOReporter._shouldAttemptAutomaticRerequest

- Category: `ordering-timing` (severity hint: info)
- Location: `/tmp/m2/master_src/src/reporters/OOReporter.sol:571`
- Why it fired: A block.timestamp comparison is miner-influenceable within a small window.
- Evidence: `lse; return block.timestamp > request.requestTimestamp;`
- Attacker question: Can I shift the outcome by a few seconds of timestamp control?

