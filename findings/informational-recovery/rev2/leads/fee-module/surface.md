# Attack-surface ingestion

Root: `/tmp/fee-module/src`

Scanned 12 file(s), 15 contract(s), 21 function(s); 2 candidate lead(s).

> These are leads, not findings. Each entry is a source line that matches a known weakness shape. None is a vulnerability until an attacker sequence reproduces a real impact under the mission's scope.

## Leads

| severity | rule | category | location | function |
|---|---|---|---|---|
| low | `unbounded-loop-over-param` | `denial-of-service` | `/tmp/fee-module/src/Collector.sol:20` | `Collector.withdrawFees` |
| low | `unbounded-loop-over-param` | `denial-of-service` | `/tmp/fee-module/src/FeeModule.sol:88` | `FeeModule._refundMakerFees` |

## Detail

### `unbounded-loop-over-param` - Collector.withdrawFees

- Category: `denial-of-service` (severity hint: low)
- Location: `/tmp/fee-module/src/Collector.sol:20`
- Why it fired: A loop over a caller-supplied array can exceed the block gas limit.
- Evidence: `for (uint256 i = 0; i < opts.length; ++i) { WithdrawOpts memory opt =`
- Attacker question: Can I pass a large enough array to make this function unexecutable?

### `unbounded-loop-over-param` - FeeModule._refundMakerFees

- Category: `denial-of-service` (severity hint: low)
- Location: `/tmp/fee-module/src/FeeModule.sol:88`
- Why it fired: A loop over a caller-supplied array can exceed the block gas limit.
- Evidence: `for (uint256 i = 0; i < orders.length; ++i) { Order memory order = or`
- Attacker question: Can I pass a large enough array to make this function unexecutable?

