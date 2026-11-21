# Attack-surface ingestion

Root: `/tmp/ctf-exchange/src`

Scanned 38 file(s), 47 contract(s), 102 function(s); 7 candidate lead(s).

> These are leads, not findings. Each entry is a source line that matches a known weakness shape. None is a vulnerability until an attacker sequence reproduces a real impact under the mission's scope.

## Leads

| severity | rule | category | location | function |
|---|---|---|---|---|
| low | `self-balance-pricing` | `accounting-manipulation` | `/tmp/ctf-exchange/src/exchange/mixins/AssetOperations.sol:18` | `AssetOperations._getBalance` |
| low | `unbounded-loop-over-param` | `denial-of-service` | `/tmp/ctf-exchange/src/exchange/mixins/Trading.sol:43` | `Trading.cancelOrders` |
| low | `unbounded-loop-over-param` | `denial-of-service` | `/tmp/ctf-exchange/src/exchange/mixins/Trading.sol:115` | `Trading._fillOrders` |
| low | `unbounded-loop-over-param` | `denial-of-service` | `/tmp/ctf-exchange/src/exchange/mixins/Trading.sol:175` | `Trading._fillMakerOrders` |
| info | `timestamp-comparison` | `ordering-timing` | `/tmp/ctf-exchange/src/common/ERC20.sol:110` | `ERC20.permit` |
| info | `timestamp-comparison` | `ordering-timing` | `/tmp/ctf-exchange/src/exchange/mixins/Trading.sol:65` | `Trading._validateOrder` |
| info | `mint-without-transfer` | `unbacked-debt` | `/tmp/ctf-exchange/src/exchange/mixins/Trading.sol:293` | `Trading._executeMatchCall` |

## Detail

### `self-balance-pricing` - AssetOperations._getBalance

- Category: `accounting-manipulation` (severity hint: low)
- Location: `/tmp/ctf-exchange/src/exchange/mixins/AssetOperations.sol:18`
- Why it fired: Pricing off the contract's own token balance invites donation/inflation attacks.
- Evidence: `20(getCollateral()).balanceOf(address(this)); return IERC1155(getCtf()).balanceOf(`
- Attacker question: Can I donate tokens to skew this balance and change the price?

### `unbounded-loop-over-param` - Trading.cancelOrders

- Category: `denial-of-service` (severity hint: low)
- Location: `/tmp/ctf-exchange/src/exchange/mixins/Trading.sol:43`
- Why it fired: A loop over a caller-supplied array can exceed the block gas limit.
- Evidence: `t256 i = 0; for (; i < length;) { _cancelOrder(orders[ i]);`
- Attacker question: Can I pass a large enough array to make this function unexecutable?

### `unbounded-loop-over-param` - Trading._fillOrders

- Category: `denial-of-service` (severity hint: low)
- Location: `/tmp/ctf-exchange/src/exchange/mixins/Trading.sol:115`
- Why it fired: A loop over a caller-supplied array can exceed the block gas limit.
- Evidence: `t256 i = 0; for (; i < length;) { _fillOrder(orders[i], fillAmounts[i]`
- Attacker question: Can I pass a large enough array to make this function unexecutable?

### `unbounded-loop-over-param` - Trading._fillMakerOrders

- Category: `denial-of-service` (severity hint: low)
- Location: `/tmp/ctf-exchange/src/exchange/mixins/Trading.sol:175`
- Why it fired: A loop over a caller-supplied array can exceed the block gas limit.
- Evidence: `t256 i = 0; for (; i < length;) { _fillMakerOrder(takerOrder, makerOrd`
- Attacker question: Can I pass a large enough array to make this function unexecutable?

### `timestamp-comparison` - ERC20.permit

- Category: `ordering-timing` (severity hint: info)
- Location: `/tmp/ctf-exchange/src/common/ERC20.sol:110`
- Why it fired: A block.timestamp comparison is miner-influenceable within a small window.
- Evidence: `require(deadline >= block.timestamp, " ");`
- Attacker question: Can I shift the outcome by a few seconds of timestamp control?

### `timestamp-comparison` - Trading._validateOrder

- Category: `ordering-timing` (severity hint: info)
- Location: `/tmp/ctf-exchange/src/exchange/mixins/Trading.sol:65`
- Why it fired: A block.timestamp comparison is miner-influenceable within a small window.
- Evidence: `order.expiration < block.timestamp) revert OrderExpired();`
- Attacker question: Can I shift the outcome by a few seconds of timestamp control?

### `mint-without-transfer` - Trading._executeMatchCall

- Category: `unbacked-debt` (severity hint: info)
- Location: `/tmp/ctf-exchange/src/exchange/mixins/Trading.sol:293`
- Why it fired: A mint in a path with no visible collateral intake; verify the backing.
- Evidence: `return _mint(getConditionId(takerAssetId), takingAmount); } i`
- Attacker question: Can I mint more than I paid in, or mint against someone else's collateral?

