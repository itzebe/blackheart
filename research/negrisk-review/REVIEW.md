# NegRisk stack review (2026-11-21)

Targets (all source read, none yielded a payable bug):

| repo | commit | contracts |
|---|---|---|
| `Polymarket/neg-risk-ctf-adapter` | `f78b35b` | NegRiskAdapter, NegRiskOperator, Vault, WrappedCollateral, NegRiskFeeModule |
| `Polymarket/exchange-fee-module` | `1a3c31c` | FeeModule, CalculatorHelper |
| `Polymarket/ctf-exchange` | `ed5c770` | Trading, CalculatorHelper, AssetOperations |

Deployed: Neg Risk Adapter `0xd91e80cf2e7be2e162c6513ced06f1dd0da35296` (Polygon).

## Access control

| entry point | guard | note |
|---|---|---|
| `NegRiskAdapter.reportOutcome` | none on the wrapper; `_reportOutcome` requires `msg.sender == data.oracle()` | the oracle is the market's operator, not the caller |
| `NegRiskOperator.reportPayouts` | `onlyOracle` | the UMA OO adapter; validates `payout0 + payout1 == 1` |
| `NegRiskOperator.resolveQuestion` | permissionless | but requires `reportedAt > 0`, so it only relays an oracle result |
| `NegRiskOperator.emergencyResolveQuestion` | `onlyAdmin` | admin-key trust, out of scope |
| `NegRiskAdapter.prepareMarket` | none | `oracle = msg.sender` and `marketId = keccak(oracle, feeBips, metadata)`, so a caller can only create markets it oracles |
| `NegRiskAdapter.prepareQuestion` / `_prepareQuestion` | `oracle == msg.sender` | only the market oracle can add questions |
| `FeeModule.matchOrders` / `withdrawFees` | `onlyAdmin` | operator only |

## Accounting

* `convertPositions` mints `yesPositionCount * amount` WCOL, splits each YES question, burns all
  NO tokens, and releases `(noPositionCount - 1) * amountOut` collateral. The identity is correct:
  in a market where at most one question resolves YES, the converted NO set is worth exactly
  `(n-1) * amount` plus the complementary YES tokens.
* The adapter's WCOL balance returns to zero in `splitPosition`, `mergePositions`, `redeemPositions`
  and `convertPositions`, so `redeemPositions`' unwrap of the entire balance cannot sweep another
  user's funds.
* `FeeModule.calculateRefund` returns `exchangeFee - operatorFee` only when positive, and the
  exchange charged exactly `exchangeFee` to the module, so a refund can never exceed what the
  module received.
* Exchange matching conserves: the taker's final `refund` is its own unspent deposit, because the
  maker's deposit is consumed by the mint. Verified for COMPLEMENTARY, MINT and MERGE.

## Known issues already documented

`audit/Polymarket Multi-Outcome Markets Audit.pdf` ships with the repo. The mechanisms reviewed
above are the audited ones.

## Conclusion

No payable bug. The remaining trust assumptions are the operator/admin keys (out of scope under
every program reviewed) and the UMA oracle (already covered by C-3 and M2).
