# SEVERITY_AND_REWARD_ANALYSIS.md

Revisits only what could change **reward eligibility**: the policy's impact gate, the payout table,
and whether aggregate/repetition or liveness makes either finding material. Technical behaviour was
independently reproduced in Mission 01 and is not re-derived here.

---

## 1. The policy's impact gate (verbatim)

> **Scope:** Issues which can lead to substantial loss of money, critical bugs like a broken
> liveliness condition or irreversible loss of funds.
> **Submission requirements:** … No loss-of-funds, no response. Reports that do not demonstrate
> actual loss of funds or broken liveliness will not be responded to.

So a report must demonstrate **actual loss of funds** or **broken liveness**, at a level the program
would call **substantial** for a payout. Two independent questions: (a) does the impact clear the
gate at all; (b) how would the payout table classify it.

Payout table (current policy): rows = likelihood (Almost Certain / Possible / Unlikely), columns =
severity (Low / Medium / High). Ceiling $250,000.

## 2. Finding A — severity

**Reproduced impact (Mission 01, re-checked):**
- Flat `liquidateIncentive` = 25e18 in the **collateral underlying** (≈25 crvUSD), paid to the
  liquidator on every liquidation, including **bad-debt (zero-fee)** liquidations where the incentive
  should be zero.
- Magnitude per event ≈ 25 crvUSD out of the Insurance Pool. The Mission 01 correction (underlying,
  not shares) is confirmed: `convertToShares(25e18)` ≈ 2.27e22 shares ≈ 25 crvUSD.
- **No attacker profit vector:** the incentive goes to whoever calls `liquidate`; it is not
  exfiltratable beyond the per-liquidation payout, and the liquidator must actually liquidate.

**Does it clear the gate?**
- *Actual loss of funds:* yes, but **small per event** (~25 crvUSD). The policy says "substantial".
- *Aggregate/repetition:* could accumulate across many bad-debt liquidations, but Mission 01
  demonstrated only the **per-event** loss; no evidence establishes a realistic **aggregate** figure
  (it depends on how often bad-debt liquidations occur, which is not demonstrated). Per the
  directive, hypothetical extrapolation must not be presented as demonstrated aggregate impact.
- *Broken liveness:* no.

**Classification if it were novel:** Low severity (small, bounded, no privilege escalation, no theft)
with "Possible/Almost Certain" likelihood on liquidations that occur — i.e. a Low-Severity cell
($1,000–$10,000). It is not a High-Severity finding. This is an *independent* reason it is a weak
claim, separate from novelty.

## 3. Finding B — severity

**Reproduced impact (Mission 01, re-checked):**
- On the **pinned** code, the keeper quote uses `IERC4626(pair.collateral()).maxRedeem(pair)`. For
  Convex-staked collateral the pair's own `maxRedeem` is `0`, so **all 15 crvUSD pairs** are skipped
  and the keeper's crvUSD redemption route is effectively dead.
- On the **deployed** code (verified, `DEPLOYED_CODE_VERIFICATION.md`), the operator handles staked
  pairs — so the live protocol does not exhibit the defect.

**Does it clear the gate?**
- *Broken liveness:* the keeper route is impaired on the pinned snapshot. This is the closest either
  finding comes to a qualifying impact. However:
  - the **deployed** protocol already fixes it, so there is no live liveness break to demonstrate;
  - while the reUSD guard is on (`reUSD ≥ 0.985`), direct redemption remains available and a
    manual/off-chain redemption path exists; the impairment is a **degradation of automation**, not a
    halt of redemptions.
- *Actual loss of funds:* not demonstrated — no funds are lost; at most redemptions are routed
  manually.
- *Alternate path reduces severity:* the directive warns not to call an issue harmless merely because
  a workaround exists. Correct — the workaround **changes the impact** (from "redemptions impossible"
  to "redemptions not automated"), it does not erase it. But it does mean the demonstrated impact is
  liveness-degradation with an available workaround, not a broken-liveness halt.

**Classification if it were novel:** Low-to-Medium severity liveness issue with a workaround, on a
path the team already fixed. Not High.

## 4. The gate that matters most here: the findings are not live on the deployed protocol

Both PoCs run against the **pinned** commit `bd47cb72` (2026-09-15). The **deployed** contracts
already contain both fixes (A since 2026-10-29; B since 2026-08-16). A bounty report must demonstrate
actual loss of funds or broken liveness **in the protocol the team operates**. Against the deployed
protocol, neither finding demonstrates either — because both are already fixed. This is a second,
independent reason the claims fail the impact gate, on top of the first-reporter/knowledge exclusion.

## 5. Payout-eligibility summary

| Finding | Clears "substantial loss / broken liveness"? | Live on deployed protocol? | Novel? | Payout |
|---|---|---|---|---|
| A | Small, bounded loss (~25 crvUSD/event); no demonstrated aggregate; not substantial | No (fixed 2026-10-29) | No (fix authored 2026-10-16) | **No** |
| B | Liveness degradation with workaround; no fund loss | No (fixed 2026-08-16) | No (fix authored 2026-08-16) | **No** |

Neither finding is rescued by the severity analysis; if anything, the severity analysis gives an
**independent** basis for non-payment.
