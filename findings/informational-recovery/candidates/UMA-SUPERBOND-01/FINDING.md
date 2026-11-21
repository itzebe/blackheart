# UMA-SUPERBOND-01 — `SuperbondEscalationManager` never implements `getPrice()`, so every superbond assertion resolves `false` and the disputer takes the honest asserter's bond

| Field | Value |
| --- | --- |
| Target | `UMAprotocol/protocol` — `packages/core/contracts/optimistic-oracle-v3/implementation/escalation-manager/SuperbondEscalationManager.sol` |
| Revision reproduced | `00e962161d9c123de16e3c86c0500a530eaa319b` (2026-11-14) |
| Revision still affected | upstream `master` `f87253ab1c81a0627d5c5fac120633979167a384` (2026-11-21) — file byte-identical |
| Component | Optimistic Oracle V3 escalation-manager module |
| Class (this mission) | **C — informational observation with demonstrable security relevance** |
| Severity if it were reachable | Low–Medium (unprivileged, deterministic confiscation of an honest asserter's bond) |
| Program | UMA (docs.uma.xyz, `bugs@umaproject.org`, Low $250 / Medium $3,000 / High $10,000 / Critical up to $1M) |
| Eligible as deployed? | **No.** No UMA deployment of any escalation manager exists (see §6) |
| Status | Reproduced in this mission on the real pinned source, with a differential control |

---

## 1. The security property that is broken

`SuperbondEscalationManager` is the reference implementation of UMA's documented
"superbond" feature: an assertion whose bond exceeds a configured `superbond`
(in the configured `superbondCurrency`) is supposed to be **arbitrated by the
escalation manager instead of the DVM**. Its own header comment states the
intent:

> "If the bond is greater than the superbond, it is arbitrated automatically
> through the EscalationManager; otherwise, it is arbitrated through the DVM."

For that to work, the manager must answer the arbitration question. In the OOv3
interface the answer is `getPrice(identifier, time, ancillaryData)`. The
contract implements `getAssertionPolicy` (which flips
`arbitrateViaEscalationManager` to `true`) but **does not implement `getPrice`**.

## 2. Root cause — a missing override

`SuperbondEscalationManager` overrides only `getAssertionPolicy`. It inherits
`getPrice` from `BaseEscalationManager`, whose body is empty:

```solidity
// BaseEscalationManager.sol
function getPrice(
    bytes32 identifier,
    uint256 time,
    bytes memory ancillaryData
) public view virtual returns (int256) {}
```

An empty function body returns the zero value, so `getPrice` always returns
`int256 0`.

`OptimisticOracleV3.settleAssertion` then routes the disputed assertion to the
manager (because `arbitrateViaEscalationManager == true`) and reads that zero:

```solidity
// OptimisticOracleV3.sol — settleAssertion, dispute branch
int256 resolvedPrice = _oracleGetPrice(assertionId, assertion.identifier, assertion.assertionTime);
...
assertion.settlementResolution = resolvedPrice == numericalTrue;          // numericalTrue == 1e18
address bondRecipient = resolvedPrice == numericalTrue ? assertion.asserter : assertion.disputer;
```

`0 != 1e18`, so `settlementResolution` is `false` **unconditionally** and the
bond is paid to the **disputer**, regardless of whether the claim is true.

The author demonstrably knew the requirement: the two sibling managers in the
same directory do implement it —

* `OwnerSelectOracleEscalationManager.getPrice` — `require(arbitrationResolutions[requestId].valueSet, "Arbitration resolution not set")`, then `1e18` or `0`.
* `FullPolicyEscalationManager.getPrice` — same pattern.

`SuperbondEscalationManager` is the one manager in the family that omits it.

## 3. What an attacker can do

An ordinary unprivileged actor:

1. Watches a `SuperbondEscalationManager`-using integration for an assertion
   whose `bond > superbond` in `superbondCurrency`.
2. Calls `disputeAssertion(assertionId, disputer)` — permitted, because this
   manager sets `validateDisputers: false`, so anyone may dispute.
3. Calls (or lets anyone call) `settleAssertion(assertionId)`.

The resolution is guaranteed `false`. The disputer receives
`2·bond − oracleFee` out of an escrow of `2·bond` (its own bond plus the
asserter's). With the mainnet `burnedBondPercentage` of 50 %, the oracle fee is
`bond/2`, so:

| Party | Before | After | Net |
| --- | --- | --- | --- |
| Honest asserter | posts `bond` | gets nothing | **−bond** |
| Disputer | posts `bond` | receives `2·bond − bond/2 = 1.5·bond` | **+0.5·bond** |
| Store (UMA) | — | receives `bond/2` | **+bond/2** |

The disputer's profit is risk-free and does not depend on the truth of the
claim, on timing, or on any market condition. It depends only on the assertion
exceeding the superbond. The attacker needs the bond as working capital; it is
returned in the same settlement.

Two consequences follow:

* **Confiscation.** The honest asserter's bond is taken by whoever disputes
  first. Because the resolution is deterministic, an attacker can restrict
  itself to claims it can verify as true (e.g. an obvious factual assertion) and
  be certain of profit.
* **Inverted semantics / broken liveness.** No superbond assertion can ever
  resolve `true`. The integration's OOv3 callback
  (`assertionResolvedCallback(assertionId, assertedTruthfully)`) is invoked with
  `assertedTruthfully = false`, so any downstream action keyed on the assertion
  is taken on a false premise — the exact opposite of the contract's stated
  purpose.

## 4. Reproduction (executed, this mission)

Real pinned UMA source, Foundry 1.10.0, no mocks of the defect itself (the
OOv3 under test is the real `OptimisticOracleV3`; only the Finder/Store/oracle
dependencies are the harness's minimal mocks, exactly as UMA's own test suite
does).

```
forge test --match-contract SuperbondEscalationAttacks -vv
  [PASS] test_superbondArbitrationHasNoPriceImplementation()
  bond: 2000000000
  asserter delta: 2000000000        <- honest asserter loses the whole bond
  disputer profit: 1000000000       <- risk-free profit = bond/2

forge test --match-contract SuperbondControl -vv
  [PASS] test_upstream_resolvesTruthfulSuperbondAssertionFalse()
  upstream asserter delta: -2000000000
  upstream disputer delta: 1000000000
  [PASS] test_control_resolvesTruthfulSuperbondAssertionTrue()
  control asserter delta: 1000000000
  control disputer delta: -2000000000
```

The control (`FixedSuperbondEscalationManager`, byte-identical to the upstream
contract plus an owner-set `getPrice`) resolves the **same** truthful assertion
`true` and reverses the money flow. That is the differential proof that the
missing override — and nothing else in the harness — is the cause.

Full instructions: [`REPRODUCTION.md`](REPRODUCTION.md). Raw output:
`evidence/superbond_attack_run.txt`, `evidence/superbond_control_run.txt`.

## 5. Why UMA's own test suite does not catch it

`packages/core/test/foundry/optimistic-oracle-v3/escalation-manager/SuperbondEscalationManager.t.sol`
tests only `getAssertionPolicy` (bond below/above superbond, currency mismatch)
and the two `onlyOwner` setters. It never asserts an assertion, disputes it, and
settles it. The gap is therefore untested by UMA — see
`evidence/upstream_test_excerpt.txt`.

## 6. Deployment and eligibility (the honest part)

* No UMA deploy script, network manifest, or non-test source instantiates any
  escalation manager (`evidence/deployment_check.txt`). No `EscalationManager`
  key exists in `packages/core/networks/*.json`.
* Therefore no deployed UMA contract exhibits this behaviour today, and an
  attacker cannot reach it on mainnet through UMA's own deployments. The victim
  would be a **third party that deploys this contract**, which UMA's policy
  explicitly excludes: "Vulnerabilities in contracts built on top of the
  protocol by third-party developers".
* The only eligibility argument is the scope clause "…or are otherwise noted as
  being applicable": the contract is a deployable implementation shipped in
  UMA's core package, and escalation managers are a documented UMA product
  feature. That argument is plausible but weak, and a triager is likely to
  reject on "not deployed".
* It is **not** excluded as an audit item: OpenZeppelin's *Optimistic Asserter*
  audit (2023-01-30) covered the escalation managers — its Low finding L-01 is
  specifically about `FullPolicyEscalationManager.setArbitrationResolution` —
  and none of the 5 Low / 15 Note findings concerns this missing override
  (`evidence/novelty_check.txt`).
* No public issue or PR reports it; the file has not been modified since the
  February-2023 rename (`evidence/novelty_check.txt`).

## 7. Recommended fix

Implement `getPrice` the way the two sibling managers do:

```solidity
mapping(bytes32 => ArbitrationResolution) arbitrationResolutions; // {bool valueSet; int256 price;}

function setArbitrationResolution(
    bytes32 identifier, uint256 time, bytes memory ancillaryData, bool resolution
) public onlyOwner { ... }

function getPrice(bytes32 identifier, uint256 time, bytes memory ancillaryData)
    public view override returns (int256)
{
    bytes32 requestId = keccak256(abi.encode(identifier, time, ancillaryData));
    require(arbitrationResolutions[requestId].valueSet, "Arbitration resolution not set");
    return arbitrationResolutions[requestId].price;
}
```

Failing closed is the minimum acceptable change: reverting in `getPrice` would
turn silent confiscation into a blocked settlement, which is strictly better but
still leaves the feature unusable. Implementing the override is the correct fix.

## 8. What would make this a payable finding

Either of the following, and nothing less:

1. A live, in-scope UMA/Oval deployment that uses a `SuperbondEscalationManager`
   (or a subclass that does not add `getPrice`) — not found.
2. UMA adding the contract to a network manifest / deploy script, which would
   bring it inside "deployed to mainnet".

Until then this is a latent defect in shipped code, reported here as class **C**.
