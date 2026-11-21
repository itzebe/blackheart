# UMA-SUPERBOND-01 — send briefing

Everything needed to send the report, in one place. **Nothing has been sent.**

| | |
| --- | --- |
| To | `bugs@umaproject.org` |
| Subject | `Confidential report: SuperbondEscalationManager never implements getPrice() (OOv3 escalation manager) — I believe this is outside your published scope` |
| Attachments | **none** — the two test files are offered, not attached (see §5) |
| Body | §4 below, identical to [`submission_email.txt`](submission_email.txt) |
| Fill in before sending | `[NAME]`, `[CONTACT]` |
| Determination | `C_VALID_NOT_PAYABLE` → **NOT PAYABLE** |
| Status | **DRAFT — NOT SENT. Sending requires the operator's explicit approval.** |

---

## 1. The finding in one paragraph

`SuperbondEscalationManager` is UMA's OOv3 escalation manager that hands an assertion
from the DVM to itself once the bond exceeds `superbond`. It never implements
`getPrice()`. The inherited `BaseEscalationManager.getPrice()` has an empty body, so
it returns `int256 0`; OOv3 resolves an assertion `true` only when the price equals
`numericalTrue` (`1e18`), so every disputed assertion routed through this manager
resolves `false` and pays the disputer. A truthful asserter cannot win. The attacker
needs nothing but a bond.

## 2. The code, exactly

`packages/core/contracts/optimistic-oracle-v3/implementation/escalation-manager/SuperbondEscalationManager.sol`
— 1,514 bytes, `pragma solidity 0.8.16`, `AGPL-3.0-only`, unchanged at `master` on
2026-11-21. Captured verbatim in `evidence/current_source_check.txt`.

```solidity
contract SuperbondEscalationManager is BaseEscalationManager, Ownable {
    uint256 public superbond;
    address public superbondCurrency;

    constructor(address _optimisticOracleV3) BaseEscalationManager(_optimisticOracleV3) {}

    function setSuperbond(uint256 newSuperbond) public onlyOwner { superbond = newSuperbond; }
    function setSuperbondCurrency(address newSuperbondCurrency) public onlyOwner { superbondCurrency = newSuperbondCurrency; }

    function getAssertionPolicy(bytes32 assertionId) public view override returns (AssertionPolicy memory) {
        OptimisticOracleV3Interface.Assertion memory assertion = optimisticOracleV3.getAssertion(assertionId);
        bool isSuperbondCurrency = address(assertion.currency) == superbondCurrency;
        return AssertionPolicy({
            blockAssertion: false,
            arbitrateViaEscalationManager: isSuperbondCurrency ? assertion.bond > superbond : false,
            discardOracle: false,
            validateDisputers: false
        });
    }
}
```

There is no `getPrice` in this contract. The inherited one, in
`.../escalation-manager/BaseEscalationManager.sol`:

```solidity
function getPrice(
    bytes32 identifier,
    uint256 time,
    bytes memory ancillaryData
) public view virtual returns (int256) {}      // empty body: returns 0
```

## 3. The mechanism, step by step

1. An asserter calls `OptimisticOracleV3.assertTruth(claim, asserter, callback, escalationManager, liveness, currency, bond, identifier, domainId)`. `escalationManager` is a **caller-supplied parameter** (line 142); OOv3 consults no allow-list, so any manager may be named.
2. During `assertTruth`, `_getAssertionPolicy` calls the manager. With `currency == superbondCurrency` and `bond > superbond`, the policy sets `arbitrateViaEscalationManager = true` (stored at line 183).
3. A disputer calls `disputeAssertion`, posting an equal bond.
4. Anyone calls `settleAssertion`. With no DVM price to fetch, `_oracleGetPrice` routes to the escalation manager:

   ```solidity
   function _oracleGetPrice(bytes32 assertionId, bytes32 identifier, uint256 time)
       internal view returns (int256) {
       return _getOracle(assertionId).getPrice(identifier, time, _stampAssertion(assertionId));
   }
   ```

5. `getPrice` returns `0`. Settlement then does:

   ```solidity
   int256 resolvedPrice = _oracleGetPrice(assertionId, assertion.identifier, assertion.assertionTime);
   if (assertion.escalationManagerSettings.discardOracle) assertion.settlementResolution = false;
   else assertion.settlementResolution = resolvedPrice == numericalTrue;      // 0 != 1e18 -> false
   address bondRecipient = resolvedPrice == numericalTrue ? assertion.asserter : assertion.disputer;
   ```

   `numericalTrue` is `1e18`; OOv3 has no `numericalFalse`. Any value other than
   `1e18` is read as "false", and the zero return is silently one of them.

**The defect is not "a revert". It is a silent wrong answer.** A revert would be
loud and harmless. The empty body is quiet and pays the wrong party.

## 4. What to send

Copy everything between the rules into the email. It is identical to
`submission_email.txt`.

---
To:      bugs@umaproject.org
Subject: Confidential report: SuperbondEscalationManager never implements getPrice()
         (OOv3 escalation manager) — I believe this is outside your published scope

---

This report was prepared with the assistance of an AI research agent (OpenHands)
and reviewed by me before sending.

Hello UMA team,

I am reporting a defect I found in your Optimistic Oracle V3 code while researching
escalation managers. I want to be direct about scope before anything else: the
affected contract does not appear to be deployed by UMA on any network, so I do not
believe it falls inside your published bug bounty scope, and I am not asking for a
reward. I would rather you know it exists than not. If you disagree and consider it
in scope, please tell me your process and I will follow it.

1. Summary

SuperbondEscalationManager switches an assertion from DVM arbitration to
escalation-manager arbitration once its bond exceeds `superbond`, but never
implements getPrice(). The inherited implementation has an empty body and returns
int256 0. OptimisticOracleV3 treats any price other than numericalTrue (1e18) as
"assertion false", so every disputed assertion routed through this manager resolves
against the asserter and pays the disputer. The asserter cannot win, whatever the
truth of the claim.

2. Affected code

  packages/core/contracts/optimistic-oracle-v3/implementation/escalation-manager/
    SuperbondEscalationManager.sol   (1,514 bytes, solc 0.8.16, AGPL-3.0-only)
  .../escalation-manager/BaseEscalationManager.sol
    getPrice(bytes32,uint256,bytes) public view virtual returns (int256) {}   // empty

Verified on UMAprotocol/protocol at commit
00e962161d9c123de16e3c86c0500a530eaa319b (2026-11-14), and still present at
master when I re-checked on 2026-11-21.

3. Mechanism

  a. An asserter asserts with escalationManager = this contract and a bond above
     `superbond`, so getAssertionPolicy() returns arbitrateViaEscalationManager =
     true.
  b. A disputer disputes, posting an equal bond.
  c. settleAssertion() calls _oracleGetPrice(), which routes to the escalation
     manager because arbitrateViaEscalationManager is true.
  d. getPrice() returns 0. 0 != 1e18, so settlementResolution = false and
     bondRecipient = disputer.

  int256 resolvedPrice = _oracleGetPrice(...);
  assertion.settlementResolution = resolvedPrice == numericalTrue;      // false
  address bondRecipient = resolvedPrice == numericalTrue ? asserter : disputer;

4. Impact

Anyone can dispute a superbond assertion and take the asserter's bond, with no
risk: the outcome does not depend on the claim being true. Measured in a Foundry test
against the pinned source, with the bond set to OOv3's minimum for the currency
(2,000,000,000 base units): asserter -2,000,000,000, disputer +1,000,000,000 net
(after its own bond is returned), UMA Store +1,000,000,000 as the oracle fee. The
attacker needs no privilege, no ownership and no special timing — only the ability
to post a bond, which is returned.

5. Reproduction

The tests are two self-contained Foundry files, which I can send on request. Run
against the pinned source, they assert with a superbond manager, dispute, settle, and
log the three balance deltas above. A guarded control runs the same flow on the DVM
path (superbond not exceeded) and shows the asserter winning, which isolates the
missing override as the cause.

  git clone https://github.com/UMAprotocol/protocol && cd protocol
  git checkout 00e962161d9c123de16e3c86c0500a530eaa319b
  # add the two test files, then:
  forge test --match-contract SuperbondEscalation -vv

6. Suggested fix

Implement getPrice() so that an arbitration outcome is never silently 0 — either
return the arbitrated price, or revert when no outcome has been recorded for the
assertion. Either way an unimplemented arbitration path must not resolve an
assertion false.

7. Novelty

Not covered by the January 2023 OpenZeppelin audit of the Optimistic Asserter
family: each of that report's findings maps to a different fix. I found no public
issue, PR, commit or advisory describing it. Nothing about this has been published.

8. Disclosure

I have not disclosed this to anyone, have not published it, and will not, unless we
agree otherwise. I have made no mainnet transaction and have not touched any live
deployment or user funds. If you would like the harness, a patch, or a different
format, say so. If you consider the contract out of scope, tell me and I will record
it as informational and close it.

Regards,
[NAME]
[CONTACT]
---

## 5. Sending instructions

1. **Attach nothing.** The body offers the tests; wait to be asked. If UMA asks,
   send exactly two files: `evidence/SuperbondEscalationAttacks.t.sol` and
   `evidence/SuperbondControl.t.sol`, plus one line saying they are dropped into
   `packages/core/test/uma/` with `Mocks.sol` alongside, and run with
   `forge test --match-contract SuperbondEscalation -vv`.
2. **Send plain text.** No HTML, no trackers, no read receipts.
3. **Do not add a severity.** The body deliberately carries none. UMA's policy
   reserves severity and payout ("the OWASP risk rating model based on Impact and
   Likelihood" is their stated model, applied by them).
4. **Do not mention a reward, a bounty amount, or a score.** The scope position is
   stated first for exactly this reason.
5. **Keep the AI-assistance line.** It is accurate and it protects you.
6. **Record the sent message** (date, time, exact body, Message-ID) in
   `evidence/` and add it to `SHA256SUMS.txt`.
7. If you prefer to skip the email entirely: that is a defensible choice. The
   determination is NOT PAYABLE, nothing is owed to anyone, and the defect is
   documented in this archive either way. Say so and this closes as-is.

## 6. When UMA answers

| Reply | What it means | What to do |
| --- | --- | --- |
| "In scope — submit it" | Q4 is satisfied: UMA itself notes the asset as applicable | Record the reply verbatim; re-gate with it as Q4 evidence → `B_POTENTIALLY_PAYABLE`. Not `PAYABLE` until the deployment and impact there are demonstrated. |
| "Out of scope" | The determination is confirmed by the program | Record it; close as `C_VALID_NOT_PAYABLE` with the confirmation attached. |
| "Known / already fixed" | A duplicate, or a fix in flight | Record the reference; the finding stays documented, the disposition stays NOT PAYABLE. |
| Silence | Nothing | Nothing changes. Silence is not eligibility. |

## 7. Why it is not payable (the short version)

UMA's policy scopes "any and all of UMA's **production** smart contracts", then
enumerates: "All UMA, Oval, or Across smart contracts that are **deployed to
mainnet** or are **otherwise noted as being applicable**", and excludes "**Any
files, modules or libraries other than the ones mentioned above**".

* The contract is in none of UMA's 12 network manifests.
* It is in no verified contract on Ethereum mainnet under that name, and the
  GitHub-wide census found only forks, vendored copies and audit datasets.
* UMA's docs never name it; they tell integrators to deploy their own escalation
  manager.
* So it is not "deployed" and not "noted as applicable", and the catch-all removes it.

The third-party clause — "Vulnerabilities in contracts built on top of the protocol
by third-party developers" — is **not** the ground, because its wording is ambiguous
for UMA-authored code that a third party merely deploys. The decision does not need
it. Full analysis with verbatim quotes:
[`ELIGIBILITY_REASSESSMENT.md`](ELIGIBILITY_REASSESSMENT.md).

## 8. Evidence index

| File | What it proves |
| --- | --- |
| `FINDING.md` | the finding, triager-ready |
| `REPRODUCTION.md` | toolchain, pins, exact commands |
| `evidence/superbond_attack_run.txt` | Foundry 1.10.0 run: bond `2000000000`, asserter delta `2000000000`, disputer profit `1000000000` |
| `evidence/superbond_control_run.txt` | differential: upstream → asserter `-2e9`; with `getPrice` implemented → asserter `+1e9` |
| `evidence/SuperbondEscalationAttacks.t.sol` | the PoC |
| `evidence/SuperbondControl.t.sol` | the guarded twin (`FixedSuperbondEscalationManager`, one method added) |
| `evidence/current_source_check.txt` | master source today: still no `getPrice` |
| `evidence/source_excerpts.txt`, `upstream_test_excerpt.txt` | the exact code, with line numbers |
| `evidence/deployment_check.txt` | no deploy script or manifest entry |
| `evidence/network_manifest_check.txt` | 12 manifests, 0 matches |
| `evidence/onchain_census_check.txt` | Blockscout + GitHub census: no deployment anywhere |
| `evidence/docs_applicability_check.txt` | docs never name it; integrators deploy their own |
| `evidence/novelty_check.txt` | not in the Jan-2023 audit; no public issue/PR |
| `evidence/policy_currency_check.txt` | policy re-fetched, byte-identical, SHA-256 `726e52e4…b233880` |
| `SHA256SUMS.txt` | hash of every file above |

## 9. Limitations, stated plainly

* An **unverified** deployment would not appear in a name search. It would also not
  be UMA's: UMA verifies what it deploys, and its address books are the record.
* "UMA deploys no escalation manager" rests on UMA's published manifests and deploy
  scripts — the strongest available public evidence, not on reading every
  integrator's chain state.
* The PoC runs against a mock `Finder`/`Store`/`DVM`, as UMA's own Foundry suite
  does. The OOv3 settlement logic exercised is the real one; the DVM is not.
* This document does not claim UMA acted in bad faith, and does not ask for a
  discretionary payment.
