# UMA-SUPERBOND-01 — bounty eligibility reassessment

**Date:** 2026-11-21
**Target:** UMA Protocol — `SuperbondEscalationManager` (Optimistic Oracle V3 module)
**Purpose:** decide, against UMA's *current official* bounty policy alone, whether this
finding qualifies for an actual bounty payment.
**Determination:** **NOT PAYABLE**

The technical finding is unchanged and is preserved: the reproduction, the
differential control, the pinned upstream source, the bond accounting and the
novelty investigation all stand. The historical **Class C** assessment in
[`CANDIDATE_REGISTER.md`](../../CANDIDATE_REGISTER.md) is retained, not rewritten.
This document is an addition to the record.

Nothing here depends on a score. The historical research score of 65 is
prioritisation metadata; a score of 80 or 95 would produce the same determination,
and a score of 20 would not change it either. The gate never reads it.

---

## 1. The policy this is decided against

**Source:** `https://docs.uma.xyz/resources/audit-and-bug-bounty-programs`
(Markdown mirror `…-programs.md`)
**Retrieved:** 2026-11-21, and byte-identical to the capture of 2026-11-18.
**SHA-256:** `726e52e408e221aabad710bd14fb49cb7a495384abd19b393daaf66b0d233880`
(8 549 bytes; `diff` empty — see `evidence/policy_currency_check.txt`)

The clauses that decide this finding, verbatim:

> **Scope**
> The scope of our bug bounty program includes any and all of UMA's production smart
> contracts. It does not include known issues with the intended behavior.
>
> **In scope**
> * All UMA, Oval, or Across smart contracts that are deployed to mainnet or are
>   otherwise noted as being applicable.
> * Bot or other offchain code to support deployed smart contracts.
>
> **Examples of what's in scope:**
> * Being able to steal funds
> * Being able to freeze funds or render them inaccessible by their owners
>
> **Out of scope:**
> * Issues that have already been submitted by another user or are already known to the
>   UMA team
> * Vulnerabilities in contracts built on top of the protocol by third-party developers
>   (such as smart contract wallets)
> * Vulnerabilities that require ownership of an admin key
> * Any files, modules or libraries other than the ones mentioned above
> * More efficient gas solutions (although these suggestions are appreciated)
> * Any points listed as an already known weaknesses
> * Any points listed in an audit report
>
> **Submissions**
> Please email your submissions to <bugs@umaproject.org>.
> The submission must include clear and concise steps to reproduce the discovered
> vulnerability.
>
> **Terms & Conditions**
> … Public disclosure of the bug or the indication of an intention to exploit it on
> Mainnet will make the report ineligible for a bounty. …
> All reward determinations, including eligibility and payment amount, are made at UMA's
> sole discretion. UMA reserves the right to reject submissions and alter the terms and
> conditions of this program without notice.

As published, the program takes email submissions at `<bugs@umaproject.org>`, states
severity as "the OWASP risk rating model based on Impact and Likelihood", and lists no
addresses — only categories of asset. This page is therefore the whole policy, and its
last sentence reserves every determination to UMA.

---

## 2. The finding, in the policy's terms

`SuperbondEscalationManager.getAssertionPolicy` sets

```solidity
arbitrateViaEscalationManager: isSuperbondCurrency ? assertion.bond > superbond : false,
```

so for a bond above the superbond, OOv3 arbitrates through the escalation manager.
`OptimisticOracleV3._oracleGetPrice` then calls
`_getOracle(assertionId).getPrice(...)`, which returns the escalation manager when
`arbitrateViaEscalationManager` is set, and the manager inherits

```solidity
function getPrice(
    bytes32 identifier,
    uint256 time,
    bytes memory ancillaryData
) public view virtual returns (int256) {}
```

— an empty body, i.e. `0`. Settlement compares it to `numericalTrue`:

```solidity
else assertion.settlementResolution = resolvedPrice == numericalTrue;   // 1e18
address bondRecipient = resolvedPrice == numericalTrue ? assertion.asserter : assertion.disputer;
```

so the assertion always resolves `false` and the bond goes to the disputer. The
reproduced run reports `asserter delta 2000000000` and `disputer profit 1000000000`
against the differential control, on the pinned upstream source. Verified again
today at `master` (see `evidence/current_source_check.txt`): still unfixed.

---

## 3. The eight questions

### Q1. Does the affected source code fall within eligible assets?

**No.**

The eligible-asset definition is affirmative and enumerated: "any and all of UMA's
**production** smart contracts", and, in the in-scope list, "All UMA, Oval, or Across
smart contracts that are **deployed to mainnet** or are **otherwise noted as being
applicable**".

`SuperbondEscalationManager` is a source module under
`packages/core/contracts/optimistic-oracle-v3/implementation/escalation-manager/`. It is
not a production contract: UMA publishes an address book per chain
(`packages/core/networks/*.json`), and the contract appears in none of it. Checked today
against 12 manifests — chain IDs 1 (Ethereum mainnet), 10 (Optimism), 137 (Polygon),
42161 (Arbitrum One), 43114 (Avalanche), 81457 (Blast), 8453 (Base), 11155111 (Sepolia)
and four further chain IDs: **no key in any manifest contains "EscalationManager" or
"superbond"**, while the Ethereum mainnet manifest lists the 51 contracts UMA does
deploy, `OptimisticOracleV3` among them
(`evidence/network_manifest_check.txt`). No deploy script references an escalation
manager, and there is no non-test instantiation in the tree
(`evidence/deployment_check.txt`).

It is therefore neither deployed nor noted as applicable, and the in-scope list — which
is exhaustive, as the out-of-scope catch-all makes explicit — does not reach it.

### Q2. Does the third-party victim exclusion apply to this precise attack?

**It is ambiguous here, and it is deliberately *not* the ground for the decision.**

The clause reads: "Vulnerabilities in contracts built on top of the protocol by
third-party developers (such as smart contract wallets)". Grammatically the excluded
object is *the contract that contains the vulnerability*: a contract built on top of the
protocol, by a third-party developer. The parenthetical fixes the paradigm — a smart
contract wallet is a third party's own contract that consumes UMA, not a contract UMA
ships.

Applied to this finding, both readings are defensible:

* **For applying it.** Any live instance would be deployed, owned and configured by an
  integrating project; UMA's documentation states of the escalation manager's
  configuration that "This function can only be called by the contract's owner." That
  project is a third-party developer building on top of OOv3, and the deployed contract
  is exactly "a contract built on top of the protocol".
* **Against applying it.** The vulnerable code is UMA's own: authored, reviewed,
  licensed (AGPL-3.0-only) and shipped in UMA's repository, inside the OOv3
  implementation tree. UMA wrote the missing override. An integrator who deploys it
  unmodified did not *build* it; they deployed it.

Because the clause does not settle the question on its own wording, it cannot carry the
decision. The earlier register's shorthand — "third-party deployments are out of scope" —
overstated it: the clause excludes third-party *contracts*, not UMA-authored contracts
that happen to be deployed by a third party. **The finding fails earlier, at Q1**, on a
clause that is not ambiguous.

### Q3. Must the vulnerability affect a UMA-operated deployment?

**Not literally — but it must affect a mainnet deployment.**

The text requires a contract "deployed to mainnet", not one "deployed by UMA". There is
no operator requirement in the clause. What the text does require is a deployment, and
UMA's own materials show who deploys escalation managers: the integrating project
("the first step is to deploy the contract on the EVM network"). UMA's address book
contains none, which is the available evidence that UMA operates none.

So the policy does not demand UMA operation, and the finding still fails, because no
deployment of any kind exists.

### Q4. Does "or otherwise noted as being applicable" create an exception?

**In principle yes; in this case no evidence supports it.**

The clause creates a second route into scope: a contract that is not deployed to mainnet
but is "noted as being applicable". "Noted" is not defined, but the natural reading is
*noted by UMA*, the program owner, in its own materials — otherwise any researcher could
note a contract as applicable and create their own scope.

Tested against UMA's documentation on 2026-11-21
(`evidence/docs_applicability_check.txt`):

* the documentation index (`llms.txt`, 83 entries) contains **no mention of
  "superbond"**; its only escalation-manager entry is a page titled "Escalation Managers";
* that page contains **no mention of "superbond"** either, and frames escalation
  managers as integrator-built components:
  * "Using the full policy escalation manager as an example for modular functionality you
    could implement with custom escalation managers"
  * "…acts as a good starting point for projects that want to build their own escalation
    managers that implement custom logic."
  * "To get started with the Full Policy Escalation Manager, the first step is to deploy
    the contract on the EVM network."

The strongest reading of the available evidence is the opposite of "noted as being
applicable": the component is documented as a template an integrator deploys, and the
superbond manager is not named at all. No exception is established.

### Q5. Can source-level vulnerabilities without a UMA deployment qualify?

**No, not on this record.**

The only route for undeployed code is the "otherwise noted as being applicable" limb
(Q4), which is unsupported. No clause in the policy accepts undeployed source as such.
The one reproducibility requirement in the program — "The submission must include clear
and concise steps to reproduce the discovered vulnerability" — is an evidence
requirement for a submission, not an alternative basis for scope. This finding meets
that requirement and still fails scope.

### Q6. Does the demonstrated financial loss meet an eligible impact category?

**Yes, categorically.**

The in-scope examples are "Being able to steal funds" and "Being able to freeze funds or
render them inaccessible by their owners". The defect makes an unprivileged disputer
take the bond of an honest asserter, deterministically, on any assertion above the
superbond — theft of another user's funds, exactly the first example. The impact is not
the obstacle; scope is. Recording this matters, because it is why the finding is
*valid but not payable* rather than *invalid*.

### Q7. Does the program require a live deployment or accept reproducible source-level vulnerabilities?

**A live deployment (or a note of applicability).**

"All UMA, Oval, or Across smart contracts that are **deployed to mainnet** or are
otherwise noted as being applicable" is a scope test, not an evidence test. A
reproducible source-level PoC satisfies the submission requirement and does not satisfy
the scope requirement. The two are separate, and this finding passes the first and fails
the second.

### Q8. Does any other exclusion independently prevent payment?

**Yes — the module catch-all, independently of Q1.**

* "**Any files, modules or libraries other than the ones mentioned above**" — the
  in-scope list mentions deployed (or noted-applicable) contracts and offchain bot code
  supporting them. An undeployed implementation module is a module other than those
  mentioned, so it is excluded explicitly. This is the cleanest textual ground in the
  whole policy and it does not depend on reading the third-party clause at all.
* "Vulnerabilities that require ownership of an admin key" — **does not apply.** The
  attacker needs no key; `setSuperbond` and `setSuperbondCurrency` are `onlyOwner`, and
  the attack uses neither.
* "Issues … already known to the UMA team" — **does not apply.** No public issue or PR
  reports it; the Jan-2023 OpenZeppelin Optimistic Asserter audit covers this family and
  every one of its findings maps to a different fix PR (see `evidence/novelty_check.txt`).
* "Any points listed in an audit report" — **does not apply.**
* Disclosure terms — **do not apply.** Nothing has been published and no mainnet
  exploitation is indicated.
* "All reward determinations, including eligibility and payment amount, are made at
  UMA's sole discretion" — applies to every submission and caps any affirmative answer.
  It cannot make a candidate payable; it can only decline one.

### Q9. Is there a deployment anywhere that would flip this? (census, 2026-11-21)

Q1 and Q4 are decided by evidence, so the evidence was pushed to its limit: does
`SuperbondEscalationManager` exist on a mainnet at all, deployed by anyone? See
`evidence/onchain_census_check.txt`.

* **UMA's manifests** — 12 networks, 0 keys containing `EscalationManager` or
  `superbond` (`evidence/network_manifest_check.txt`).
* **Ethereum mainnet, verified contracts by name (Blockscout)** — `Superbond`: 0
  results. `SuperbondEscalationManager`: 0. `FullPolicyEscalationManager`: 0.
  `EscalationManager`: **2**, at `0x2c6e2082830f7202c451634531EF31D4CE3261d3`
  (verified 2026-01-11) and `0xDB99B62bd15e88Fe995dCE4d959aCc3B82Eb9d92`
  (verified 2024-03-22).
* **Both of those are third-party code, not UMA's.** Each is MIT-licensed, built
  with solc 0.8.23, imports `@openzeppelin/contracts/access/AccessControl.sol`, and
  does **not** import `BaseEscalationManager` at all. They are integrators' own
  escalation managers — precisely the "contracts built on top of the protocol by
  third-party developers" the policy excludes, and precisely not UMA's superbond
  implementation.
* **GitHub-wide code search** for the identifier: 24 hits across 8 repositories, and
  every one is the same two files — the implementation `.sol` and its Foundry test —
  inside a fork, a vendored `lib/uma-protocol` copy, or an audit dataset. No deploy
  script, no address, no constructor call outside UMA's own test.
* **The mechanism is opt-in and gated by no whitelist.** `OptimisticOracleV3.assert`
  takes `escalationManager` as a caller-supplied parameter and never consults an
  allow-list (`oov3.sol` line 142, stored at 163, read at 444–457). So a deployment is
  an integrator's decision, and a UMA-operated one would have to appear in the
  manifests — it does not.

**Result: nothing flips it.** The contract is not deployed by UMA, is not deployed by
anyone discoverable, is not named in any manifest or documentation page, and the only
live escalation managers on mainnet are unrelated third-party implementations. The
census also *strengthens* Q2: in practice, escalation managers are third-party
contracts, which is exactly what the exclusion describes.

Limitation, stated plainly: an **unverified** deployment would not appear in a
name search. It would also not be UMA's — UMA verifies what it deploys, and its
address books are the record of what it deploys.

---

## 4. Determination

> ## NOT PAYABLE

**Grounds, in order of weight:**

1. **The affected module is outside the enumerated in-scope assets** (Q1). It is not
   deployed to mainnet — verified against UMA's own address book on 12 chains today — and
   it is not noted as applicable (Q4).
2. **The catch-all exclusion removes it independently** (Q8): "Any files, modules or
   libraries other than the ones mentioned above".
3. **No deployment exists, so no user's funds are at risk under this program** (Q3, Q7).
   UMA pays for discoveries that "can prevent the loss of assets"; an undeployed example
   cannot currently cause that loss anywhere.

**What is explicitly *not* relied on:** the third-party exclusion (Q2). Its wording is
ambiguous for UMA-authored code deployed by an integrator, so it is not used to reach
this decision.

### Why this is NOT PAYABLE rather than UNRESOLVED

The policy text is ambiguous in exactly one place — what "noted as being applicable"
covers — and that ambiguity was tested rather than assumed: UMA's own documentation does
not note this contract as applicable and frames escalation managers as components an
integrator deploys. The decisive facts (no deployment in any manifest; no non-test
instantiation; no deploy script) are established and re-verified today. The determination
is therefore a decision on evidence, not a shrug.

### What would change it

* UMA stating that a specific live deployment is "applicable" to its program — then Q4's
  limb is satisfied and the determination moves to **POTENTIALLY PAYABLE** pending
  verification of that deployment and of the impact there.
* UMA adding an escalation manager to its network manifests — then the contract is
  in scope by Q1, and if it is the superbond manager the finding becomes a live
  candidate; payability would then turn on the impact demonstrated against that
  deployment, not on the defect alone.
* Nothing else does. A higher research score does not, a public PoC does not, and a
  third-party deployment does not by itself (Q2 remains ambiguous, and the deployed
  contract would be the integrator's). Q9 searched for exactly that and found none.

---

## 5. What remains true, and what this does not claim

* The defect is **real, deterministic and unfixed at `master`** as of 2026-11-21.
* It is **not** covered by the Jan-2023 audit and is **not** a known issue.
* The impact category it hits — theft of another user's funds — **is** in the program's
  in-scope examples.
* None of that makes it payable: the program's scope does not reach an undeployed module.
* This document does **not** claim UMA acted in bad faith, does **not** claim the
  exclusion was written for this case, and does **not** ask for a discretionary payment.

## 6. Preserved and new evidence

Preserved unchanged: `FINDING.md`, `REPRODUCTION.md`, `evidence/SuperbondEscalationAttacks.t.sol`,
`evidence/SuperbondControl.t.sol`, `evidence/superbond_attack_run.txt`,
`evidence/superbond_control_run.txt`, `evidence/source_excerpts.txt`,
`evidence/upstream_test_excerpt.txt`, `evidence/deployment_check.txt`,
`evidence/novelty_check.txt`.

Added by this reassessment:

| File | What it proves |
| --- | --- |
| `evidence/policy_currency_check.txt` | the live policy is byte-identical to the capture (SHA-256, 8 549 B, empty diff) |
| `evidence/network_manifest_check.txt` | 12 UMA manifests, zero escalation managers, zero superbond entries; mainnet's 51 deployed contracts listed for contrast |
| `evidence/docs_applicability_check.txt` | UMA's documentation does not note the superbond manager as applicable, and frames escalation managers as integrator-deployed |
| `evidence/current_source_check.txt` | the defect is still present at `master` on 2026-11-21 |

## 7. Reproduce this reassessment

```bash
curl -sS https://docs.uma.xyz/resources/audit-and-bug-bounty-programs.md \
  | sha256sum                      # expect 726e52e4…b233880
curl -sS https://raw.githubusercontent.com/UMAprotocol/protocol/master/\
packages/core/networks/1.json | grep -ci escalationmanager    # expect 0
curl -sS https://raw.githubusercontent.com/UMAprotocol/protocol/master/\
packages/core/contracts/optimistic-oracle-v3/implementation/escalation-manager/\
SuperbondEscalationManager.sol | grep -c "function getPrice"  # expect 0
python3 -m blackheart bounty gate --record \
  findings/informational-recovery/candidates/UMA-SUPERBOND-01/candidate.json
# expect: disposition C_VALID_NOT_PAYABLE, determination NOT PAYABLE
```
