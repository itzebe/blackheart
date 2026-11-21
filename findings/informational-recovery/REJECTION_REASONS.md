# Rejection reasons — why each promising candidate would be turned down

Written as the triager would write it, not as the researcher would like it. A
candidate that cannot survive this page is not a candidate.

---

## UMA-SUPERBOND-01 (class C, 65/100)

**Triager rejection, verbatim in effect:** *"Not deployed to mainnet. Our scope
covers contracts we deploy. Vulnerabilities in contracts built on top of the
protocol by third-party developers are explicitly out of scope. No loss of funds
demonstrated on any in-scope asset."*

That rejection is correct under the published scope. The counter-arguments and
why each is weak:

| Counter-argument | Why it fails |
| --- | --- |
| "It is a UMA production contract module." | It is a deployable implementation, but UMA does not deploy it. "Production smart contract" in the policy reads as *deployed*. |
| "The scope says 'or otherwise noted as being applicable'." | Nothing in the repository notes this contract as applicable to a live system. A triager will read that clause as covering deployed-but-undocumented assets, not as covering an unused library. |
| "Any integrator who uses it loses funds." | A live instance would be a contract built on top of the protocol by a third party, which the exclusion reaches. But its wording is ambiguous for UMA-authored code that a third party merely deploys, so the decision does not rest on it — see the reassessment, Q2. |
| "It is not in the audit report, so it is not excluded." | True, and it is why the report is worth filing as informational. It does not create eligibility. |
| "Severity is Low, and Low pays $250." | Payment requires eligibility first. |

**What would flip it:** one live deployment (in-scope), or UMA adding the
contract to a network manifest or deploy script, or UMA noting a deployment as
applicable.

**Reassessed 2026-11-21** against the current policy, which was re-fetched and is
byte-identical to the capture: determination **NOT PAYABLE**, on the affirmative
scope requirement and the module catch-all rather than on the third-party clause.
Full analysis: `candidates/UMA-SUPERBOND-01/ELIGIBILITY_REASSESSMENT.md`.

**Residual value:** a genuine, deterministic, unfixed bug in shipped code,
reported with a runnable PoC and a one-function fix. If UMA ever deploys an
escalation manager — the feature exists and is documented — this becomes a live
Low/Medium immediately.

---

## RESUPPLY-APPROVALS-01 (class C, 43/100)

**Triager rejection:** *"No loss of funds and no broken liveness. The operator
only pulls from `msg.sender`; the approvals are spendable only by the legitimate
Curve pools. This is an approval-hygiene suggestion, not a vulnerability."*

Correct. The only path to impact is a compromised or malicious Curve pool, which
is a different bug in a different contract. Not reportable under a bar that
requires demonstrated loss or broken liveness.

---

## RESUPPLY-CONST-01 (class C, 20/100)

**Triager rejection:** *"A stale constant in a documentation file is not a
vulnerability. The proxy storage slot is authoritative."*

Correct. Its only value is as a warning to future auditors: read the
implementation from the proxy slot, never from `Constants.sol`.

---

## UMA-ANCILLARY-01 (class E)

Not a candidate at all — disproven. `AncillaryData.constructPrefix` handles the
empty buffer, and in `compress` the buffer is never empty at the append in
question. Reporting it would be reporting a bug that does not exist, which is
worse than reporting nothing.

---

## RESUPPLY-A / RESUPPLY-B / EULER-DONATE-01 (class D)

**Triager rejection:** *"Already known. Already fixed. Not the first reporter."*

* Resupply A: team-authored fix 2026-10-16, deployed 2026-10-29, merged to `main`
  via PR #163 on 2026-11-17.
* Resupply B: team-authored fix 2026-08-16, deployed the same day.
* Euler: the March-2023 exploit's documented root cause, patched on-chain.

Submitting any of these risks the Resupply programme's stated penalty
("permanently blocked") with no upside.

---

## Why the blocked candidates are not "findings"

| Candidate | Why it cannot be reported today |
| --- | --- |
| HYPERLIQUID-BRIDGE-01 | The recorded result is a **negative** (FALSIFIED). A negative is not a finding, and its evidence is in the absent `research/private/`. |
| TWYNE-CV-01 | `NEEDS_MORE_EVIDENCE` is not a finding. The mechanism was reproduced but no path that over-states collateral was found; without the CV source review and fork evidence (absent), it cannot be promoted. |
| ATLASSIAN-MCP-L1 | The test has never been run. Asserting an audience-confusion bug without presenting a v1 token to `/v2` would be exactly the "reflected behaviour without impact" report those programmes reject. |
| FIREBLOCKS-UB-01 | UBSan output is not a behavioural PoC. On x86_64 and aarch64 an unaligned load is benign; without a strict-alignment demonstration or a miscompilation proof there is nothing to report. |

---

## One more thing a reviewer would say

*"You spent the mission on a contract nobody deploys."*

Fair. The alternative candidates were: a disproven delimiter observation, an
approval-hygiene note that does not meet the published impact bar, two
already-fixed bugs, and four blocked
paths. The honest answer is that this repository's eligible surface has been
worked hard, and the remaining value is in *re-running* the two committed
harnesses whose evidence is missing — not in manufacturing a new candidate from
what is left.
