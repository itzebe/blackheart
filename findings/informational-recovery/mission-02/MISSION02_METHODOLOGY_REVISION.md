# MISSION 02 — Methodology revision record

**Revision 2 — 2026-11-21.** Operator directive: "Eliminate generic 80/100 thresholds from bounty
research." Mode: execute corrections, not merely audit.

This file is the traceable record. It states what changed, what did not, and where the rule is now
enforced, so a future reader can tell which documents are pre- and post-correction.

## 1. What was wrong

Revision 1 of `MISSION02_FINAL_BOUNTY_GATE.md` scored candidates out of 100 on six invented axes
(impact 25, reproducibility 20, novelty 20, eligibility 15, deployment 10, reportability 10) and
required a score of 80 before treating a candidate as a priority submission.

- The 80/100 bar is not a UMA requirement. The published policy defines scope, impact examples and
  a four-level severity table (Low $250, Medium $3,000, High $10,000, Critical up to $1,000,000,
  rated on the OWASP impact × likelihood model) and nothing else. It publishes no composite score.
- The axes and their weights were invented here, not taken from any program.
- The arithmetic was itself inconsistent: O-1 was reported as 62 from parts summing to 60, with a
  "12/10 → capped 10" entry that cannot be reconciled.
- A composite score can be computed for anything, so it manufactured apparent progress on a
  candidate that a single binary gate had already excluded.

## 2. What replaced it

Seven **mandatory, independent, non-compensating** gates:

1. **Deployment** — exact address, verified implementation (read the proxy's implementation slot),
   correct chain, evidence of active deployment, source identity against a pinned commit.
2. **Eligibility** — official scope, eligible asset, no applicable exclusion, exact policy sections
   with retrieval date and text hash.
3. **Reachability** — realistic attacker capabilities, no undisclosed privileged assumption,
   reproducible path, preconditions and cost.
4. **Security violation** — explicit invariant, demonstrated violation, independent reproduction.
5. **Impact** — affected asset or user, quantified loss, attacker cost against gain.
6. **Novelty** — audits, issues and PRs, known fixes, acknowledged behaviour, closest prior
   disclosure.
7. **Reportability** — clear explanation, reproducible PoC, sufficient evidence.

Five classifications: **A** payable candidate · **B** potentially payable · **C** valid, not
payable · **D** rejected · **F** incomplete research lead. There is no sixth class; an
"informational" observation is **C**, because it fails Gate 5. A gate failure is never compensated
by strength in another gate, and a program's own scoring system, if one exists, is used exactly as
published and cited — never imitated.

## 3. Where the rule is enforced

| layer | change |
|---|---|
| `blackheart/doctrine.py` | `BOUNTY_GATES` is now the seven mandatory gates (was four); new `BOUNTY_CLASSIFICATIONS` (A/B/C/D/F) and `BOUNTY_NO_THRESHOLD_RULE`; rendered by `doctrine_document()` and exposed by `doctrine_dict()` |
| `blackheart/bounty/gate.py` | `MANDATORY_GATES`, `CLASSIFICATIONS`, `classification_for()`; `GateOutcome.classification` in every gate payload; module docstring states the seven-gate model |
| `blackheart/bounty/__init__.py` | exports `CLASSIFICATIONS`, `MANDATORY_GATES`, `classification_for` |
| `docs/BOUNTY.md` | "The seven mandatory gates" section replaces "Gates A–D", with the prohibition quoted |
| `skills/operational-doctrine/SKILL.md` | the seven gates and five classifications replace the four-gate list |
| `agents/evidence-and-bounty-report-agent.md` | reports a classification, not a disposition list; the threshold prohibition is explicit |
| `AGENTS.md` | the bounty bullet states the rule |
| `tests/test_bounty_gate.py` | asserts the seven gates, the five classes, that an informational finding reports as C, that A is unreachable without every gate, and that the doctrine forbids an invented threshold |

The gate module already refused to read `research_score` for eligibility (and a test enforces
that). That was necessary but not sufficient: the *reporting* layer still imposed a numeric bar.
Revision 2 removes the bar from the reporting layer too.

## 4. What did not change

- **The technical findings and evidence.** The two observations, the sixteen hypotheses, the eleven
  fork tests, the bytecode hashes, the EIP-1967 reads, the source diffs and the audit capture are
  untouched.
- **The substance of the classifications.** O-1 is class C (was C), O-2 is class C with an
  unresolved half (was "C/F"), H13 is class F (was F), H01–H12 and H14–H16 are class D (were D).
  Only the *justification* changed, from a score to a named failing gate.
- **The negative result.** No payable candidate. Nothing was submitted, published, deployed or
  merged.

## 5. Revision-1 → revision-2 mapping

| candidate | revision 1 | revision 2 | why |
|---|---|---|---|
| O-1 stale published implementation address | C, score 62/100 | **C** | Gate 2 fails: a README is not an eligible asset |
| O-2 non-retryable report callback | C/F, score 55/100 | **C** (Gates 4–5 recorded F), then **D** after follow-up research | Gate 3 fails; then the follow-up established that the retry is the module's permissionless pull (`MISSION02_FOLLOWUP_DIRECTIONS.md` §2) |
| H13 `VotingV2` division by zero | F | **F** | Gate 4 unproven |
| H12 `SignedProposer` | D | **D** | Gate 1 fails (undeployed) and Gate 3 fails (role-gated) |
| H01–H11, H14–H16 | D | **D** | killed by the deployed code or by test |

## 5a. Later change (same day)

Follow-up research reclassified O-2 from **C** to **D** on evidence, not opinion: UMA's own
`src/reporters/README.md` and `IOOReporterModule` state that the module's `report(requestId)` pulls
the settled result and is permissionless, so a failed automatic callback is not terminal. Recorded
in `MISSION02_FOLLOWUP_DIRECTIONS.md` §2. Nothing in sections 1–4 is superseded; only the O-2 row of
section 5 is extended.

## 6. Verification of this revision

```bash
python3 -c "from blackheart import doctrine; print([g['name'] for g in doctrine.doctrine_dict()['bounty_gate']['gates']])"
python3 -c "from blackheart.bounty import CLASSIFICATIONS, classification_for, Disposition; print(CLASSIFICATIONS, [classification_for(d) for d in Disposition.ORDER])"
python3 -m pytest tests/test_bounty_gate.py -q
sha256sum -c SHA256SUMS.txt
```
