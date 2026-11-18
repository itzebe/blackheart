# ARGUMENTS_AGAINST_PAYMENT.md

The strongest reasons a reward is **not** due, per finding, each tied to evidence and to the actual
policy text.

---

## 1. Finding A

### 1.1 Team knowledge of the exact defect is established before discovery
- Fix commit `6c050ab` "fix: scale liquidation incentive by realized fee", **2026-10-16 01:16:40 UTC**,
  authored by a Resupply contributor (`C2tP-C2tP`), parent = the pinned commit. *(git, verified)*
- The commit changes exactly the flat-vs-realized-fee behaviour that constitutes the vulnerability.
- Discovery is **2026-11-18** (file mtimes / Mission 13). The team knew first by ~33 days.

### 1.2 The policy excludes issues already known to the team
- Current policy: "Already known vulnerabilities …" and "Reports of issues already known to the team
  will not be responded to." GitBook Q&A confirms the operative test is team knowledge.
- A team-authored fix is the strongest available evidence of knowledge.

### 1.3 First-reporter test cannot be satisfied
- The team fixed it first. The researcher is not, and cannot be, the first reporter of an issue the
  team knew and fixed a month earlier.

### 1.4 Independent impact gate: not substantial, and fixed on the deployed protocol
- ~25 crvUSD per event in the collateral underlying; no demonstrated aggregate; no theft vector.
- Deployed handler (since 2026-10-29) already computes the incentive as a share of realized fee, so
  the deployed protocol shows no loss. `SEVERITY_AND_REWARD_ANALYSIS.md` §2, §4.

## 2. Finding B

### 2.1 Team knowledge is established by deployed, source-verified code
- Fix commit `56f62a8` "fix: quote staked redemption collateral", **2026-08-16 02:30:53 UTC**
  (`wavey0x`), parent = `main` tip.
- Deployed impl `0x6B7Cde3f…` verified source is **byte-identical** to that commit; proxy upgraded at
  **2026-08-16 05:24:11 UTC** (block 25765504, Safe tx, `Upgraded` event). *(archive RPC + Sourcify)*
- This is ~**3 months** before discovery — the strongest possible prior-knowledge evidence.

### 2.2 Policy: known-to-team exclusion applies regardless of merge state
- The fix need not be in `main`; the team's knowledge (and deployment) is what matters. The policy's
  parenthetical explicitly warns that absence from a public list ≠ unknown.

### 2.3 First-reporter test fails
- Same as A: the team fixed and deployed first.

### 2.4 Independent impact gate
- No fund loss; the deployed protocol handles staked pairs; a manual/off-chain redemption path exists
  while the guard is on. The demonstrated impact is liveness-degradation with a workaround, on code
  the team already fixed. Not a broken-liveness halt on the deployed protocol.

## 3. Cross-cutting reasons

### 3.1 Both findings are artifacts of reviewing an outdated pin
Both PoCs run against `bd47cb72` (2026-09-15). The deployed protocol already contains both fixes.
A bounty must show loss/liveness failure in the operated protocol; neither does.

### 3.2 Mission 01's stated *rule* was imprecise, but the *outcome* is over-determined
Mission 01 said "fixed ⇒ ineligible" and mis-cited PR #161 as the merge of Finding A's fix. Both are
corrected here. But correcting them leaves the outcome unchanged: the true tests (team knowledge +
first reporter + impact gate) each independently fail.

### 3.3 Program-mechanics risk
The current policy warns that repeated sub-bar submissions get the address **permanently blocked**.
Submitting known, already-fixed, sub-substantial issues risks that outcome with no realistic upside.

---

## Bottom line

For each finding, **three independent** grounds bar payment: (1) team prior knowledge of the exact
issue (established by the team's own fix commit), (2) first-reporter test (impossible), (3) impact
gate on the deployed protocol (no loss / no live liveness break). No single correction to the policy
reading removes all three.
