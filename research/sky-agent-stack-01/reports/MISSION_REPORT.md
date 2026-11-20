# SKY-AGENT-STACK-01 — Mission Report

**Target:** Sky (MakerDAO) agent stack on Immunefi — `sky-pas`, `pau-administered-agent`,
`sky-diamond-pau` (PAU), plus the remaining in-scope Sky Ecosystem assets.
**Date:** 2026-11-19
**Classification:** Authorized bug-bounty research (Immunefi, Sky program).

---

## A. Mission verdict

> ## **NO QUALIFYING FINDING**

Nine distinct attack hypotheses were developed and each was positively disproved by reading the
deployed source, by byte-level deployment-identity proof, or by live on-chain state. No
vulnerability was found that satisfies Sky's in-scope impact list.

This is a negative result, and it is reported as such rather than dressed up. The most valuable
outputs are the two hard proofs (in-scope = audited = deployed, and the elimination of the
unaudited-delta class) and the scope correction that redirects future work.

---

## B. Executive summary

The starting lead was an **audit-coverage gap**: the PAU diamond deploys `v1.16.0`
(`b0b7efd`) while the newest audit covers `v1.14.0`, a delta of **4,496 insertions** including a
new fund-moving `SwapAssetFacet`. That lead was pursued to the end and **collapsed on two
independent grounds**:

1. **`SwapAssetFacet` is not in scope.** The bounty's asset table — which had to be recovered
   from the page's streamed RSC payload, because the rendered HTML only exposes page 1 of 5 —
   lists **258** assets and does **not** include `SwapAssetFacet`.
2. **The scope pins the audited commits, not the deployed ones.** `L2_PAU_Factory` is pinned to
   `cbf71b2` and `L2_ADMINISTERED_AGENT_FACTORY` to `5e6b52f` (v1.0.0, the audited build), while
   the registry deploys `b0b7efd` and `6d09622`. The post-audit delta is therefore largely
   outside the pinned scope, which removes it as a payable path regardless of code quality.

The one asset where in-scope, audited, and deployed all coincide — PAS — was verified three ways
and is byte-identical to its audited source. Its access-control and rate-limit primitives were
read line by line and hold.

The highest-value hypothesis remaining, `SwapAssetFacet.completeSwap` being unauthenticated, is
**fail-closed by construction**: the rate-limit key is derived from `msg.sender`, so an
attacker's own key has `maxAmount == 0` and the call reverts before any transfer. The derivation
*is* the access control.

---

## C. Components investigated and coverage evidence

| Component | In scope | Investigated | Method | Result |
|---|---|---|---|---|
| PAS `BeamState` | yes (`947e71c`) | full read + live probes | source, storage slots, bytecode | no finding |
| PAS `Configurator` | yes (`947e71c`) | bytecode identity | compile vs `eth_getCode` | exact match |
| PAS `Timelock` | yes (`947e71c`) | full read + live probes | source, OZ semantics, roles | no finding |
| PAS `PASMom` | yes (`947e71c`) | full read | source + `auth` trace | no finding |
| `AdministeredAgentFactory` | yes (`5e6b52f`) | bytecode + trust-graph | compile vs live, grep | audit gap only |
| `PAUFactory` | yes (`dev`, `cbf71b2`) | diff + trust-graph | `git diff`, grep | no finding |
| 26 diamond-pau facets | yes (`dev`) | auth sweep (all), deep read (key ones) | automated sweep + manual | no finding |
| `SwapAssetFacet` | **no** | full read | source + live probes | fail-closed; out of scope |
| `SubProxyMethods` | yes | full read + caller analysis | source + `SubProxy@a98f53d` | no finding |
| `DefaultPAUAssembler` | yes | deploy-flow read | source | no finding |
| `ValueRegistry` | yes (`main`) | full read + 3 path traces | source | no finding |
| `SBEBeam`, `FarmOwner` (dss-flappers) | yes | **not reviewed** | — | not covered |
| 12 `dss-emergency-spells` | yes | **not reviewed** | — | not covered |
| MakerDAO core, 5 bridge families, `lockstake`, `dss-allocator`, `protego`, `sp-beam`, `sky-oapp-oft`, `rwa-toolkit`, `dss-psm`, `usds`, `sky`, `sdai`, `vote-delegate` | yes | **not reviewed** | — | not covered |

**Honest coverage gap — read this as the headline limitation.** The bounty scope is **258
assets**; this mission reviewed roughly **a dozen** (the PAS/PAU/agent-stack cluster plus
`SubProxyMethods`, `DefaultPAUAssembler` and `ValueRegistry`). The remaining ~246 assets —
including the entire MakerDAO core, all five bridge families, `lockstake`, `dss-allocator`,
`protego`, `sp-beam` and the `rwa-toolkit` conduits — were **not** reviewed. The agent stack was
prioritised because it is the newest code; that prioritisation is not a claim that the rest is
clean. Roughly 37 of 258 assets were in scope for this mission's chosen focus.

---

## D. Engines and agents actually executed

**None of the external engines (Strix, Shannon, PentAGI) were executed.** No adapter handshake
was treated as participation. All work was done with:

- `git` at pinned commits, `forge build` (Foundry 1.10.0) with per-contract solc (0.8.24 / 0.8.34)
- Python `eth_abi` / `eth_utils` over public JSON-RPC for read-only `eth_call`,
  `eth_getStorageAt`, `eth_getCode`, `eth_getLogs`
- `curl` for the Immunefi policy page

**Model/provider note:** no LLM provider was invoked as an "engine"; the reasoning is this
agent's own. You.com was not used — the research needed no web discovery beyond the policy page
and the public repositories.

---

## E. Confirmed vulnerabilities ranked by severity

**None.**

---

## F. Exploit reproduction and impact evidence

No exploit was developed, because no hypothesis survived to the point of warranting one. The
two decisive *negative* proofs are reproducible:

**F1 — In-scope PAS is byte-identical to deployed and to audited.**

```
git diff --stat 947e71c 5263f26 -- src/     # empty
```
`947e71c` (scope-pinned) → `5263f26` (registry/deployed) has **zero** `src/` changes, and
`947e71c` is the exact commit audited 2026-08-05. Compiled runtime equals live `eth_getCode`
byte-for-byte: BeamState 7168 B, Configurator 4129 B (after immutable substitution), Timelock
10865 B.

**F2 — Ethereum facets are the `b0b7efd` build.**

Compiled `SwapAssetFacet` (6122 B), `TransferAssetFacet` (1884 B), `MerklFacet` (1849 B) at
`b0b7efd`; executable code identical to live; only the trailing 32-byte IPFS metadata hash
differs. So the source read is the code that runs.

---

## G. Rejected findings and reasons

Nine, fully documented with root-cause analysis in
[`../rejected-findings/REJECTED_REGISTER.md`](../rejected-findings/REJECTED_REGISTER.md):

| ID | Hypothesis | Reason rejected |
|---|---|---|
| R01 | `completeSwap` unauthenticated ⇒ drain | rate-limit key derived from `msg.sender`; attacker key has `maxAmount == 0` ⇒ revert. **Also out of scope.** |
| R02 | Deployed ≠ audited bytecode | positively disproved byte-for-byte |
| R03 | Agent factory shipped unaudited CREATE2 code | real coverage gap, but metadata-only bytecode diff, `isInstance` never read, and scope pins the audited commit |
| R04 | `SubProxyMethods.transfer` unauth ⇒ drain | `SubProxy.exec` is `auth`-gated |
| R05 | `WEETHModule.claimWithdrawal` ungated | `msg.sender == proxy` |
| R06 | `PASMom` can permanently pause Timelock | deployed-paused is an explicit deploy option; `PASMom` is `auth`-gated |
| R07 | Fake counterparty controller bypasses `SwapAsset` check | no privilege gain; limits keyed on the real counterparty |
| R08 | `ValueRegistry` key bookkeeping corruption | all three paths traced, consistent |
| R09 | `completeSwap` increase-then-decrease abuse | decrease precedes increase; fails closed |

---

## H. Previously known or excluded issues

- **`SwapAssetFacet`** — not in the 258-asset scope table. Excluded.
- **Post-audit delta on `diamond-pau` (`b0b7efd`) and `pau-administered-agent` (`6d09622`)** —
  outside the scope-pinned commits (`cbf71b2`, `5e6b52f`). Not excluded from *existence* as a
  risk, but excluded from *eligibility*.
- **Audit-coverage gap on the agent factory** — a genuine observation. Reported here as an
  observation, **not** as a vulnerability. There is no exploited consequence.

---

## I. Unresolved attack hypotheses

1. **`Beacon` / facet-selection upgrade path.** Which live PAU diamond has `SwapAssetFacet`
   installed, and whether facet replacement can be abused. Not needed for eligibility (out of
   scope), so not pursued.
2. **`BeaconConfig` (2,419 lines).** Large post-audit surface, largely out of pinned scope; not
   reviewed.
3. **`dss-emergency-spells` (12 assets) and `dss-flappers` `SBEBeam`/`FarmOwner`.** In scope, not
   reviewed. Best remaining lead inside the agent-stack neighbourhood.
4. **`DefaultPAUAssembler` atomicity.** Reviewed for privilege leakage only; the multi-step
   deploy's atomicity under a partially-failing facet configuration was not exhaustively tested.

---

## J. Test results and evidence integrity

- **No target test suites were run.** No target code was modified; there was no change to test.
  No Foundry test was written because no hypothesis reached the point where a PoC would prove
  anything.
- **Read-only on-chain probes only.** No transaction was sent. No state was changed. No funds
  were touched.
- Evidence and checksums: [`../evidence/SHA256SUMS.txt`](../evidence/SHA256SUMS.txt)
  — `live-state-probes.txt`, `immunefi-sky-rsc-payload.txt`, `immunefi-sky-assets.json`,
  `SubProxy-a98f53d.sol`.
- Policy capture: [`../policy/SCOPE_VERBATIM.md`](../policy/SCOPE_VERBATIM.md) —
  raw HTML SHA-256 `b92f5a91…63c753c`.

---

## K. Recommended next investigation

1. **`dss-emergency-spells` `stusds` spells** (`StUsdsRateSetterDissBudSpell`,
   `StUsdsWipeParamSpell`, `StUsdsRateSetterHaltSpell`) — in scope, recent, and spells are where
   one-shot authorization mistakes live. Highest expected value of anything left.
2. **`SBEBeam` / `FarmOwner`** (`dss-flappers@beam`) — in scope, fund-holding.
3. If the program ever widens scope to `SwapAssetFacet`, the `_getKey`/`ApproveLib`/controller
   callback path deserves a dedicated review; the current analysis stopped at the rate-limit
   guard because eligibility was already lost.

---

## L. Submission-ready disclosure reports

**None.** There is nothing to disclose. No report was drafted, and no email was sent.

---

## M. Exact branch, commit, PR and workspace paths

- **BLACKHEART repository:** `itzebe/blackheart`, `main`. This mission added files only under
  `research/sky-agent-stack-01/`. **No branch, commit, or PR was created** — publishing requires
  the user's explicit authorisation.
- **Targets (read-only, pinned):**
  - `sky-ecosystem/pas` @ `947e71c` (in-scope) and `5263f26` (deployed)
  - `sky-ecosystem/diamond-pau` @ `b0b7efd` (deployed), `cbf71b2` (scope-pinned), `v1.14.0` (audit)
  - `sky-ecosystem/pau-administered-agent` @ `6d09622` (deployed), `5e6b52f` (scope-pinned/audited)
  - `sky-ecosystem/pau-assemblers` @ `dev`, `sky-ecosystem/subproxy-methods` @ `main`,
    `sky-ecosystem/value-registry` @ `main`, `sky-ecosystem/endgame-toolkit` @ `a98f53d`
- **Local working trees:** `/tmp/sky-pas`, `/tmp/sky-diamond-pau`, `/tmp/pau-assemblers`,
  `/tmp/subproxy-methods`, `/tmp/value-registry`, `/tmp/dss-emergency-spells`
- **Mission workspace:** `/workspace/project/blackheart/research/sky-agent-stack-01/`

---

## Independent adversarial review of this report

Applied to itself, as the doctrine requires:

- *Is the negative result real, or did I stop early?* The two proofs are mechanical and
  re-runnable. The remaining unreviewed surface is named explicitly in §C and §I. The verdict
  is "no qualifying finding **in the reviewed surface**", not "the protocol is clean".
- *Did I overstate the audit gap?* It is real, and it is stated as an observation with no
  claimed impact. It is not presented as a finding.
- *Did I claim any engine participation I did not have?* No — §D states plainly that none ran.
- *Is the scope claim sound?* It rests on a captured, hashed artifact and a documented extraction
  method that a reviewer can reproduce; the 258-asset count is derived by brace-matching the
  `"assets":[` array, not asserted — and the two earlier wrong counts (12 from HTML, 43 from a
  regex that matched audit records) are documented in `../policy/SCOPE_VERBATIM.md` precisely so
  a reviewer can see how the error arose and confirm it is fixed.
