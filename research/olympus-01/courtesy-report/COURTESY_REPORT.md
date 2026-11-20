# Cross-chain build inconsistency in `CrossChainBridge`

**Program:** Olympus (Immunefi)
**Submitted by:** BLACKHEART research, on behalf of the researcher
**Date prepared:** 2026-11-20
**Classification:** Informational / operational consistency — **not** a vulnerability claim
**Bounty expectation:** None. This is offered as a courtesy under Tier 3 consideration only.

---

## 1. Summary

The in-scope `CrossChainBridge` policy is deployed on at least two chains from **two different
source revisions**. The Base deployment contains a module-version validation in
`configureDependencies()` that the Arbitrum deployment does not contain.

This is reported as an **operational consistency observation**, not an exploitable vulnerability.
We could not construct any attack, and we state plainly why in §6. The value is that two chains are
running divergent builds of a security-relevant policy, and the protocol may not know.

## 2. Deployments compared

| | Arbitrum One | Base |
|---|---|---|
| Address | `0x20B3834091f038Ce04D8686FAC99CA44A0FB285c` | `0x6CA1a916e883c7ce2BFBcF59dc70F2c1EF9dac6e` |
| Deployed bytecode | 11,024 bytes | 11,513 bytes |
| Compiler | solc 0.8.15+commit.e14f2714 | solc 0.8.15+commit.e14f2714 |
| Optimizer | enabled, 10 runs | enabled, 10 runs |
| EVM version | london | london |
| ABI selectors | 28 | 28 (identical set) |
| `bridgeActive()` at time of check | `false` | `false` |
| Verified source | Sourcify | Sourcify |

Identical compiler, identical optimizer settings, identical ABI — yet **6,257 of 10,971** common
body bytes differ. A metadata-only difference (as seen for gOHM, see §7) would leave the body
identical; this does not. The difference is therefore in the source.

## 3. The functional difference

Diffing the verified sources with comments and whitespace removed leaves exactly two changed files,
and exactly one functional hunk:

```solidity
// src/policies/CrossChainBridge.sol — configureDependencies()
// Present in the Base deployment. Absent from the Arbitrum deployment.

(uint8 MINTR_MAJOR, ) = MINTR.VERSION();
(uint8 ROLES_MAJOR, ) = ROLES.VERSION();

// Ensure Modules are using the expected major version.
// Modules should be sorted in alphabetical order.
bytes memory expected = abi.encode([1, 1]);
if (MINTR_MAJOR != 1 || ROLES_MAJOR != 1) revert Policy_WrongModuleVersion(expected);
```

The accompanying declaration in `src/Kernel.sol`:

```solidity
error Policy_WrongModuleVersion(bytes expected_);
```

The Base build is the **newer** of the two: it adds the guard, and adds the error it reverts with.

## 4. What we verified is *not* different

To avoid overstating the finding, we checked every file that differed and excluded the ones whose
difference is cosmetic. After stripping comments and whitespace, these files are **code-identical**
between the two deployments:

| File | Status |
|---|---|
| `src/external/OlympusERC20.sol` | code-identical (~930 lines, including the ECDSA recovery path) |
| `lib/solmate/src/tokens/ERC20.sol` | code-identical |
| `src/modules/MINTR/MINTR.v1.sol` | identical |
| `src/modules/ROLES/ROLES.v1.sol` | identical |
| `src/modules/ROLES/OlympusRoles.sol` | identical |
| `lib/solidity-examples/...` (3 LayerZero files, `BytesLib.sol`) | identical |

This matters specifically because `OlympusERC20.sol` contains `tryRecover` / `recover` — the
signature-recovery path used for permit-style approvals. We confirmed it is **not** part of the
drift. The signature code is the same on both chains.

## 5. Why we believe this is worth your attention

Not because it is exploitable, but because of what it implies operationally:

1. **Divergent builds of a security-relevant policy are live on two chains.** If a future fix lands
   on one chain only, the other silently keeps the old behaviour.
2. **The missing guard is a defence-in-depth control.** It is not a vulnerability, but it is the
   kind of check that catches a bad module upgrade before it becomes one.
3. **The deployment process may not be reproducible.** Two chains, same compiler and settings, one
   functional difference, suggests they were not built from a single tagged revision.

## 6. Why this is not an exploitable vulnerability

We attempted to falsify this before reporting it. It does not survive as a vulnerability claim:

- **The guard runs once, at configuration time.** `configureDependencies()` is called only from
  `Kernel._activatePolicy()` and `Kernel._reconfigurePolicies()`. Both are reached through
  `executeAction`, which is `onlyExecutor`-gated. An unprivileged actor cannot invoke it.
- **The Arbitrum modules are already configured.** The policy is live and its dependencies were
  resolved at deployment, so the absent check would have run in the past and cannot be re-run by an
  attacker.
- **There is no reachable value path.** `bridgeActive()` is `false` on both deployments. Every
  value-moving path reverts `Bridge_Deactivated` before any logic executes.
- **There is no missing authorization.** The check being absent grants no permission that the
  contract does not otherwise have; permissions are set by the Kernel independently of it.

An attacker gains nothing. We are not claiming otherwise.

## 7. Scope and eligibility

We assess this as **outside the payable scope** of the Olympus program, and we are not asking for a
bounty:

- Olympus operates under **Primacy of Rules**; the tier structure rewards loss of user funds
  (Tier 1) or direct economic loss of treasury assets (Tier 2). Neither applies.
- The program explicitly excludes "impacts involving **centralization risks**", which is the closest
  category this could fall under.
- Tier 3 exists for high-effort, high-quality submissions of material security use, at the team's
  discretion. This report is offered for consideration under that clause and with no expectation.

**For comparison, we checked a similar-looking difference and correctly excluded it.** `gOHM` on
Optimism, Arbitrum, Polygon, Avalanche and Fantom is a 45-byte EIP-1167 minimal proxy pointing at
two different implementation addresses (`0x9508bf38…f299` and `0x809dc529…1036`). Both
implementations are 8,723 bytes with **byte-identical code bodies** — only the solc metadata
trailer differs. That is a deployment artefact, not drift, and we are not reporting it.

## 8. Reproduction

Everything below is read-only and reproducible without special access.

```bash
# 1. Bytecode size and body comparison
cast code 0x20B3834091f038Ce04D8686FAC99CA44A0FB285c --rpc-url https://arb1.arbitrum.io/rpc
cast code 0x6CA1a916e883c7ce2BFBcF59dc70F2c1EF9dac6e --rpc-url https://base.drpc.org
# Strip the trailing CBOR metadata (last 2 bytes give its length) and diff the bodies.

# 2. Verified sources
curl -s "https://sourcify.dev/server/v2/contract/42161/0x20B3834091f038Ce04D8686FAC99CA44A0FB285c?fields=sources,compilation"
curl -s "https://sourcify.dev/server/v2/contract/8453/0x6CA1a916e883c7ce2BFBcF59dc70F2c1EF9dac6e?fields=sources,compilation"

# 3. The functional hunk
# Diff src/policies/CrossChainBridge.sol between the two source sets after stripping
# comments and whitespace; one hunk remains, in configureDependencies().

# 4. Confirm the guard is not attacker-reachable
# Kernel.sol: configureDependencies() is called from _activatePolicy / _reconfigurePolicies,
# both reached via executeAction (onlyExecutor).

# 5. Confirm no value path is open
cast call 0x20B3834091f038Ce04D8686FAC99CA44A0FB285c "bridgeActive()(bool)" --rpc-url https://arb1.arbitrum.io/rpc
cast call 0x6CA1a916e883c7ce2BFBcF59dc70F2c1EF9dac6e "bridgeActive()(bool)" --rpc-url https://base.drpc.org
```

## 9. Suggested remediation

1. Identify the canonical revision of `CrossChainBridge` and redeploy or upgrade the lagging chain
   so both run the same build.
2. Add the module major-version assertion to the deployment script's post-deploy checklist, so a
   chain cannot go live without it.
3. Build every chain's deployment artefacts from a single tagged commit and record the commit hash
   against each address, so divergence is detectable at a glance.

## 10. Declarations

- No user funds were touched. No state-changing transaction was sent to any Olympus contract. All
  checks were `eth_call` / `eth_getCode` reads against public RPC endpoints.
- No credentials, leaked keys, or privileged access were used.
- No third-party data was modified.
- We have not disclosed this publicly and do not intend to.
- This report contains no exploit; there is none to contain.

We are reporting this because we found it, we could not make it exploitable, and the protocol is
better off knowing. If it is already known, expected, or not useful, no reply is needed.
