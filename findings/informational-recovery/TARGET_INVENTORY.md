# Target inventory — every previously investigated target, excluding Across

Scope rule for this mission: **Across Protocol is entirely out of scope.** It is
listed here once, marked excluded, and nowhere else. Nothing in this mission
re-opens it, reuses its evidence, or scores it.

Everything else that the repository records an investigation of is listed
below, with where the record lives, what was concluded, and whether the evidence
is present in this workspace.

---

## 1. Records that exist in this workspace

| # | Target | Record | Conclusion on file | Evidence present? |
| --- | --- | --- | --- | --- |
| 1 | **UMA Protocol** — OOv3, OOv2 (repo + managed), VotingV2/Staker/DVM, Store, Registry, Finder, OptimisticGovernor, LongShortPair, EmergencyProposer, GovernorV2, MerkleDistributor, cross-chain OracleHub/OracleSpoke/ChildMessenger, `AncillaryDataCompression`, escalation-manager family | `research/uma-protocol-01..05/`, `harnesses/uma-protocol/` | No payable finding across five missions. One latent defect recorded (FINDING-01) and marked not-eligible | **Yes** — reports, `evidence/` with SHA256SUMS, and the harness tests are committed |
| 2 | **Oval** (UMA OEV auction layer, `UMAprotocol/oval-contracts`) | `research/uma-protocol-05/` §6b, `evidence/oval_slither.json` | No lead; OZ audit items fully remediated at HEAD; audit items are out of scope by policy | Partial — Slither JSON and the written assessment; the Oval source is not vendored |
| 3 | **DisputeRouter** (`UMAprotocol/protocol-private`) | `research/uma-protocol-03/`, `04/` | Not deployed; source unreachable (404 to the token). One OZ-reported Low, already fixed | No — source private |
| 4 | **Resupply Finance** (`resupplyfi/resupply`) | `research/resupply/` (deep dive + missions 01/02/03), `research/mission24-resupply-refresh/`, `harnesses/resupply/` | Two findings, both **known to the team and already fixed on mainnet** ⇒ not payable. Mission 03 found no novel live defect | **Yes** — PoCs, test logs, Sourcify dumps, deployed-environment reconstruction, SHA256SUMS |
| 5 | **Twyne** (Immunefi) — `aave-v3-aToken-wrapper` + `twyne-contracts-v1` | `docs/RESEARCH_LOG.md` (extensive), `harnesses/twyne-aave-wrapper/`, `harnesses/aave-wrapper/` | Priority hypothesis (wrapper-share accounting) **falsified**; H4/H5 CV trust boundary left at `NEEDS_MORE_EVIDENCE` | **Partial** — the harness is committed; the full ledger/evidence lives in the git-ignored `research/private/twyne/`, which is **absent** |
| 6 | **Hyperliquid Arbitrum bridge** (`Bridge2.sol`) | `harnesses/hyperliquid-bridge/` | **FALSIFIED** — 22/22 tests and 8/8 stateful invariants hold across Foundry, Medusa and Echidna, each mutation-validated | **Partial** — the harness is committed; the ledger lives in the git-ignored `research/private/hyperliquid/`, which is **absent** |
| 7 | **Fireblocks `mpc-lib`** (CMP-ECDSA, asymmetric EdDSA, deserializers) | `research/fireblocks-mpc-lib/` | No confirmed vulnerability; 56 501 assertions, zero ASAN/leak reports; UBSan misaligned loads noted but explicitly not claimed as findings | **Partial** — the three harness `.cpp` files are committed; the target clone is in the absent `research/private/` |
| 8 | **Atlassian MCP server** (`mcp.atlassian.com`, Bugcrowd) | `research/atlassian-mcp-01/` | No confirmed vulnerability. Two live hypotheses (L1 audience/tenant confusion, L2 scope overreach) and one **refuted** lead (L3 CORS) | **Yes** — protocol recon and scope verification |
| 9 | **Euler V1** (real production diamond-proxy) | `research/mission08/`, `harnesses/euler-v1/` | Engine discovered and independently verified the `donateToReserves` solvency bypass — the **public, patched** March-2023 exploit. A capability result, not a novel finding | Partial — report + harness; the Euler source is fetched, not committed |
| 10 | **Damn Vulnerable DeFi v4.1.0** | `research/external-source/`, `harnesses/dvdf-external/` | Deliberately vulnerable learning target. Three cases detected and independently verified with non-reproducing controls | Yes — `dvdf_results.json` with real tx hashes |
| — | **Across Protocol** | `findings/BH-M12-ACROSS-CF-FEE-RECIPIENT/`, `research/uma-protocol-04/` FINDING-04-01, `research/uma-protocol-05/` | — | **EXCLUDED FROM THIS MISSION** |

## 2. Targets named in the mission brief with **no record in this repository**

The brief lists "Hyperliquid, FraxNet, Hop v2 and FXB, Lido, ERC-4626 vault
accounting". Checked exhaustively:

| Named area | Finding |
| --- | --- |
| Hyperliquid | One record only: the Arbitrum **bridge** harness (#6 above). No Hyperliquid perp/core investigation is recorded. |
| FraxNet | **No record anywhere in the repository** — no report, no harness, no mention. |
| Hop v2 | **No record anywhere in the repository.** |
| FXB | **No record anywhere in the repository.** |
| Lido | **No record anywhere in the repository.** |
| ERC-4626 vault accounting | `harnesses/erc4626/` exists, but it is a **BLACKHEART engine fixture** (vulnerable/guarded model pair for the inflation class), not an investigation of a deployed ERC-4626 protocol. Twyne's wrapper work is the only real-protocol ERC-4626 research, and it is recorded under #5. |

Case-insensitive search over the whole tree
(`grep -rli -E "fraxnet|hop v2|hop-v2|\bFXB\b|lido"`) returns:

* `FraxNet` — **zero** hits.
* `FXB` — one hit, inside a binary git pack only; **no text record**.
* `Hop v2` / `hop-v2` — **zero** hits.
* `Lido` — two hits, both false positives: the substring `lidO` inside
  `InvalidOwner` in `research/resupply/mission02/evidence/sourcify_proxy.json`
  and `blackheart/evmdiff.py`. **No Lido record.**
* `Hyperliquid` — the bridge harness `README.md`, the top-level `README.md`
  harness table, one sentence in `research/uma-protocol-03/MISSION03_REPORT.md`
  (an Across audit touching `HyperliquidDepositHandler` — Across, excluded), and
  one reference to a `tests/test_hyperliquid_scope.py` regression check in
  `research/resupply/mission03/FINAL_VERIFICATION.md`.

**Conclusion, stated plainly:** FraxNet, Hop v2, FXB and Lido were **not**
investigated in this repository. Either the brief is stale, or that work lives
outside this workspace. They cannot be "recovered" here, and inventing an
assessment for them would be fabrication. They are recorded as **not
recoverable from this workspace**, not as "assessed and clean".

## 3. Engine fixtures — not targets

`harnesses/adversarial/`, `harnesses/dvdf/`, `harnesses/erc4626/`,
`harnesses/historical-corpus/`, `harnesses/ethernaut-external/` and
`research/discovery/` are BLACKHEART's own vulnerable/guarded models used to
validate the engine. They are not third-party protocols and produce no bounty
candidate. They are listed so the inventory is complete and nobody mistakes a
fixture result for a target result.

## 4. Blocker: the git-ignored private evidence

`research/private/*` is excluded by `.gitignore` and **is empty in this
workspace**. That is where the detailed ledgers for Hyperliquid, Twyne, the
authorization registry and the reference engagement were kept. Consequences:

* The Hyperliquid "FALSIFIED" and Twyne "FALSIFIED / NEEDS_MORE_EVIDENCE"
  conclusions are **recorded claims I could not re-verify from evidence in this
  workspace**. Both harnesses are committed and both `fetch.sh` scripts re-create
  the targets from public git, so both *are* re-runnable — I did not re-run them
  in this mission (see `REJECTION_REASONS.md` §4 for why, and
  `FINAL_REPORT.md` §13 for it as the top next step).
* No Twyne or Hyperliquid finding can be promoted or reclassified on this
  mission's evidence, because the supporting evidence is not here.
