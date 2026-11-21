"""Rebuild every candidate record and its gate disposition in this archive.

Each record is assembled from facts already recorded in the repository: the
captured official policy (hashed here, not trusted from prose), the evidence
files, and the deployment facts. The gate then decides the disposition. Nothing
in this script invents a fact; a field that was never established is left empty
and the gate treats it as unverified.

Run from the repository root:

    python3 findings/informational-recovery/build_records.py

It rewrites ``candidates/<ID>/candidate.json`` and ``candidates/<ID>/gate.json``
and prints the disposition table used by ``CANDIDATE_REGISTER.md``.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from blackheart.bounty import CandidateRecord, gate_candidate, sha256_text  # noqa: E402

ARCHIVE = Path(__file__).resolve().parent


def _capture(rel: str) -> tuple[str, str]:
    """Return (text, sha256) of a captured official policy file."""
    text = (ROOT / rel).read_text(encoding="utf-8")
    return text, sha256_text(text)


def _record(**kw) -> CandidateRecord:
    return CandidateRecord(**kw)


def build() -> list[CandidateRecord]:
    uma_text, uma_sha = _capture(
        "research/uma-protocol-03/evidence/bounty_policy_page.txt")
    resupply_text, resupply_sha = _capture(
        "research/resupply/mission01/OFFICIAL_BOUNTY_POLICY.md")
    atlassian_text, atlassian_sha = _capture(
        "research/atlassian-mcp-01/evidence/scope-verification.txt")

    common_uma = dict(
        program="UMA Protocol",
        policy_url="https://docs.uma.xyz/resources/audit-and-bug-bounty-programs",
        policy_verified_at="2026-11-18",
        policy_revision="",
        policy_sha256=uma_sha,
        policy_text=uma_text,
        in_scope_assets=[
            "UMA, Oval or Across smart contracts deployed to mainnet or otherwise "
            "noted as being applicable",
        ],
        out_of_scope_assets=[
            "contracts built on top of the protocol by third-party developers",
            "items listed in an audit report",
            "issues already submitted or already known to the UMA team",
            "any files, modules or libraries other than the in-scope contracts and "
            "offchain bot code",
        ],
        exclusions=[],
        severity_criteria={"model": "OWASP risk rating (Impact x Likelihood)"},
        required_impact=(
            "a vulnerability in a UMA production smart contract deployed to mainnet "
            "or otherwise noted as being applicable"
        ),
        reward_conditions=(
            "Low $250 / Medium $3,000 / High $10,000 / Critical up to $1,000,000 "
            "in $UMA; reports to bugs@umaproject.org with reproduction steps"
        ),
    )

    common_resupply = dict(
        program="Resupply Finance",
        policy_url="https://docs.resupply.finance/faq/bug-bounties",
        policy_verified_at="2026-11-17",
        policy_revision="",
        policy_sha256=resupply_sha,
        policy_text=resupply_text,
        in_scope_assets=["Resupply protocol contracts on Ethereum mainnet"],
        out_of_scope_assets=["front-end-only issues", "already-known vulnerabilities"],
        exclusions=[],
        severity_criteria={"bar": "actual loss of funds or broken liveness"},
        required_impact=(
            "substantial loss of money, a broken liveness condition, or "
            "irreversible loss of funds, with a PoC"
        ),
        reward_conditions=(
            "$1,000 to $250,000; first reporter only; security@resupply.fi"
        ),
    )

    return [
        # ---------------------------------------------------------------- UMA --
        _record(
            candidate_id="UMA-SUPERBOND-01",
            target="UMA",
            component="packages/core/contracts/.../SuperbondEscalationManager.sol",
            demonstrated_impact=(
                "any assertion above superbond resolves false because getPrice() is "
                "never overridden; the disputer takes the honest asserter's bond"
            ),
            attacker_prerequisites=[
                "unprivileged asserter or disputer using the shipped escalation manager",
                "the manager must be deployed by an integrator",
            ],
            reproduction_status="CONFIRMED",
            evidence_refs=[
                "findings/informational-recovery/candidates/UMA-SUPERBOND-01/FINDING.md",
                "findings/informational-recovery/candidates/UMA-SUPERBOND-01/REPRODUCTION.md",
                "findings/informational-recovery/candidates/UMA-SUPERBOND-01/evidence/superbond_attack_run.txt",
                "findings/informational-recovery/candidates/UMA-SUPERBOND-01/evidence/superbond_control_run.txt",
                "findings/informational-recovery/candidates/UMA-SUPERBOND-01/evidence/deployment_check.txt",
            ],
            root_cause=(
                "SuperbondEscalationManager inherits BaseEscalationManager.getPrice(), "
                "which returns 0; OOv3 compares it to numericalTrue (1e18)"
            ),
            affected_deployment="",
            deployment_verified=False,
            asset_scope="out_of_scope",
            vulnerability_class="incorrect-settlement",
            program_severity="",
            impact_meets_policy=None,
            known_or_fixed=False,
            duplicate_check=(
                "one commit since the Feb-2023 rename; absent from the Jan-2023 "
                "OpenZeppelin audit and from public issues/PRs"
            ),
            remediation_check="unfixed at master, verified 2026-11-21",
            reward_available=None,
            expected_payout="",
            policy_sections=[
                "Scope: in scope (deployed to mainnet or otherwise noted as applicable)",
                "Scope: out of scope (files, modules or libraries other than those mentioned)",
                "Scope: out of scope (third-party developer contracts)",
            ],
            research_score=65,
            **common_uma,
        ),
        _record(
            candidate_id="UMA-ANCILLARY-01",
            target="UMA",
            component="packages/core/contracts/common/implementation/AncillaryData.sol",
            demonstrated_impact=(
                "none: the claimed missing-comma defect does not exist; the empty-buffer "
                "branch is handled and is unreachable from compress()"
            ),
            reproduction_status="FALSE_POSITIVE",
            evidence_refs=[
                "research/uma-protocol-04/MISSION04_REPORT.md",
            ],
            root_cause="disproven: constructPrefix handles the empty buffer explicitly",
            asset_scope="in_scope",
            vulnerability_class="delimiter-inconsistency",
            known_or_fixed=False,
            **common_uma,
        ),
        # ----------------------------------------------------------- Resupply --
        _record(
            candidate_id="RESUPPLY-APPROVALS-01",
            target="Resupply",
            component="RedemptionOperator (deployed implementation)",
            demonstrated_impact=(
                "none: the blanket Curve-pool approvals are spendable only by the "
                "legitimate pools, and the handler only pulls from msg.sender"
            ),
            attacker_prerequisites=["a compromised or malicious Curve pool"],
            reproduction_status="NEEDS_MORE_EVIDENCE",
            evidence_refs=["research/resupply/mission03/MISSION03_REPORT.md"],
            root_cause=(
                "the deployed implementation predates the PR #157 approval-narrowing "
                "refactor and was never upgraded"
            ),
            affected_deployment="RedemptionOperator implementation, Ethereum mainnet",
            deployment_verified=True,
            asset_scope="in_scope",
            vulnerability_class="excessive-token-approval",
            program_severity="",
            impact_meets_policy=False,
            known_or_fixed=False,
            duplicate_check="no public report found",
            remediation_check="not upgraded on-chain",
            reward_available=None,
            expected_payout="",
            policy_sections=["Verbatim policy: Scope"],
            research_score=43,
            **common_resupply,
        ),
        _record(
            candidate_id="RESUPPLY-CONST-01",
            target="Resupply",
            component="src/Constants.sol",
            demonstrated_impact=(
                "none: a stale documentation constant; the ERC-1967 proxy slot is "
                "authoritative"
            ),
            reproduction_status="INFORMATIONAL",
            evidence_refs=["research/mission24-resupply-refresh/"],
            root_cause="the constant was not updated when the implementation changed",
            affected_deployment="none (documentation only)",
            deployment_verified=True,
            asset_scope="in_scope",
            vulnerability_class="stale-constant",
            known_or_fixed=False,
            policy_sections=["Verbatim policy: Scope"],
            research_score=20,
            **common_resupply,
        ),
        _record(
            candidate_id="RESUPPLY-A",
            target="Resupply",
            component="liquidateIncentive accounting",
            demonstrated_impact=(
                "a flat 25e18 incentive was paid even on zero-fee bad-debt "
                "liquidations"
            ),
            attacker_prerequisites=["a liquidator calling during a bad-debt event"],
            reproduction_status="CONFIRMED",
            evidence_refs=["research/resupply/mission02/", "research/resupply/mission03/"],
            root_cause="flat incentive not scaled to the fee actually collected",
            affected_deployment="Resupply, Ethereum mainnet",
            deployment_verified=True,
            asset_scope="in_scope",
            vulnerability_class="reward-manipulation",
            impact_meets_policy=True,
            known_or_fixed=True,
            duplicate_check="fix authored 2026-10-16, PR #163 merged 2026-11-17",
            remediation_check="live on-chain since 2026-10-29",
            policy_sections=["Verbatim policy: Exclusions (already known)"],
            **common_resupply,
        ),
        _record(
            candidate_id="RESUPPLY-B",
            target="Resupply",
            component="keeper redemption loop",
            demonstrated_impact="the keeper skipped every Convex-staked pair",
            attacker_prerequisites=["none: a liveness failure"],
            reproduction_status="CONFIRMED",
            evidence_refs=["research/resupply/mission02/"],
            root_cause="maxRedeem(pair) gate returned zero for Convex-staked pairs",
            affected_deployment="Resupply, Ethereum mainnet",
            deployment_verified=True,
            asset_scope="in_scope",
            vulnerability_class="denial-of-service",
            impact_meets_policy=True,
            known_or_fixed=True,
            duplicate_check="fix authored 2026-08-16",
            remediation_check="live on-chain since 2026-08-16",
            policy_sections=["Verbatim policy: Exclusions (already known)"],
            **common_resupply,
        ),
        # ------------------------------------------------------------- Euler --
        _record(
            candidate_id="EULER-DONATE-01",
            target="Euler V1",
            component="EToken.donateToReserves",
            demonstrated_impact=(
                "donateToReserves skipped checkLiquidity, enabling the March-2023 "
                "self-liquidation drain"
            ),
            attacker_prerequisites=["a position with a donateToReserves call path"],
            reproduction_status="CONFIRMED",
            evidence_refs=["harnesses/euler-v1/"],
            root_cause="missing checkLiquidity on the donate path",
            affected_deployment="Euler V1, Ethereum mainnet (2023)",
            deployment_verified=True,
            asset_scope="in_scope",
            vulnerability_class="missing-check",
            impact_meets_policy=True,
            known_or_fixed=True,
            duplicate_check="publicly disclosed exploit, March 2023",
            remediation_check="patched on-chain",
            policy_sections=[],
            program="Euler (Cantina)",
            policy_url="",
            policy_verified_at="",
            policy_sha256="",
        ),
        # -------------------------------------------------------- Hyperliquid --
        _record(
            candidate_id="HYPERLIQUID-BRIDGE-01",
            target="Hyperliquid Arbitrum bridge",
            component="Bridge2",
            demonstrated_impact="",
            reproduction_status="",
            evidence_refs=["harnesses/hyperliquid-bridge/"],
            root_cause="",
            asset_scope="",
            vulnerability_class="bridge-invariant",
            program="Hyperliquid",
            policy_url="",
            policy_verified_at="",
            policy_sha256="",
        ),
        # ------------------------------------------------------------- Twyne --
        _record(
            candidate_id="TWYNE-CV-01",
            target="Twyne",
            component="aave-v3-aToken-wrapper",
            demonstrated_impact="",
            reproduction_status="NEEDS_MORE_EVIDENCE",
            evidence_refs=[],
            root_cause="",
            asset_scope="in_scope",
            vulnerability_class="untrusted-shares-argument",
            program="Twyne (Immunefi)",
            policy_url="https://immunefi.com/bug-bounty/twyne/information/",
            policy_verified_at="2026-11-11",
            policy_sha256=(
                "e5c2d2b40c77a0974636af2c97b515ab916507a360a9849715588bc930f4dc5c"
            ),
            policy_text="",
            policy_sections=["docs/TARGET_REGISTER.md section 1"],
        ),
        # --------------------------------------------------------- Atlassian --
        _record(
            candidate_id="ATLASSIAN-MCP-L1",
            target="Atlassian MCP Server",
            component="https://mcp.atlassian.com",
            demonstrated_impact="",
            reproduction_status="",
            evidence_refs=[],
            root_cause="",
            asset_scope="in_scope",
            vulnerability_class="token-version-confusion",
            program="Atlassian (Bugcrowd)",
            policy_url="https://bugcrowd.com/engagements/atlassian",
            policy_verified_at="2026-11-19T06:04:04Z",
            policy_sha256=atlassian_sha,
            policy_text=atlassian_text,
            in_scope_assets=["Atlassian MCP Server - https://mcp.atlassian.com"],
            out_of_scope_assets=[
                "customer instances",
                "DoS on cloud products",
                "trivial jailbreak prompt injections",
                "GraphQL vulnerabilities",
            ],
            severity_criteria={
                "P1": "$12,000", "P2": "$6,000", "P3": "$325", "P4": "$250",
            },
            required_impact="a qualifying vulnerability in the Atlassian MCP Server",
            reward_conditions="P1 $12,000 / P2 $6,000 / P3 $325 / P4 $250",
            policy_sections=["Targets: Rovo, Rovo Dev and other AI Features"],
        ),
        # -------------------------------------------------------- Fireblocks --
        _record(
            candidate_id="FIREBLOCKS-UB-01",
            target="Fireblocks mpc-lib",
            component="ed25519_algebra.c / ring_pedersen.c / damgard_fujisaki.c",
            demonstrated_impact="",
            reproduction_status="",
            evidence_refs=["research/fireblocks-mpc-lib/"],
            root_cause="",
            asset_scope="",
            vulnerability_class="misaligned-access",
            program="Fireblocks (Bugcrowd)",
            policy_url="",
            policy_verified_at="",
            policy_sha256="",
        ),
    ]


def main() -> int:
    rows = []
    for rec in build():
        out = gate_candidate(rec)
        rec.disposition = out.disposition
        rec.blockers = list(out.blockers)
        rec.reasons = list(out.reasons)
        d = ARCHIVE / "candidates" / rec.candidate_id
        d.mkdir(parents=True, exist_ok=True)
        (d / "candidate.json").write_text(
            json.dumps(rec.to_dict(), indent=2) + "\n", encoding="utf-8")
        (d / "gate.json").write_text(
            json.dumps(out.to_dict(), indent=2) + "\n", encoding="utf-8")
        rows.append((rec.candidate_id, out.disposition, out.determination,
                     out.submission_ready, out.blockers[0] if out.blockers else ""))

    width = max(len(r[0]) for r in rows)
    print(f"{'candidate'.ljust(width)}  {'disposition'.ljust(24)} "
          f"{'determination'.ljust(20)} ready  first blocker")
    for cid, disp, det, ready, blocker in rows:
        print(f"{cid.ljust(width)}  {disp.ljust(24)} {det.ljust(20)} "
              f"{str(ready).ljust(5)}  {blocker}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
