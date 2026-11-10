"""Attacker objective engine.

Given a target description, generate the *attacker objectives* before reviewing
individual functions. An objective is a goal an adversary wants to achieve, not a
finding. Each objective carries the capabilities, preconditions, assets at risk,
entry points, trust boundaries, the invariant it would violate, a candidate attack
sequence, and the safe environment in which it should be tested.

The catalogue below is deliberately broader than any published checklist; the
goal is to make the attacker's options explicit and testable.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from typing import Iterable, Optional


@dataclass
class Objective:
    id: str
    goal: str
    category: str
    attacker_capabilities: list[str]
    preconditions: list[str]
    assets_at_risk: list[str]
    entry_points: list[str]
    trust_boundaries: list[str]
    invariant: str
    attack_sequence: list[str]
    safe_environment: str
    impact_if_broken: str

    def to_dict(self) -> dict:
        return asdict(self)


#: The full objective catalogue. ``entry_points`` are templated placeholders the
#: analysis phase fills in from the attack-surface map.
CATALOGUE: list[Objective] = [
    Objective(
        "OBJ-01", "Steal or withdraw assets without authorization", "asset-theft",
        ["unprivileged account", "ability to call public entry points"],
        ["an entry point that moves value", "value is held by the contract/system"],
        ["custodied funds", "user balances", "protocol reserves"],
        ["withdraw", "redeem", "transfer", "sweep", "burn"],
        ["caller identity", "ownership/role checks", "share accounting"],
        "No value leaves the system without a matching, authorized debit.",
        ["obtain a minimal position", "call the value-moving entry point with crafted args",
         "observe whether balance increases beyond entitlement"],
        "local fork / isolated test deployment with test accounts",
        "Direct loss of funds.",
    ),
    Objective(
        "OBJ-02", "Create unbacked debt or credit", "accounting",
        ["ability to open positions", "control of collateral or price input"],
        ["borrow/mint entry point", "collateral valuation is attacker-influenced or stale"],
        ["debt ledger", "credit ledger", "solvency of the system"],
        ["borrow", "mint", "open", "lever", "deposit-as-collateral"],
        ["collateral valuation", "debt accounting", "oracle"],
        "Outstanding credit never exceeds properly valued collateral.",
        ["deposit minimal collateral", "borrow up to the limit", "manipulate the valuation",
         "borrow again", "check whether debt exceeds collateral value"],
        "local fork with a controllable oracle mock",
        "System becomes insolvent; bad debt socialised.",
    ),
    Objective(
        "OBJ-03", "Bypass authentication or authorization", "access-control",
        ["unprivileged account", "knowledge of privileged function selectors"],
        ["a privileged function exists", "the check is present but weak or missing"],
        ["privileged operations", "admin-only state"],
        ["admin", "owner", "setter", "pause", "upgrade", "initialize"],
        ["msg.sender checks", "role membership", "initializer guards"],
        "Privileged state can only be changed by an authorized principal.",
        ["enumerate privileged functions", "call each from an unprivileged account",
         "look for missing or bypassable modifiers", "check initializer re-entry"],
        "local deployment, test accounts only",
        "Full compromise of the privileged surface.",
    ),
    Objective(
        "OBJ-04", "Escalate privileges", "access-control",
        ["a low-privilege role", "a path that grants roles"],
        ["role-granting function is reachable or mis-gated"],
        ["role registry", "admin capability"],
        ["grantRole", "setAdmin", "transferOwnership", "acceptOwnership"],
        ["role hierarchy", "two-step ownership handoff"],
        "A principal cannot acquire more authority than it was granted.",
        ["acquire the lowest role", "attempt to grant self a higher role",
         "attempt to claim pending ownership", "verify resulting capabilities"],
        "local deployment, test accounts only",
        "Privilege escalation to admin.",
    ),
    Objective(
        "OBJ-05", "Manipulate accounting or settlement", "accounting",
        ["ability to trigger settlement", "control over ordering"],
        ["settlement path trusts a manipulable quantity"],
        ["ledger balances", "settlement amounts", "fee accounting"],
        ["settle", "claim", "account", "reconcile", "withdraw-fees"],
        ["internal accounting vs external truth", "fee math"],
        "Internal accounting always matches external obligations.",
        ["perform a normal operation", "trigger settlement", "compare internal vs external",
         "repeat to accumulate drift"],
        "local deployment with an instrumented ledger",
        "Theft via accounting drift.",
    ),
    Objective(
        "OBJ-06", "Replay or forge authorization", "signature",
        ["a valid signature (from a test account)", "ability to resubmit it"],
        ["signature-verified entry point"],
        ["signed operations", "nonce/domain state"],
        ["permit", "execute-with-sig", "meta-transaction", "voucher"],
        ["signature domain", "nonce tracking", "chain id"],
        "A signature authorizes exactly one intended operation, once.",
        ["obtain a signature", "execute it", "resubmit the same signature",
         "change parameters and resubmit", "execute on a different domain"],
        "local deployment, test signer",
        "Unauthorized repeated operations.",
    ),
    Objective(
        "OBJ-07", "Bypass signature verification", "signature",
        ["ability to submit arbitrary signatures"],
        ["signature check has malleability or missing-field gaps"],
        ["signed authorization", "protected operations"],
        ["verify", "recover", "ecrecover", "validate"],
        ["signature validation", "recovered signer"],
        "Only a signature from the intended signer authorizes an operation.",
        ["submit a malformed signature", "submit a malleable variant",
         "exploit a missing field (chain id, nonce, address)",
         "use a zero/contract signer"],
        "local deployment",
        "Forged authorization.",
    ),
    Objective(
        "OBJ-08", "Cause inconsistent contract states", "state-machine",
        ["ability to interleave calls", "a reentrancy or callback path"],
        ["a state-changing function with an external call"],
        ["contract state", "user accounting", "protocol invariants"],
        ["deposit", "withdraw", "callback", "onERC*-hook", "flash-call"],
        ["checks-effects-interactions", "reentrancy guards"],
        "State is internally consistent at every observable point.",
        ["enter a function", "re-enter via a callback before state settles",
         "observe inconsistent balances", "extract value from the inconsistency"],
        "local deployment with a malicious mock callback",
        "Theft or permanent state corruption.",
    ),
    Objective(
        "OBJ-09", "Manipulate collateral valuations", "oracle",
        ["ability to trade against the price source", "a position using that collateral"],
        ["the price source is spot, thin, or manipulable"],
        ["collateral value", "borrow limits", "liquidation thresholds"],
        ["price-feed", "oracle-update", "spot-swap", "twap-window"],
        ["oracle trust", "price staleness"],
        "Collateral is valued at a manipulation-resistant price.",
        ["establish a position", "manipulate the price within one transaction",
         "borrow against the inflated value", "restore the price"],
        "local fork with a controllable oracle mock",
        "Under-collateralised debt; bad debt.",
    ),
    Objective(
        "OBJ-10", "Exploit rounding or precision differences", "precision",
        ["ability to make many small operations"],
        ["rounding direction favours the attacker", "no minimum size enforced"],
        ["share/asset accounting", "fee accounting"],
        ["deposit", "withdraw", "convert", "exchange-rate", "shares"],
        ["fixed-point math", "rounding direction"],
        "Rounding never creates value for one party at another's expense.",
        ["deposit 1 unit", "withdraw 1 unit", "repeat across boundaries",
         "check for accumulated drift in the attacker's favour"],
        "local deployment with boundary sizes",
        "Slow value extraction.",
    ),
    Objective(
        "OBJ-11", "Circumvent liquidation or risk controls", "liquidation",
        ["a position near the liquidation threshold"],
        ["the liquidation check can be raced, blocked, or satisfied falsely"],
        ["healthy positions", "liquidator incentives", "protocol solvency"],
        ["liquidate", "health-factor", "seize", "close-factor"],
        ["health check", "liquidation eligibility"],
        "Healthy positions are never seized; unhealthy ones can be.",
        ["open a position", "make it unhealthy", "attempt liquidation",
         "attempt to seize a healthy position", "attempt to block liquidation"],
        "local deployment with controllable prices",
        "Improper seizure or bad debt.",
    ),
    Objective(
        "OBJ-12", "Exploit trust between external protocols", "integration",
        ["control of one side of an integration", "a callback into the other side"],
        ["an integration trusts a caller or return value"],
        ["bridged assets", "external callbacks", "shared accounting"],
        ["onMessage", "callback", "hook", "bridge-receive", "teleport"],
        ["cross-protocol trust", "caller authentication"],
        "An integration trusts only authenticated counterparties.",
        ["forge a callback", "impersonate the counterparty", "inject a malformed message",
         "observe accounting effects"],
        "local deployment with a mock counterparty",
        "Forged cross-protocol actions.",
    ),
    Objective(
        "OBJ-13", "Obtain unauthorized access to protected information", "confidentiality",
        ["network access", "an exposed endpoint or storage path"],
        ["information is stored or transmitted without adequate protection"],
        ["private data", "keys", "internal endpoints"],
        ["api", "debug-endpoint", "storage", "logs", "metrics"],
        ["authorization on data reads", "transport security"],
        "Protected information is readable only by authorized principals.",
        ["enumerate endpoints", "attempt reads without authorization",
         "check for over-permissive responses", "check transport/headers"],
        "authorized test environment with test data only",
        "Disclosure of protected information.",
    ),
    Objective(
        "OBJ-14", "Manipulate state through transaction ordering or timing", "ordering",
        ["ability to front-run / back-run", "mempool visibility"],
        ["an operation whose outcome depends on order or timing"],
        ["auction state", "rate updates", "liquidation", "claim order"],
        ["commit-reveal", "auction", "update", "claim"],
        ["ordering assumptions", "timing windows"],
        "Outcomes do not depend on who observes or orders transactions.",
        ["observe a pending operation", "insert an operation before/after it",
         "compare outcomes", "repeat"],
        "local deployment with explicit ordering control",
        "Value extracted through ordering.",
    ),
    Objective(
        "OBJ-15", "Exploit cross-contract interactions", "composition",
        ["ability to compose calls across contracts", "a shared trust assumption"],
        ["two or more contracts share state or trust"],
        ["composed protocols", "shared liquidity", "shared authorization"],
        ["deposit", "borrow", "callback", "upgrade", "initialize"],
        ["composability trust", "shared invariants"],
        "The composition of two safe contracts is safe.",
        ["set up state in contract A", "interact with contract B",
         "return to A with changed assumptions", "observe a violated invariant"],
        "local deployment with both contracts",
        "Emergent vulnerability across the composition.",
    ),
]


def generate(target: str, categories: Optional[Iterable[str]] = None,
             entry_points: Optional[list[str]] = None) -> list[Objective]:
    """Return objectives relevant to ``target``.

    ``entry_points`` (from the attack-surface map) are substituted into each
    objective so the output is concrete rather than generic.
    """
    cats = set(categories) if categories else None
    out: list[Objective] = []
    for obj in CATALOGUE:
        if cats and obj.category not in cats:
            continue
        o = Objective(**obj.to_dict())
        if entry_points:
            o.entry_points = entry_points
        out.append(o)
    return out


def to_json(objectives: list[Objective]) -> str:
    return json.dumps(
        {"target": None, "objectives": [o.to_dict() for o in objectives]},
        indent=2,
    )


def render(objectives: list[Objective]) -> str:
    lines = []
    for o in objectives:
        lines.append(f"[{o.id}] {o.goal}  ({o.category})")
        lines.append(f"    invariant : {o.invariant}")
        lines.append(f"    entry pts : {', '.join(o.entry_points)}")
        lines.append(f"    sequence  : {' -> '.join(o.attack_sequence)}")
        lines.append(f"    impact    : {o.impact_if_broken}")
        lines.append("")
    return "\n".join(lines)
