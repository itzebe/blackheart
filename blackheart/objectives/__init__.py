"""Attacker objective engine (mission section 2A).

Before reviewing any individual function, the engine enumerates *what an attacker
wants* against a target. Objectives are generated from a target profile (a
description of the system's entry points, trust boundaries, and assets), not from
a list of known CVEs -- so the search is not limited to documented checklists.

Each objective is expanded into attacker capabilities, preconditions, assets at
risk, entry points, trust boundaries, the invariant it would violate, a candidate
attack sequence, and a safe place to test it.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..models import Objective
from ..mindset import apply_lens, frame_rationale

# --------------------------------------------------------------------------- #
# Target profile
# --------------------------------------------------------------------------- #

@dataclass
class TargetProfile:
    """A structured description of the system under review."""

    name: str
    kind: str = "smart-contract"          # smart-contract | web | api | infra | mobile
    assets: list[str] = field(default_factory=list)          # valuable things
    entry_points: list[str] = field(default_factory=list)    # external surfaces
    trust_boundaries: list[str] = field(default_factory=list)
    roles: list[str] = field(default_factory=list)           # actors / privileges
    external_deps: list[str] = field(default_factory=list)   # oracles, bridges, etc.
    notes: str = ""


# --------------------------------------------------------------------------- #
# Objective catalogues
# --------------------------------------------------------------------------- #

# Category -> (title, description, capabilities, preconditions, invariant)
_OBJECTIVE_CATALOG: dict[str, dict] = {
    "asset-theft": {
        "title": "Steal or withdraw assets without authorization",
        "description": "Extract value from the system without a valid right to it.",
        "capabilities": ["call public functions", "supply arbitrary calldata", "be an unprivileged account"],
        "preconditions": ["a withdrawal/transfer path exists", "the caller check can be bypassed or spoofed"],
        "invariant": "no actor can increase their own asset balance without paying in equal value",
    },
    "unbacked-debt": {
        "title": "Create unbacked debt or credit",
        "description": "Mint credit/liabilities that are not backed by real collateral.",
        "capabilities": ["open positions", "manipulate reported collateral", "sequence calls"],
        "preconditions": ["collateral accounting reads attacker-influenced state"],
        "invariant": "outstanding credit never exceeds properly backed collateral",
    },
    "auth-bypass": {
        "title": "Bypass authentication or authorization",
        "description": "Reach a protected operation without the required privilege.",
        "capabilities": ["craft requests", "replay tokens", "omit or forge credentials"],
        "preconditions": ["a privileged entry point exists", "the check is on the wrong dimension"],
        "invariant": "protected state changes only through an authorized caller",
    },
    "privilege-escalation": {
        "title": "Escalate privileges",
        "description": "Turn a low-privilege position into an owner/admin position.",
        "capabilities": ["hold a low role", "trigger role transitions"],
        "preconditions": ["role transitions exist with weak gating"],
        "invariant": "roles only change through authorized, intended transitions",
    },
    "accounting-manipulation": {
        "title": "Manipulate accounting or settlement",
        "description": "Desynchronise internal bookkeeping from real balances.",
        "capabilities": ["deposit/withdraw", "donate", "trigger accrual"],
        "preconditions": ["accounting mixes external balances with internal shares"],
        "invariant": "internal accounting equals redeemable external value",
    },
    "replay-forgery": {
        "title": "Replay or forge authorization",
        "description": "Reuse or fabricate a signature/permit to act twice.",
        "capabilities": ["observe signed messages", "resubmit transactions"],
        "preconditions": ["signatures lack a nonce, domain, or chain binding"],
        "invariant": "each authorization is usable exactly once for its intended operation",
    },
    "signature-bypass": {
        "title": "Bypass signature verification",
        "description": "Make an invalid signature verify as valid.",
        "capabilities": ["supply arbitrary (v,r,s)", "choose the message"],
        "preconditions": ["verification uses ecrecover without malleability checks"],
        "invariant": "only a signature from the true key authorizes the action",
    },
    "state-inconsistency": {
        "title": "Cause inconsistent contract state",
        "description": "Leave state partially updated or mutually contradictory.",
        "capabilities": ["cause reverts mid-operation", "reenter", "use callbacks"],
        "preconditions": ["state updates are not atomic across a callback"],
        "invariant": "failed operations leave no partially committed state",
    },
    "oracle-manipulation": {
        "title": "Manipulate collateral valuations",
        "description": "Move a price feed so the system mis-values collateral.",
        "capabilities": ["trade on the underlying venue", "flash-borrow", "time the read"],
        "preconditions": ["valuation trusts a spot price or a single venue"],
        "invariant": "valuations reflect manipulation-resistant prices",
    },
    "rounding-precision": {
        "title": "Exploit rounding or precision differences",
        "description": "Amplify a rounding error across repeated conversions.",
        "capabilities": ["perform many small operations", "choose decimals"],
        "preconditions": ["share math rounds in the attacker's favour on one side"],
        "invariant": "no sequence of conversions yields net value creation",
    },
    "liquidation-bypass": {
        "title": "Circumvent liquidation or risk controls",
        "description": "Avoid liquidation when unhealthy, or liquidate a healthy position.",
        "capabilities": ["time transactions", "manipulate the health metric"],
        "preconditions": ["health check is manipulable or off-by-one"],
        "invariant": "liquidation only seizes genuinely unhealthy positions",
    },
    "cross-protocol-trust": {
        "title": "Exploit trust between external protocols",
        "description": "Abuse an integration where a peer is trusted blindly.",
        "capabilities": ["control or impersonate a peer", "return hostile data"],
        "preconditions": ["a callback/return value from a peer is trusted"],
        "invariant": "no external peer can cause unauthorized state or value change",
    },
    "info-disclosure": {
        "title": "Obtain unauthorized access to protected information",
        "description": "Read data that should be restricted to other principals.",
        "capabilities": ["enumerate identifiers", "access endpoints directly"],
        "preconditions": ["object-level authorization is missing"],
        "invariant": "protected data is only readable by its owner",
    },
    "ordering-timing": {
        "title": "Manipulate state through transaction ordering or timing",
        "description": "Exploit mempool ordering, deadlines, or timing windows.",
        "capabilities": ["front/back-run", "choose block position", "delay"],
        "preconditions": ["an operation depends on order or an expiry that can be raced"],
        "invariant": "outcomes do not depend on attacker-controlled ordering",
    },
    "cross-contract": {
        "title": "Exploit cross-contract interactions",
        "description": "Compose multiple contracts to violate an invariant.",
        "capabilities": ["deploy helper contracts", "chain calls"],
        "preconditions": ["two contracts share state or trust assumptions"],
        "invariant": "composed interactions preserve each contract's invariants",
    },
    "callback-reentrancy": {
        "title": "Re-enter through a callback before state is finalised",
        "description": "Exploit an external call/callback that runs before state updates commit.",
        "capabilities": ["supply a hostile callback target", "reenter the calling contract"],
        "preconditions": ["an external call happens before effects are written"],
        "invariant": "an external callback cannot observe or act on partially-updated state",
    },
    "access-control": {
        "title": "Call a privileged operation without the required role",
        "description": "Reach an owner/admin-gated operation as an unprivileged caller.",
        "capabilities": ["call public functions", "supply arbitrary calldata"],
        "preconditions": ["a privileged operation exists with weak or missing gating"],
        "invariant": "privileged state changes only through an authorized caller",
    },
}

# Keyword -> objective categories, used to select relevant objectives per target.
_KIND_DEFAULTS: dict[str, list[str]] = {
    "smart-contract": [
        "asset-theft", "unbacked-debt", "auth-bypass", "accounting-manipulation",
        "replay-forgery", "signature-bypass", "state-inconsistency", "oracle-manipulation",
        "rounding-precision", "liquidation-bypass", "cross-protocol-trust",
        "ordering-timing", "cross-contract", "callback-reentrancy", "access-control",
    ],
    "web": ["auth-bypass", "privilege-escalation", "info-disclosure", "state-inconsistency", "ordering-timing"],
    "api": ["auth-bypass", "privilege-escalation", "info-disclosure", "replay-forgery", "ordering-timing"],
    "infra": ["auth-bypass", "privilege-escalation", "info-disclosure"],
    "mobile": ["auth-bypass", "info-disclosure", "replay-forgery", "signature-bypass"],
}


def available_categories() -> list[str]:
    return sorted(_OBJECTIVE_CATALOG)


def _categories_for(profile: TargetProfile) -> list[str]:
    cats = list(_KIND_DEFAULTS.get(profile.kind, _KIND_DEFAULTS["smart-contract"]))
    text = " ".join(
        [profile.name, profile.notes, *profile.assets, *profile.external_deps]
    ).lower()
    keyword_map = {
        "oracle": "oracle-manipulation",
        "price": "oracle-manipulation",
        "bridge": "cross-protocol-trust",
        "vault": "accounting-manipulation",
        "share": "rounding-precision",
        "aToken": "accounting-manipulation",
        "wrapper": "accounting-manipulation",
        "signature": "signature-bypass",
        "permit": "replay-forgery",
        "liquidation": "liquidation-bypass",
        "collateral": "unbacked-debt",
        "upgrade": "privilege-escalation",
        "proxy": "privilege-escalation",
        "callback": "callback-reentrancy",
        "hook": "callback-reentrancy",
        "reentran": "callback-reentrancy",
        "flashloan": "callback-reentrancy",
        "owner": "access-control",
        "admin": "access-control",
        "role": "access-control",
        "privileg": "access-control",
    }
    for kw, cat in keyword_map.items():
        if kw.lower() in text and cat not in cats:
            cats.append(cat)
    return cats


def _priority_for(category: str, profile: TargetProfile) -> int:
    """Rank objectives by potential impact and attacker accessibility."""
    high_impact = {"asset-theft", "unbacked-debt", "accounting-manipulation", "signature-bypass"}
    medium = {"oracle-manipulation", "cross-protocol-trust", "privilege-escalation",
              "liquidation-bypass", "callback-reentrancy", "access-control"}
    base = 90 if category in high_impact else 70 if category in medium else 50
    # Assets mentioning funds push the priority up.
    if any(a.lower() in {"funds", "collateral", "shares", "tokens", "eth"} for a in profile.assets):
        base += 5
    return base


def generate_objectives(profile: TargetProfile) -> list[Objective]:
    """Generate attacker objectives for a target profile, highest priority first."""
    objectives: list[Objective] = []
    for i, cat in enumerate(_categories_for(profile)):
        spec = _OBJECTIVE_CATALOG[cat]
        lens = apply_lens(cat, texts=(spec["title"], spec["description"],
                                      spec["invariant"], *spec["capabilities"],
                                      *profile.assets, *profile.trust_boundaries))
        obj = Objective(
            obj_id=f"{profile.name}:{cat}",
            title=spec["title"],
            category=cat,
            description=spec["description"],
            attacker_capabilities=list(spec["capabilities"]),
            preconditions=list(spec["preconditions"]),
            assets_at_risk=list(profile.assets),
            entry_points=list(profile.entry_points),
            trust_boundaries=list(profile.trust_boundaries),
            expected_invariant=spec["invariant"],
            attack_sequence=[],
            safe_environment=(
                "local fork / anvil / isolated test deployment; never production"
            ),
            priority=_priority_for(cat, profile),
            rationale=frame_rationale(
                f"Category '{cat}' is applicable to a {profile.kind} target with "
                f"assets {profile.assets or '[unspecified]'}.",
                cat,
                texts=(spec["title"], spec["description"], spec["invariant"],
                       *spec["capabilities"], *profile.assets,
                       *profile.trust_boundaries),
            ),
            attacker_outcome=lens.outcome,
            attacker_levers=list(lens.levers),
        )
        objectives.append(obj)
    objectives.sort(key=lambda o: (-o.priority, o.category))
    return objectives
