"""Interrogation: turn what the code claims into claims, then try to break them.

Every other engine here starts from a *suspicion* (a rule matched, a class is
modelled) and looks for a witness. This one starts from the opposite direction:
it reads the code's own promises and tries to falsify each one.

A claim is something the source asserts, explicitly or by structure:

* "only an authorized caller can reach this function"
* "every transfer conserves supply"
* "this loop terminates"
* "state is consistent across an external call"
* "initialization happens once"

Each claim is then attacked. The result is never "clean": it is one of

* ``FALSIFIED`` -- a concrete reason the claim does not hold, at ``file:line``;
* ``SURVIVED`` -- this specific check found no counterexample, together with
  what the check could not see;
* ``UNTESTABLE`` -- the claim cannot be decided from the source that was read.

That third state is the point. A claim that is neither broken nor bounded is a
blind spot, and it is written down instead of being quietly dropped. This is the
same discipline ``assure`` applies to searches, applied to assumptions.

Nothing here executes the target: every verdict names its method and its limit,
because a static "survived" is not a proof and must never be read as one.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Iterable, Optional

FALSIFIED = "FALSIFIED"
SURVIVED = "SURVIVED"
UNTESTABLE = "UNTESTABLE"

#: Patterns that mean "the caller was authenticated" in a Solidity function.
#: A bare `msg.sender` is *not* one: `balanceOf[msg.sender]` is the subject of
#: the operation, not a check on it. Counting it as a guard hid the public
#: withdrawal in the very first fixture this engine ran against.
_AUTH_PATTERNS = (
    r"only\w*(owner|admin|role|governance|authoriz|minter|keeper|operator)",
    r"require\s*\(\s*_?msg\.?sender\(?\)?\s*==",
    r"if\s*\(\s*_?msg\.?sender\(?\)?\s*!=",
    r"_checkrole|hasrole|_checkowner|requiresauth|authority\.cancall|isauthorized",
)


def _solidity_guard(func) -> bool:
    """Does this function actually check *who* is calling?"""
    if func.modifiers:
        return True
    body = func.body
    return any(re.search(pattern, body, re.IGNORECASE) for pattern in _AUTH_PATTERNS)

#: Tokens that mean "the origin was authenticated" in a Substrate dispatchable.
#: A bare `ensure!` is *not* one of them: `ensure!(amount > 0)` is a range check,
#: and counting it as authorization would hide exactly the bug this looks for.
_ORIGIN_TOKENS = (
    "ensure_signed", "ensure_root", "ensure_origin", "ensure_none",
    "ensure_signed_or_root", "forceorigin", "nopermission", "badorigin",
    "has_role(", "signedby", "ensure_authorized", "from_runtime_origin",
)

#: Any `ensure_<name>(...)` call is a guard in FRAME's own convention, and pallets
#: use plenty of them: `ensure_sudo`, `ensure_psm_admin`, `ensure_eth_signed`,
#: `ensure_non_contract_if_signed`. A fixed name list missed all of those and
#: reported pallet-sudo's `sudo` as unguarded -- the single worst false positive
#: this check can produce, because it is the one call that must never be open.
#: `ensure!` is a macro and is deliberately not matched.
_ORIGIN_GUARD_CALL = re.compile(r"\bensure_[a-z0-9_]+\s*\(", re.IGNORECASE)

#: An `ensure!` that compares an identity, which *is* an authorization check.
_IDENTITY_ENSURE = re.compile(
    r"ensure!\([^;]{0,160}?(origin|caller|sender|who|admin|owner|account|signer)",
    re.IGNORECASE,
)


def _rust_origin_guard(body: str) -> bool:
    lower = body.lower()
    if any(token in lower for token in _ORIGIN_TOKENS):
        return True
    if _ORIGIN_GUARD_CALL.search(body):
        return True
    return _IDENTITY_ENSURE.search(body) is not None

_WRITE = re.compile(r"[A-Za-z_][\w.\[\]]*\s*(\+=|-=|\*=|/=|=)(?!=)")
_EXTERNAL_CALL = re.compile(
    r"\.call\{|\.call\(|\.delegatecall\(|\.send\(|\.transfer\(|\.staticcall\(|"
    r"\bI[A-Z]\w*\([^)]*\)\.\w+\("
)


@dataclass(frozen=True)
class Claim:
    key: str
    subject: str
    statement: str
    location: str
    question: str


@dataclass(frozen=True)
class Verdict:
    claim: Claim
    status: str
    method: str
    evidence: str = ""
    counterexample: str = ""
    blind_spot: str = ""

    def as_dict(self) -> dict:
        return {
            "claim": self.claim.statement,
            "subject": self.claim.subject,
            "location": self.claim.location,
            "status": self.status,
            "method": self.method,
            "evidence": self.evidence,
            "counterexample": self.counterexample,
            "blind_spot": self.blind_spot,
            "question": self.claim.question,
        }


def _first_line(text: str, pattern: str, width: int = 120) -> Optional[str]:
    m = re.search(pattern, text)
    if not m:
        return None
    start = max(0, m.start() - 30)
    return " ".join(text[start:start + width].split())


# --------------------------------------------------------------------------- #
# Solidity claims
# --------------------------------------------------------------------------- #
def _solidity_claims(report) -> list[Verdict]:
    verdicts: list[Verdict] = []
    for contract in report.contracts:
        for func in contract.functions:
            if not (func.externally_callable and func.state_changing):
                continue
            location = f"{contract.path}:{func.line}"
            guarded = _solidity_guard(func)
            claim = Claim(
                key=f"authorization:{contract.name}.{func.name}",
                subject=f"{contract.name}.{func.name}",
                statement=f"only an authorized caller can change state through {func.name}",
                location=location,
                question=(
                    f"What stops an unprivileged account from calling {func.name} "
                    "and changing state?"
                ),
            )
            if not guarded:
                verdicts.append(
                    Verdict(
                        claim=claim,
                        status=FALSIFIED,
                        method="static: externally callable, state-changing, no guard token",
                        evidence=_first_line(func.body, r"\w+") or func.signature,
                        counterexample=(
                            f"any account can call {func.name} and reach "
                            f"`{' '.join(func.body.split())[:80]}`"
                        ),
                        blind_spot=(
                            "an internal modifier this scanner does not resolve could "
                            "still gate the function; check the modifier body"
                        ),
                    )
                )
            else:
                verdicts.append(
                    Verdict(
                        claim=claim,
                        status=SURVIVED,
                        method="static: guard token present in modifiers or body",
                        evidence=", ".join(func.modifiers) or "guard token in body",
                        blind_spot=(
                            "a guard that checks the wrong dimension (a role that can be "
                            "self-granted, a signature without a nonce) passes this check"
                        ),
                    )
                )

            # Loop termination.
            loop = _first_line(func.body, r"\b(while|for)\s*\(")
            if loop:
                unbounded = re.search(r"while\s*\(\s*true\s*\)", func.body) or re.search(
                    r"for\s*\([^;]*;[^;]*;\s*[^)]*\.push\(", func.body
                )
                verdicts.append(
                    Verdict(
                        claim=Claim(
                            key=f"termination:{contract.name}.{func.name}",
                            subject=f"{contract.name}.{func.name}",
                            statement=f"loops in {func.name} terminate within the block gas limit",
                            location=location,
                            question=(
                                f"Can I grow the input until the loop in {func.name} "
                                "exceeds the block gas limit?"
                            ),
                        ),
                        status=FALSIFIED if unbounded else UNTESTABLE,
                        method="static: loop shape inspection",
                        evidence=loop,
                        counterexample="a loop whose bound grows inside its own body" if unbounded else "",
                        blind_spot=(
                            "a loop bounded by a storage array is only safe if the array "
                            "cannot be grown by an attacker; that is a different check"
                        ),
                    )
                )

            # Reentrancy ordering.
            ext = _EXTERNAL_CALL.search(func.body)
            if ext:
                write = _WRITE.search(func.body)
                before = write is not None and write.start() < ext.start()
                verdicts.append(
                    Verdict(
                        claim=Claim(
                            key=f"ordering:{contract.name}.{func.name}",
                            subject=f"{contract.name}.{func.name}",
                            statement=f"state is written before any external call in {func.name}",
                            location=location,
                            question=(
                                f"What can the callee do to {contract.name}'s state "
                                f"before {func.name} finishes writing it?"
                            ),
                        ),
                        status=FALSIFIED if not before else SURVIVED,
                        method="static: first write offset vs first external call offset",
                        evidence=" ".join(func.body[ext.start():ext.start() + 90].split()),
                        counterexample="" if before else "external call precedes the first state write",
                        blind_spot=(
                            "reentrancy through a second contract, a callback hook, or a "
                            "token with transfer hooks is not visible here"
                        ),
                    )
                )

        # Value conservation, per contract.
        mints = [
            f for f in contract.functions
            if re.search(r"_mint\(|totalSupply\s*\+=", f.body) and f.externally_callable
        ]
        burns = [
            f for f in contract.functions
            if re.search(r"_burn\(|totalSupply\s*-=", f.body) and f.externally_callable
        ]
        if mints or burns:
            guarded_mint = all(_solidity_guard(f) for f in mints)
            verdicts.append(
                Verdict(
                    claim=Claim(
                        key=f"conservation:{contract.name}",
                        subject=contract.name,
                        statement=f"external calls to {contract.name} conserve total supply",
                        location=f"{contract.path}:{contract.line}",
                        question=(
                            f"Who can mint or burn {contract.name}'s supply, and what do "
                            "they pay for it?"
                        ),
                    ),
                    status=FALSIFIED if not guarded_mint else SURVIVED,
                    method="static: mint/burn reachability from an external function",
                    evidence=", ".join(f.name for f in (mints + burns)[:6]),
                    counterexample=(
                        "an externally callable mint with no authorization token"
                        if not guarded_mint else ""
                    ),
                    blind_spot=(
                        "supply can also drift through accounting that is not a mint/burn "
                        "(a fee taken from a balance, a rounding direction)"
                    ),
                )
            )

        # Initialization.
        for func in contract.functions:
            if not re.match(r"init|initialize|init_", func.name, re.I):
                continue
            guarded = bool(func.modifiers) or re.search(
                r"initialized|initializer|_disableInitializers", func.body
            )
            verdicts.append(
                Verdict(
                    claim=Claim(
                        key=f"initialization:{contract.name}.{func.name}",
                        subject=f"{contract.name}.{func.name}",
                        statement=f"{func.name} can only succeed once",
                        location=f"{contract.path}:{func.line}",
                        question=f"Can I call {func.name} again and re-own the contract?",
                    ),
                    status=SURVIVED if guarded else FALSIFIED,
                    method="static: initializer guard token",
                    evidence=_first_line(func.body, r"initializ\w*|onlyInitializing") or "",
                    counterexample="" if guarded else "no initialized flag or initializer modifier",
                    blind_spot=(
                        "a guard that can be reset, or an implementation left uninitialized "
                        "behind a proxy, is not visible here"
                    ),
                )
            )
    return verdicts


# --------------------------------------------------------------------------- #
# Rust / Substrate claims
# --------------------------------------------------------------------------- #
def _rust_claims(report) -> list[Verdict]:
    verdicts: list[Verdict] = []
    for module in report.modules:
        for func in module.dispatchables:
            location = f"{module.path}:{func.line}"
            body = func.body
            lower = body.lower()

            guarded = _rust_origin_guard(body)
            verdicts.append(
                Verdict(
                    claim=Claim(
                        key=f"authorization:{module.name}.{func.name}",
                        subject=f"{module.name}.{func.name}",
                        statement=f"only an authorized origin can call dispatchable {func.name}",
                        location=location,
                        question=(
                            f"What stops any signed account from calling {func.name}?"
                        ),
                    ),
                    status=SURVIVED if guarded else FALSIFIED,
                    method="static: origin/signature/permission token in the dispatchable body",
                    evidence=_first_line(body, r"ensure_\w+|ensure!") or "",
                    counterexample="" if guarded else "no origin check in the dispatchable body",
                    blind_spot=(
                        "a check on the wrong dimension (a caller who can self-grant the "
                        "role, a signature without a nonce or domain) passes this check"
                    ),
                )
            )

            panic = _first_line(body, r"\.unwrap\(\)|\.expect\(|panic!|todo!|unimplemented!")
            verdicts.append(
                Verdict(
                    claim=Claim(
                        key=f"no-panic:{module.name}.{func.name}",
                        subject=f"{module.name}.{func.name}",
                        statement=f"dispatchable {func.name} cannot be made to panic",
                        location=location,
                        question=(
                            f"Can I make {func.name} panic with an input any signed "
                            "account can supply?"
                        ),
                    ),
                    status=FALSIFIED if panic else SURVIVED,
                    method="static: panic-capable token scan",
                    evidence=panic or "",
                    counterexample=panic or "",
                    blind_spot=(
                        "a panic inside a called function, a slice index, or an arithmetic "
                        "overflow in debug builds is not visible from this body"
                    ),
                )
            )

            iteration = _first_line(body, r"(\.|::)(iter|iter_keys|iter_values)\(\)|for\s+\w+\s+in\s+Self::")
            verdicts.append(
                Verdict(
                    claim=Claim(
                        key=f"bounded-work:{module.name}.{func.name}",
                        subject=f"{module.name}.{func.name}",
                        statement=f"the work in {func.name} is bounded independently of stored state",
                        location=location,
                        question=(
                            f"Can I grow stored state until {func.name} exceeds the block weight?"
                        ),
                    ),
                    status=FALSIFIED if iteration else SURVIVED,
                    method="static: storage iteration in a dispatchable",
                    evidence=iteration or "",
                    counterexample=iteration or "",
                    blind_spot=(
                        "a loop over a bounded vector still depends on the bound chosen at "
                        "write time; check that the bound is enforced on insert"
                    ),
                )
            )

            verdicts.append(
                Verdict(
                    claim=Claim(
                        key=f"weighted:{module.name}.{func.name}",
                        subject=f"{module.name}.{func.name}",
                        statement=f"dispatchable {func.name} declares the weight it can consume",
                        location=location,
                        question=f"Can I make {func.name} cost more than it declares?",
                    ),
                    status=SURVIVED if func.weight else FALSIFIED,
                    method="static: #[pallet::weight] annotation",
                    evidence=func.weight or "",
                    counterexample="" if func.weight else "no weight annotation",
                    blind_spot=(
                        "a declared weight is a claim about the worst case; it is only true "
                        "if the weight function matches the code path"
                    ),
                )
            )
    return verdicts


def interrogate(path: str, language: str = "auto") -> tuple[list[Verdict], str, tuple[str, ...]]:
    """Derive the claims a tree makes and attempt to falsify each one.

    Returns ``(verdicts, language, errors)``. ``errors`` is what the scanner
    could not read: a claim derived from a partial surface is weaker, and the
    caller must be able to say so.
    """
    from .ingest import detect_language

    resolved = language
    if resolved == "auto":
        resolved = detect_language(path)

    if resolved == "rust":
        from .ingest.rust import ingest_rust

        report = ingest_rust(path)
        return _rust_claims(report), "rust", report.errors
    if resolved == "solidity":
        from .ingest.solidity import ingest

        report = ingest(path)
        return _solidity_claims(report), "solidity", report.errors
    from .ingest import language_census

    census = language_census(path)
    if census:
        found = ", ".join(f"{n} {lang}" for lang, n in sorted(census.items()))
        return [], resolved, (
            f"ambiguous tree ({found}); pass --language solidity or --language rust "
            "to interrogate one, then the other",
        )
    return [], resolved, (f"no Solidity or Rust source found under {path!r}",)


def summarise(verdicts: Iterable[Verdict]) -> dict:
    counts = {FALSIFIED: 0, SURVIVED: 0, UNTESTABLE: 0}
    for verdict in verdicts:
        counts[verdict.status] = counts.get(verdict.status, 0) + 1
    return counts


def as_dict(verdicts: list[Verdict], language: str, errors: tuple[str, ...]) -> dict:
    return {
        "language": language,
        "claims": len(verdicts),
        "summary": summarise(verdicts),
        "errors": list(errors),
        "verdicts": [v.as_dict() for v in verdicts],
        "discipline": (
            "SURVIVED means this check found no counterexample. It is not a proof, "
            "and each verdict names what it could not see."
        ),
    }


def render_markdown(verdicts: list[Verdict], language: str, errors: tuple[str, ...]) -> str:
    counts = summarise(verdicts)
    lines = ["# Interrogation ledger", ""]
    lines.append(f"- language: {language}")
    lines.append(f"- claims tested: {len(verdicts)}")
    lines.append(f"- falsified: {counts.get(FALSIFIED, 0)}")
    lines.append(f"- survived (within this check): {counts.get(SURVIVED, 0)}")
    lines.append(f"- untestable: {counts.get(UNTESTABLE, 0)}")
    lines.append("")

    falsified = [v for v in verdicts if v.status == FALSIFIED]
    if falsified:
        lines.append("## Falsified claims")
        lines.append("")
        for v in falsified:
            lines.append(f"### {v.claim.statement}")
            lines.append("")
            lines.append(f"- location: `{v.claim.location}`")
            lines.append(f"- method: {v.method}")
            lines.append(f"- evidence: `{v.evidence}`")
            lines.append(f"- counterexample: {v.counterexample}")
            lines.append(f"- blind spot: {v.blind_spot}")
            lines.append(f"- question: {v.claim.question}")
            lines.append("")

    survived = [v for v in verdicts if v.status == SURVIVED]
    if survived:
        lines.append("## Claims that survived this check")
        lines.append("")
        lines.append("| claim | location | method | could not see |")
        lines.append("|---|---|---|---|")
        for v in survived:
            lines.append(
                f"| {v.claim.statement} | {v.claim.location} | {v.method} | {v.blind_spot} |"
            )
        lines.append("")

    untestable = [v for v in verdicts if v.status == UNTESTABLE]
    if untestable:
        lines.append("## Claims this scan could not decide")
        lines.append("")
        for v in untestable:
            lines.append(f"- {v.claim.statement} ({v.claim.location}) — {v.blind_spot}")
        lines.append("")

    if errors:
        lines.append("## What the scanner could not read")
        lines.append("")
        for error in errors:
            lines.append(f"- {error}")
        lines.append("")

    lines.append(
        "> A falsified claim is a lead, not a finding: it names where the code "
        "does not do what it says, and the next step is a reproduction under scope."
    )
    lines.append("")
    return "\n".join(lines)
