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
from typing import Iterable, Optional

from .ingest.rust_flags import anchor_unbound_writable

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
    # a named guard helper that takes the sender, e.g. _validateDelegatee(_msgSender(), ...).
    # Same rule as the Rust `ensure_<name>` guard: a name list must not miss it.
    r"_\w*(?:validate|authoriz|ensure|only|require)\w*\s*\([^;]{0,120}(?:_msgSender|msg\.?sender)",
)


#: Modifiers that gate *when* or *how often* a function runs, never *who* may
#: call it. Counting any modifier as authorization marked a `whenNotPaused`
#: function SURVIVED -- the same false negative a bare `msg.sender` used to cause.
_NON_AUTH_MODIFIERS = frozenset({
    "nonreentrant", "whennotpaused", "whenpaused", "initializer", "reinitializer",
    "onlyinitializing", "whennotshutdown", "lock", "locked", "whennotlocked",
    "notexpired", "cooldown", "once", "onlyonce",
})

#: A modifier whose name states an authorization rule. The rule is the *prefix*,
#: not a noun allow-list: `onlySlasher`, `onlyKeeper`, `onlyCurator` are all
#: authorization, and a noun list always misses the next one.
_AUTH_MODIFIER = re.compile(
    r"^(?:only|requires?|restricted|auth|guarded|guard|signature|validate)",
    re.IGNORECASE,
)


def _auth_modifier(name: str) -> bool:
    text = re.sub(r"[^a-z0-9]", "", (name or "").split("(")[0].lower())
    return bool(text) and text not in _NON_AUTH_MODIFIERS and bool(_AUTH_MODIFIER.match(text))


def _solidity_guard(func) -> bool:
    """Does this function actually check *who* is calling?"""
    if any(_auth_modifier(m) for m in func.modifiers or ()):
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
def _loop_condition(loop_text: str) -> str:
    """The condition of a ``for``/``while`` header (``i < xs.length``)."""
    match = re.search(r"(for|while)\s*\(", loop_text)
    if not match:
        return ""
    keyword = match.group(1)
    depth, index, start = 1, match.end(), match.end()
    while index < len(loop_text) and depth:
        char = loop_text[index]
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        index += 1
    inner = loop_text[start:index - 1]
    if keyword == "for":
        parts = inner.split(";")
        return parts[1].strip() if len(parts) == 3 else inner.strip()
    return inner.strip()


_LOOP_ARRAY = re.compile(r"([A-Za-z_][\w.]*)\s*\.\s*length\b")
_LOOP_IDENTIFIER = re.compile(r"([A-Za-z_][\w.]*)\s*(?:<|<=|>|>=|!=|==)")


def _state_names(contract) -> set[str]:
    return {str(getattr(var, "name", var)) for var in getattr(contract, "state_vars", ())}


def _growers(contract, name: str) -> list:
    """Functions that can add to or resize the state value ``name``."""
    pattern = re.compile(rf"\b{re.escape(name)}\s*(\.\s*push\s*\(|\.\s*length\s*=|=)")
    return [fn for fn in contract.functions
            if fn.body and pattern.search(fn.body)]


def _loop_growth_verdict(contract, func, loop_text: str):
    """Answer "can I grow this loop's bound?" from what the surface shows.

    The claim used to be ``UNTESTABLE`` for every loop, so one loop anywhere in
    a tree made the whole belief ledger ``UNTESTED`` and no real protocol could
    ever reach a clean verdict. The question is decidable in most cases: a
    caller-supplied array is the caller's own gas, a literal bound is fixed, and
    a storage array is only a third-party DoS when an unguarded function can
    grow it. Only that last case, when the cost was not measured, stays
    undecided -- and it keeps its named blind spot.
    """
    condition = _loop_condition(loop_text)
    state = _state_names(contract)
    if re.search(r"(?:<|<=|>|>=)\s*\d+\b", condition):
        return (SURVIVED,
                "static: literal loop bound",
                "a fixed iteration count can still be expensive if each "
                "iteration makes an external call")
    array = _LOOP_ARRAY.search(condition)
    name = ""
    if array:
        name = str(array.group(1)).split(".")[-1]
    else:
        identifier = _LOOP_IDENTIFIER.search(condition)
        if identifier:
            name = str(identifier.group(1)).split(".")[-1]
    if name and name in state:
        growers = [fn for fn in _growers(contract, name) if fn.name != func.name]
        open_growers = [fn for fn in growers
                        if fn.externally_callable and not _solidity_guard(fn)]
        if open_growers:
            return (UNTESTABLE,
                    "static: loop over a storage value an unguarded function can grow",
                    f"{open_growers[0].name} can grow `{name}` without a guard, and the "
                    "resulting loop cost was not measured")
        return (SURVIVED,
                "static: loop over a storage value whose growth is gated",
                "an owner-gated value is a trust assumption: a compromised or "
                "self-granted role can still grow it")
    if name:
        return (SURVIVED,
                "static: loop over a caller-supplied bound",
                "the caller pays the gas for its own input; a keeper or relayer "
                "forwarding attacker-supplied data bears that cost")
    return (UNTESTABLE, "static: loop shape inspection",
            "the loop bound could not be classified from the surface")


def _solidity_claims(report) -> list[Verdict]:
    from .ingest.deps import is_vendored_path

    verdicts: list[Verdict] = []
    for contract in report.contracts:
        # A vendored dependency is a declaration source, not the target: its
        # test helpers are never deployed, and a claim about one used to keep
        # the whole ledger UNTESTED for every tree that vendors its deps.
        if is_vendored_path(contract.path):
            continue
        for func in contract.functions:
            if not (func.externally_callable and func.state_changing):
                continue
            if not func.body.strip():
                # an interface or abstract declaration reaches no sink; a claim
                # about it is noise, not a lead
                continue
            if func.name in ("receive", "fallback"):
                # receive/fallback are deliberately callable by anyone, so an
                # authorization claim on them is noise. Their value path is
                # covered by the function/flow plans.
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
            inherited = re.search(rf"\bsuper\.{re.escape(func.name)}\s*\(", func.body)
            if inherited and not guarded:
                verdicts.append(
                    Verdict(
                        claim=claim,
                        status=SURVIVED,
                        method="static: the override delegates to the base implementation",
                        evidence=f"super.{func.name}(...)",
                        blind_spot=(
                            "the guard is in the base function, whose body this check "
                            "did not read; confirm it there"
                        ),
                    )
                )
            elif not guarded:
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
                        method="static: authorization-shaped guard in modifiers or body",
                        evidence=(", ".join(m for m in (func.modifiers or ())
                                            if _auth_modifier(m))
                                  or "authorization check in body"),
                        blind_spot=(
                            "a guard that checks the wrong dimension (a role that can be "
                            "self-granted, a signature without a nonce) passes this check"
                        ),
                    )
                )

            # Loop termination. A loop over a parameter array is paid for by the
            # caller's own transaction, not a persistent DoS; only a loop whose
            # bound is a storage array the attacker can grow, or an unbounded
            # loop, is a claim -- otherwise every ordinary loop would make the
            # belief ledger UNTESTED and block an otherwise modelled target.
            loop = _first_line(func.body, r"\b(while|for)\s*\(")
            if loop:
                unbounded = re.search(r"while\s*\(\s*true\s*\)", func.body) or re.search(
                    r"for\s*\([^;]*;[^;]*;\s*[^)]*\.push\(", func.body
                )
                status, method, blind_spot = (
                    (FALSIFIED, "static: loop shape inspection",
                     "a loop whose bound grows inside its own body is unbounded")
                    if unbounded else _loop_growth_verdict(contract, func, loop))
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
                        status=status,
                        method=method,
                        evidence=loop,
                        counterexample="a loop whose bound grows inside its own body" if unbounded else "",
                        blind_spot=blind_spot,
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
def _anchor_authorization(module, func) -> tuple[str, str, str, str, str]:
    """Judge an Anchor instruction by its Accounts struct, not its body.

    Anchor's authorization is the ``Signer`` plus the ``has_one``/``constraint``/
    ``address``/``seeds`` binding in the ``#[derive(Accounts)]`` struct. Reading
    the handler body for a Substrate ``ensure_signed`` would mark every Anchor
    instruction FALSIFIED, which is a false claim, not a finding. The four
    answers below are the honest ones: a binding exists, a signer has no binding,
    the instruction has no signer (possibly permissionless by design), or the
    Accounts struct is not in the scanned file.
    """
    accounts = None
    lookup = getattr(module, "accounts_for", None)
    if lookup is not None and getattr(func, "accounts_struct", ""):
        accounts = lookup(func.accounts_struct)
    fields = accounts.fields if accounts else ()
    unbound = anchor_unbound_writable(module, func)
    if unbound:
        return (
            FALSIFIED,
            "static: unbound writable account in the Anchor Accounts struct",
            unbound[0],
            unbound[0],
            "a `/// CHECK:` comment or a check in the handler body may still validate "
            "it; the account list alone is not proof of a bug",
        )
    if accounts is None:
        return (
            UNTESTABLE,
            "static: the Accounts struct is not defined in this file",
            "",
            "",
            "the handler takes a `Context<T>` whose Accounts struct lives elsewhere; "
            "this file cannot decide what it binds",
        )
    signers = [f for f in fields if "Signer" in f.type]
    if not signers:
        return (
            UNTESTABLE,
            "static: the Anchor Accounts struct has no Signer",
            ", ".join(f.name for f in fields[:6]),
            "",
            "a permissionless instruction is by design; the question is what state an "
            "unprivileged caller can move, not who may call it",
        )
    bound = any(
        any(token in f.attrs for token in ("has_one", "constraint", "address", "seeds", "owner"))
        for f in fields
    )
    if not bound:
        return (
            UNTESTABLE,
            "static: the Anchor Accounts struct has a Signer but no binding",
            ", ".join(f.name for f in signers),
            "",
            "a Signer proves who signed, not what they may do; the handler body may "
            "still authorize them and that check is not visible here",
        )
    return (
        SURVIVED,
        "static: the Anchor Accounts struct binds its accounts",
        ", ".join(f.name for f in fields),
        "",
        "the binding proves the keys match stored state, not that the stored state is "
        "the right authority; a field bound by another field's has_one is only as "
        "strong as that field",
    )


def _rust_claims(report) -> list[Verdict]:
    verdicts: list[Verdict] = []
    for module in report.modules:
        for func in module.dispatchables:
            location = f"{module.path}:{func.line}"
            body = func.body
            _lower = body.lower()

            if getattr(module, "anchor", False):
                status, method, evidence, counterexample, blind_spot = _anchor_authorization(
                    module, func
                )
                statement = f"the Accounts struct validates the accounts {func.name} acts on"
                question = (
                    f"Can an unprivileged caller substitute an account in "
                    f"{func.name}'s Accounts struct?"
                )
            else:
                guarded = _rust_origin_guard(body)
                status = SURVIVED if guarded else FALSIFIED
                method = "static: origin/signature/permission token in the dispatchable body"
                evidence = _first_line(body, r"ensure_\w+|ensure!") or ""
                counterexample = "" if guarded else "no origin check in the dispatchable body"
                blind_spot = (
                    "a check on the wrong dimension (a caller who can self-grant the "
                    "role, a signature without a nonce or domain) passes this check"
                )
                statement = f"only an authorized origin can call dispatchable {func.name}"
                question = f"What stops any signed account from calling {func.name}?"
            verdicts.append(
                Verdict(
                    claim=Claim(
                        key=f"authorization:{module.name}.{func.name}",
                        subject=f"{module.name}.{func.name}",
                        statement=statement,
                        location=location,
                        question=question,
                    ),
                    status=status,
                    method=method,
                    evidence=evidence,
                    counterexample=counterexample,
                    blind_spot=blind_spot,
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

            if not getattr(module, "anchor", False):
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




# --------------------------------------------------------------------------- #
# Go / Cosmos claims
# --------------------------------------------------------------------------- #
def _go_message_handler(func) -> bool:
    if func.stub or func.is_consensus:
        return False
    return func.is_handler


def _go_claims(report) -> list[Verdict]:
    """Derive the claims a Go / Cosmos surface makes and try to falsify them."""
    verdicts: list[Verdict] = []
    for func in report.functions:
        if func.stub or func.path.endswith(".pb.go"):
            continue
        entry = func.is_handler or func.is_consensus or func.is_http_handler
        if not entry:
            # An exported helper is still reachable; it gets the signal-gated
            # arithmetic claims, not the authority/consensus vocabulary.
            if func.is_exported:
                helper_subject = f"{func.receiver + '.' if func.receiver else ''}{func.name}"
                verdicts.extend(_go_arithmetic_claims(
                    func, helper_subject, f"{func.path}:{func.line}"))
            continue
        location = f"{func.path}:{func.line}"
        subject = f"{func.receiver + '.' if func.receiver else ''}{func.name}"

        if _go_message_handler(func):
            writes = re.search(
                r"\.Set\(|\.SetParams\(|SendCoins|MintCoins|BurnCoins|Delegate\(|"
                r"Undelegate\(|SetValidator|SetAccount", func.body)
            guarded = re.search(
                r"(?:if|require|ensure)[^;]{0,240}(?:Authority|GetSigners|Sender|"
                r"Creator|Owner|FromAddress|GetAuthority)|ValidateBasic|GetSigners|"
                r"authz|CheckAuthority",
                func.body)
            claim = Claim(
                key=f"authorization:{subject}",
                subject=subject,
                statement=f"only an authorized caller can change state through {subject}",
                location=location,
                question=f"What stops an unprivileged account from calling {subject}?",
            )
            if writes and not guarded:
                verdicts.append(Verdict(
                    claim=claim, status=FALSIFIED,
                    method="static: message handler writes state with no signer/authority token",
                    evidence=_first_line(func.body, r"\.Set\(|SendCoins|MintCoins|Delegate\(") or func.signature,
                    counterexample=f"{subject} reaches a state write without an authority check",
                    blind_spot=("the write may be reached only through a caller that already "
                                "checked the signer; confirm the call path"),
                ))
            else:
                verdicts.append(Verdict(
                    claim=claim, status=SURVIVED,
                    method="static: signer/authority token present or no direct write",
                    evidence="authority/signer token" if guarded else "no direct state write",
                    blind_spot=("a check on the wrong identity, or an authority field the "
                                "message itself supplies, passes this check"),
                ))

        panic = _first_line(func.body, r"\bpanic\(|\bMust[A-Z]\w*\(")
        panic_reachable = _go_message_handler(func) or func.name == "AnteHandle"
        if panic and not panic_reachable:
            panic_status = UNTESTABLE
            panic_blind = ("genesis/export data is not an unprivileged transaction input; "
                           "this panic is not reachable by the attacker this check models")
        else:
            panic_status = FALSIFIED if panic else SURVIVED
            panic_blind = ("a nil map, nil pointer or out-of-range index can panic without a "
                           "panic call; this check does not prove absence")
        verdicts.append(Verdict(
            claim=Claim(
                key=f"no-panic:{subject}", subject=subject,
                statement=f"{subject} cannot be made to panic by an unprivileged caller",
                location=location,
                question=f"Can I make {subject} panic with an input any signed account can supply?",
            ),
            status=panic_status,
            method="static: panic/Must scan",
            evidence=panic or "",
            counterexample=panic if panic_status == FALSIFIED else "",
            blind_spot=panic_blind,
        ))

        if func.is_consensus:
            map_iter = _first_line(
                func.body,
                r"for\s+[^;{\n]*range\s+[^\s{]+",
            )
            expr_m = re.search(r"for\s+[^;{\n]*range\s+([^\s{]+)\s*\{", func.body)
            is_map = bool(expr_m and ("map[" in func.body or re.search(
                r"map|Map|entries|signers|scores|validators|votes", expr_m.group(1))))
            verdicts.append(Verdict(
                claim=Claim(
                    key=f"deterministic:{subject}", subject=subject,
                    statement=f"{subject} reaches the same state on every validator",
                    location=location,
                    question="Does this consensus path depend on map order or wall-clock time?",
                ),
                status=FALSIFIED if (map_iter and is_map) or re.search(
                    r"\btime\.(?:Now|Since|Until)\(", func.body) else SURVIVED,
                method="static: map-range and wall-clock scan",
                evidence=map_iter or _first_line(func.body, r"\btime\.(?:Now|Since|Until)\(") or "",
                counterexample=(map_iter or "wall-clock call") if (map_iter and is_map) or
                re.search(r"\btime\.(?:Now|Since|Until)\(", func.body) else "",
                blind_spot=("a deterministic-looking loop can still depend on a map through "
                            "a helper; this is a local check"),
            ))

        bounded = (None if func.name in ("InitGenesis", "ExportGenesis") else _first_line(
            func.body,
            r"for\s+[^;{\n]*range\s+[^\n{]*(?:GetAll|Iterate|Iterator|Walk|PrefixIterator)",
        ))
        verdicts.append(Verdict(
            claim=Claim(
                key=f"bounded-work:{subject}", subject=subject,
                statement=f"the work in {subject} is bounded independently of stored state",
                location=location,
                question=f"Can I grow stored state until {subject} exceeds its declared cost?",
            ),
            status=FALSIFIED if bounded else SURVIVED,
            method="static: store iteration in a handler/consensus path",
            evidence=bounded or "",
            counterexample=bounded or "",
            blind_spot=("a loop over a bounded vector still depends on the bound chosen at "
                        "write time; check that the bound is enforced on insert"),
        ))

        unchecked = _first_line(
            func.body,
            r"(?:_\s*=\s*|[A-Za-z_]\w*\s*,\s*_\s*:?=\s*)[^\n;]*"
            r"(?:SendCoins|MintCoins|BurnCoins|Delegate|Undelegate|Transfer)\(",
        )
        verdicts.append(Verdict(
            claim=Claim(
                key=f"error-propagation:{subject}", subject=subject,
                statement=f"{subject} does not record a value transfer that failed",
                location=location,
                question="If this transfer returns an error, does the state still record it as done?",
            ),
            status=FALSIFIED if unchecked else SURVIVED,
            method="static: discarded bank/staking result",
            evidence=unchecked or "",
            counterexample=unchecked or "",
            blind_spot=("a transfer that returns an error but is checked by a later balance "
                        "read is not caught here"),
        ))

        verdicts.extend(_go_arithmetic_claims(func, subject, location))
        if func.is_http_handler:
            verdicts.append(_go_http_auth_claim(func, subject, location))
    return verdicts


_NARROW_UINT = re.compile(
    r"\buint(?:8|16|32|64|128)\b|\.Uint(?:8|16|32|64|128)\(\)")
_NARROW_CAST = re.compile(
    r"\buint(?:8|16|32|64|128)\s*\(|\.Uint(?:8|16|32|64|128)\(\)")


def _risky_division(body: str) -> str:
    """A division whose divisor contains a subtraction, so it can reach zero.

    Parentheses are balanced by hand: ``/ ((R_out - out) * (1000 - fee))`` has a
    nested divisor that a flat regex cannot see.
    """
    for match in re.finditer(r"/\s*\(", body):
        segment = body[match.end():match.end() + 240]
        depth = 1
        for index, char in enumerate(segment):
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    divisor = segment[:index]
                    if "-" in divisor:
                        return "/ (" + divisor.strip() + ")"
                    break
    for match in re.finditer(r"\.(?:Div|Quo|QuoRem)\(", body):
        segment = body[match.end():match.end() + 200].split(")")[0]
        if "-" in segment or ".Sub(" in segment:
            return f".{match.group(0).split('.')[1]}({segment})"
    return ""


def _go_arithmetic_claims(func, subject: str, location: str) -> list[Verdict]:
    """Divide-by-zero and narrow-unsigned claims, emitted only on a signal.

    The signal gate keeps the ledger quiet on the functions that neither divide
    by a subtraction nor touch a uint8/16/32/64/128. A fired claim is a lead: the
    blind spot names the caller-side value the scan cannot see.
    """
    out: list[Verdict] = []
    body = func.body
    division = _risky_division(body)
    if division:
        position = body.find(division)
        window = body[max(0, position - 240):position] if position >= 0 else ""
        guarded = re.search(
            r"if\s+[^\{]{0,160}(?:==|!=)\s*0\b|\.IsZero\(\)|"
            r"if\s+[^\{]{0,160}(?:==|!=)\s*[A-Za-z_]\w*", window)
        out.append(Verdict(
            claim=Claim(
                key=f"divide-by-zero:{subject}", subject=subject,
                statement=f"{subject} cannot divide by zero on a caller-supplied amount",
                location=location,
                question=(f"Can I make the divisor in {subject} zero with an input any "
                          "account can supply?"),
            ),
            status=SURVIVED if guarded else FALSIFIED,
            method="static: divisor contains a subtraction, zero-guard scan",
            evidence=division,
            counterexample="" if guarded else f"the divisor in {subject} can reach zero",
            blind_spot=("a zero divisor can arrive through a value this scan cannot see; "
                        "confirm the path and the reserve bound"),
        ))
    cast = _NARROW_CAST.search(body)
    narrow = _NARROW_UINT.search(func.signature + " " + body)
    arithmetic = re.search(
        r"(?:\+=|-=|\*=|/=|[-+]\s*[A-Za-z_0-9]|\.(?:Add|Sub|Mul|Div)\()", body)
    if (cast or narrow) and arithmetic:
        bounded = re.search(
            r"\bMaxUint(?:8|16|32|64|128)\b|math\.MaxUint|"
            r"if\s+[^\{]{0,160}(?:>=|>)\s*[A-Za-z_]\w*|"
            r"if\s+[^\{]{0,160}(?:<=|<)\s*[A-Za-z_]\w*", body)
        signal = cast.group(0) if cast else narrow.group(0)
        out.append(Verdict(
            claim=Claim(
                key=f"uint-bound:{subject}", subject=subject,
                statement=f"{subject} bounds every narrow unsigned value before it is used",
                location=location,
                question=f"Can I overflow or underflow a uint8/16/32/64/128 in {subject}?",
            ),
            status=SURVIVED if bounded else FALSIFIED,
            method="static: narrow-unsigned cast/arithmetic, bound-guard scan",
            evidence=signal,
            counterexample="" if bounded else f"a narrow unsigned value in {subject} has no bound check",
            blind_spot=("a value that is provably in range through a caller's earlier check "
                        "is not visible here; confirm the call path"),
        ))
    balance_ops = [m for m in _BALANCE_OP.finditer(body)
                   if _BALANCE_NAME.search(m.group(1))]
    if balance_ops:
        unguarded = next(
            (m for m in balance_ops
             if not _balance_guarded(body, m.group(1), m.start())), None)
        chosen = unguarded or balance_ops[0]
        receiver, method = chosen.group(1), chosen.group(2)
        guarded = unguarded is None
        key = "addition-overflow" if method == "Add" else "subtraction-underflow"
        out.append(Verdict(
            claim=Claim(
                key=f"{key}:{subject}", subject=subject,
                statement=f"{subject} bounds {receiver} before every {method}",
                location=location,
                question=(f"Can I push {receiver} past its range with a "
                          f"{'deposit' if method == 'Add' else 'withdrawal'}?"),
            ),
            status=SURVIVED if guarded else FALSIFIED,
            method=f"static: balance .{method} without a same-field bound",
            evidence=chosen.group(0),
            counterexample="" if guarded else (
                f"{receiver} is {'incremented' if method == 'Add' else 'decremented'} "
                "with no bound on the field itself"),
            blind_spot=("the field may be bounded by an earlier check on a different "
                        "field or path this scan cannot see; confirm the call path"),
        ))
    return out


_BALANCE_OP = re.compile(r"([A-Za-z_][\w.]*?)\.(Add|Sub)\(([^)]*)\)")
_BALANCE_NAME = re.compile(r"(?i)balance|amount|total|supply|ready|withdraw|safe")


def _balance_guarded(body: str, receiver: str, position: int) -> bool:
    window = body[max(0, position - 400):position]
    return bool(re.search(
        rf"{re.escape(receiver)}[^;\n]{{0,100}}(?:Cmp\(|>=|<=|>|<)|"
        rf"MaxUint|math\.MaxUint", window))


def _go_state_write(body: str) -> str:
    """A state write, including a bare assignment to a package global.

    ``brc20Enable = false`` has no ``.Set(`` or ``db.`` prefix; a handler that
    only flips a global must still be treated as a write. A local declared with
    ``var`` or ``:=`` is not a package global.
    """
    call = re.search(
        r"\.(?:Create|Update|Delete|Save|Set|Insert|Exec|Commit|Write|Remove|Publish)\("
        r"|\b(?:db|tx|store|repo)\.", body)
    if call:
        return call.group(0)
    for match in re.finditer(r"(?m)^\s*([A-Za-z]\w*|_\w+)\s*=\s*(?!=)", body):
        name = match.group(1)
        if not re.search(
                rf"\b(?:var\s+(?:[A-Za-z_]\w*\s*,\s*)*{name}\b|"
                rf"{name}\s*(?:,\s*[A-Za-z_]\w*\s*)*:=)",
                body):
            return match.group(0).strip()
    return ""


def _go_http_auth_claim(func, subject: str, location: str) -> Verdict:
    """An HTTP handler that writes state must carry an auth token in its body."""
    body = func.body
    writes = _go_state_write(body)
    auth = re.search(
        r"(?i)\b(?:auth|token|session|jwt|signature|middleware|apikey|api_key|"
        r"userid|user_id|getuser|verify|permission|role|admin)\b", body)
    return Verdict(
        claim=Claim(
            key=f"http-auth:{subject}", subject=subject,
            statement=f"an unauthenticated HTTP request cannot change state through {subject}",
            location=location,
            question=f"Can I reach a state write in {subject} with no credential?",
        ),
        status=FALSIFIED if (writes and not auth) else SURVIVED,
        method="static: HTTP handler write vs auth token",
        evidence=writes,
        counterexample=(f"{subject} writes state with no auth token in its body"
                        if writes and not auth else ""),
        blind_spot=("auth may be applied by a route-group middleware this function body "
                    "does not show; confirm the router registration"),
    )


def _scan_claims(report) -> list[Verdict]:
    """Turn each scan lead into a falsified claim, with its honest blind spot.

    A scan-only language has no executable model, but its rule pack already
    names a concrete unsafe shape. Calling that a falsified claim is honest: the
    code does not match the rule, and the blind spot says a rule match still has
    to be confirmed on the call path.
    """
    verdicts: list[Verdict] = []
    for flag in report.flags:
        location = f"{flag.path}:{flag.line}"
        subject = flag.function or flag.contract or flag.path
        claim = Claim(
            key=f"scan:{flag.rule}:{location}",
            subject=subject,
            statement=f"the code at {location} does not match {flag.rule}",
            location=location,
            question=flag.question or f"Does {flag.rule} hold at {location}?",
        )
        verdicts.append(Verdict(
            claim=claim, status=FALSIFIED,
            method=(f"static: scan rule {flag.rule} "
                    f"({flag.category}, {flag.severity_hint})"),
            evidence=flag.evidence,
            counterexample=flag.evidence,
            blind_spot=("a rule match is a lead, not a proof: confirm the call path, "
                        "the input source and any guard outside the matched window"),
        ))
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
    if resolved == "go":
        from .ingest.golang import ingest_go

        report = ingest_go(path)
        return _go_claims(report), "go", report.errors
    if resolved == "vyper":
        from pathlib import Path

        from .ingest.solidity import SurfaceReport
        from .ingest.vyper_synth import vyper_to_surface

        p = Path(path)
        paths = sorted(p.rglob("*.vy")) if p.is_dir() else [p]
        contracts = []
        files = []
        errors: list[str] = []
        for candidate in paths:
            try:
                source = candidate.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                errors.append(f"{candidate}: {exc}")
                continue
            files.append(str(candidate))
            contracts.append(vyper_to_surface(source, name=candidate.stem,
                                              path=str(candidate)))
        report = SurfaceReport(root=str(p), files=tuple(files),
                               contracts=tuple(contracts), errors=tuple(errors))
        return _solidity_claims(report), "vyper", report.errors
    from .scan.engine import scan_tree
    from .scan.packs import SUPPORTED_LANGUAGES

    normalized = resolved.casefold()
    if (resolved == "unknown"
            or normalized in {name.casefold() for name in SUPPORTED_LANGUAGES}):
        report = scan_tree(path)
        modelled = {"Solidity", "Rust/Substrate", "Go", "Vyper"}
        if (report.scanned_languages
                and not (set(report.scanned_languages) & modelled)):
            note = ()
            if len(report.scanned_languages) > 1:
                note = ("mixed tree: scan-grade claims only; pass --language for "
                        "the full model",)
            return (_scan_claims(report),
                    ",".join(report.scanned_languages), note)

    from .ingest import language_census

    census = language_census(path)
    if len(census) == 1 and resolved in ("unknown", "auto"):
        # A single-language tree is not ambiguous; resolve it instead of
        # demanding --language. This is what makes a benchmark checkout under a
        # vendor/ directory produce claims rather than "no scannable source".
        return interrogate(path, language=next(iter(census)))
    if census:
        found = ", ".join(f"{n} {lang}" for lang, n in sorted(census.items()))
        return [], resolved, (
            f"ambiguous tree ({found}); pass --language solidity, rust, vyper or go "
            "to interrogate one, then the others",
        )
    return [], resolved, (f"no scannable source found under {path!r}",)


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
