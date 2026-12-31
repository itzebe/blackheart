"""Category-linked rules over a Rust / Substrate or Solana / Anchor surface.

Every rule answers the same question the Solidity rules do, in a different
environment: what can an ordinary signed account do here that it should not?
Only *dispatchables* (functions inside ``#[pallet::call]``) are judged, because
that is the attacker-reachable surface -- a ``pub fn`` on ``Pallet<T>`` that no
dispatchable calls is not reachable by an unprivileged account, and claiming
otherwise would be a false lead.

A flag is a lead, never a finding. Each rule carries the question that would
turn it into one, so the next step is always a test, not a report.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Iterator, Optional

from ..objectives import _OBJECTIVE_CATALOG
from ..reachability import annotate_flags, callables_from_rust
from .flags import CandidateFlag
from .rust import RustFunction, RustModule, RustSurfaceReport


@dataclass(frozen=True)
class RustRule:
    name: str
    category: str
    severity: str
    rationale: str
    question: str
    test: Callable[[RustModule, RustFunction], Optional[str]]


def _window(body: str, start: int, width: int = 110) -> str:
    return " ".join(body[max(0, start - 30):start + width].split())


def _snippet(func: RustFunction, pattern: str, width: int = 110) -> Optional[str]:
    m = re.search(pattern, func.body)
    return _window(func.body, m.start(), width) if m else None


def _has(body: str, pattern: str) -> bool:
    return re.search(pattern, body) is not None


def _panic_in_dispatchable(m: RustModule, f: RustFunction) -> Optional[str]:
    # The rationale is FRAME's: a panic aborts the block author's work. A Solana
    # transaction is atomic and only the caller pays, so a panic reverts that
    # caller's own instruction and cannot harm another account or the network.
    if m.anchor:
        return None
    return _snippet(f, r"\.unwrap\(\)|\.expect\(|panic!|todo!|unimplemented!|unreachable!")


def _unbounded_storage_iteration(m: RustModule, f: RustFunction) -> Optional[str]:
    # Also FRAME-shaped: "until the dispatchable exceeds the block weight". Solana
    # charges the caller compute units and fails only that transaction, and every
    # input (including a stored vector) is bounded by the account or transaction
    # size, so an over-long loop is self-inflicted, not a third-party denial.
    if m.anchor:
        return None
    # `::iter()` is as common as `.iter()`: a storage map is iterated through its
    # own path, not through a value.
    return _snippet(f, r"(\.|::)(iter|iter_keys|iter_values)\(\)|for\s+\w+\s+in\s+Self::")


def _saturating_arithmetic(m: RustModule, f: RustFunction) -> Optional[str]:
    if not _has(f.body, r"balance|amount|transfer|reserve|deposit|withdraw|issuance"):
        return None
    return _snippet(f, r"\.saturating_(add|sub|mul|div|accrue|reduce)")


_CAST_VALUE_OPERAND = re.compile(
    r"amount|value|balance|liquidity|fee|price|supply|reserve|share|total|debt|"
    r"collateral|lamport",
    re.I,
)


def _unchecked_cast(m: RustModule, f: RustFunction) -> Optional[str]:
    """A cast of a *value*, not any cast.

    The rationale names a value path, so the operand has to name one. The
    earlier form fired on every `as u64` in a handler, including
    `unix_timestamp as u64`, which moves no funds.
    """
    for match in re.finditer(
            r"([A-Za-z_][\w.]*)\s+as\s+"
            r"(u8|u16|u32|u64|u128|i8|i16|i32|i64|i128|BalanceOf<T>)\b",
            f.body):
        if _CAST_VALUE_OPERAND.search(match.group(1)):
            return _window(f.body, match.start(), 110)
    return None


def _multiplication_without_checked(m: RustModule, f: RustFunction) -> Optional[str]:
    if _has(f.body, r"checked_mul|saturating_mul|const\s*\*"):
        return None
    # A unary deref is not a multiplication: `if *account.owner != ID` is not
    # `if * account.owner`, so the left operand may not be a keyword.
    m = re.search(
        r"(?<![\w.\[\]])(?!if\b|while\b|return\b|match\b|in\b)"
        r"([A-Za-z_][\w.\[\]]*)\s*\*\s*([A-Za-z_][\w.\[\]]*)",
        f.body,
    )
    if not m:
        return None
    start = max(0, m.start() - 30)
    return " ".join(f.body[start:start + 110].split())


def _no_origin_check(m: RustModule, f: RustFunction) -> Optional[str]:
    # Anchor's authorization lives in the Accounts struct (`Signer`, `has_one`,
    # `constraint`), not in the handler body. Judging the body would flag every
    # Anchor instruction with a false "no origin check".
    if m.anchor:
        return None
    if _has(f.body, r"ensure!|Signed|Root|NoPermission|BadOrigin|ok_or\(|has_role|who\s*==|origin"):
        return None
    return "dispatchable body has no origin, signature or permission check"


def _missing_weight_annotation(m: RustModule, f: RustFunction) -> Optional[str]:
    if m.anchor:
        return None  # Anchor has no FRAME weights; compute is charged by the runtime
    if f.weight:
        return None
    return "dispatchable declares no #[pallet::weight(...)]"


def _event_before_state_change(m: RustModule, f: RustFunction) -> Optional[str]:
    event = f.body.find("deposit_event")
    if event == -1:
        return None
    write = re.search(r"::<T, I>::(insert|mutate|put|remove|kill)|::<T>::(insert|mutate|put|remove)", f.body)
    if write is None or write.start() < event:
        return None
    return " ".join(f.body[event:event + 110].split())


def _time_window_comparison(m: RustModule, f: RustFunction) -> Optional[str]:
    return _snippet(f, r"(now\(\)|timestamp|block_number\(\))[^;\n]{0,40}(<|>|<=|>=|\+|-)")


def _unchecked_transfer_result(m: RustModule, f: RustFunction) -> Optional[str]:
    m = re.search(r"(let\s+_\s*=\s*[^;\n]*transfer|\.transfer\([^;\n]*\)\s*\.ok\(\))", f.body)
    if not m:
        return None
    start = max(0, m.start() - 30)
    return " ".join(f.body[start:start + 110].split())


def _unbounded_loop(m: RustModule, f: RustFunction) -> Optional[str]:
    # A `while`/`loop` whose trip count depends on state an attacker may grow is a
    # block-weight DoS. A `for ... in ...take(N)` is bounded and stays clean.
    return _snippet(f, r"\b(while|loop)\b")


def _write_before_guard(m: RustModule, f: RustFunction) -> Optional[str]:
    # Effect before check: a storage write that runs before the first `ensure!`
    # lets a later rejection leave a committed state change behind.
    write = re.search(r"::<[^>]*>::(insert|mutate|put|remove|kill)\b", f.body)
    if write is None:
        return None
    guard = re.search(r"\bensure!\s*\(", f.body)
    if guard is None or guard.start() < write.start():
        return None  # no guard at all is `no-origin-check`, not this rule
    return " ".join(f.body[write.start():write.start() + 110].split())


# ---------------------------------------------------------------------------
# Solana / Anchor
# ---------------------------------------------------------------------------

#: Account types Anchor does not validate by itself: the handler must check the
#: owner, address or seeds, or an unprivileged caller chooses what is written.
_ANCHOR_UNCHECKED_TYPES = ("UncheckedAccount", "AccountInfo")

#: Constraints that bind an account to a known address, owner or PDA. Anchor's
#: own typed wrappers (AccountLoader, Account, Signer, SystemAccount) carry
#: their own owner/initialisation checks, so only the raw types are judged.
_ANCHOR_BINDINGS = (
    "address",
    "owner",
    "seeds",
    "has_one",
    "constraint",
    "executable",
    "token::mint",
    "token::authority",
    "associated_token::",
    "sysvar::",
)


def _anchor_fields(m: RustModule, f: RustFunction):
    if not f.accounts_struct:
        return ()
    accounts = m.accounts_for(f.accounts_struct)
    return accounts.fields if accounts else ()


def anchor_unbound_writable(m: RustModule, f: RustFunction) -> tuple[str, ...]:
    """Writable raw accounts of an Anchor handler that no field binds.

    Anchor binds a field through its own ``#[account(...)]`` or through
    *another* field's ``has_one = <name>`` (``DriftDeposit`` pins the raw
    ``integration_acc_3`` via the ``bank`` field). A ``/// CHECK:`` comment is
    stripped and is an assertion, not a check, so it never clears a field.
    """
    fields = _anchor_fields(m, f)
    bound = {
        name
        for other in fields
        for name in re.findall(r"has_one\s*=\s*([A-Za-z_][A-Za-z0-9_]*)", other.attrs)
    }
    out: list[str] = []
    for field in fields:
        if field.name in bound:
            continue
        if not re.search(r"\bmut\b", field.attrs):
            continue
        if not any(t in field.type for t in _ANCHOR_UNCHECKED_TYPES):
            continue
        if any(b in field.attrs for b in _ANCHOR_BINDINGS):
            continue
        out.append(
            f"`{field.name}: {field.type}` is writable and carries no "
            f"address/owner/seeds/has_one/constraint check"
        )
    return tuple(out)


def _anchor_unchecked_writable(m: RustModule, f: RustFunction) -> Optional[str]:
    evidence = anchor_unbound_writable(m, f)
    return evidence[0] if evidence else None


_ANCHOR_CPI = re.compile(
    r"(?P<ctx>\bCpiContext::new(?:_with_signer)?\s*\()"
    r"|(?P<invoke>\binvoke(?:_signed)?\s*\(\s*&?\s*"
    r"(?:(?P<path>[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)+)\s*\("
    r"|(?P<local>[A-Za-z_][A-Za-z0-9_]*)))"
)
# A program id pinned by comparison (either direction) or by an `address =` constraint.
_ANCHOR_PINNED_PROGRAM = r"\.key\(\)\s*[!=]=|program_id\s*\(\)\s*[!=]=|address\s*="
_ANCHOR_OWNER_RECHECK = r"(?:unload|reload)\s*\("
# An instruction the program builds itself names its own callee, so it is not the
# caller's choice: `system_instruction::transfer(..)`, `spl_token::instruction::..`,
# or `Instruction { program_id: <known program> }`.
_ANCHOR_LOCAL_KNOWN_PROGRAM = re.compile(
    r"_instruction::|program_id\s*:\s*(?:[A-Za-z0-9_:]+::)?(?:id\(\)|ID)\b"
)
# Reads that re-check the owner versus reads that do not. `AccountLoader::load` and
# `load_mut` re-check it (as does `Account::reload`), but a `LazyAccount` read and
# `AccountLoader::load_init` do not.
_ANCHOR_UNCHECKED_READ = {
    "LazyAccount": r"load|load_mut|load_[A-Za-z0-9_]+|load_mut_[A-Za-z0-9_]+",
    "AccountLoader": r"load_init",
}


def _anchor_cpis(body: str) -> Iterator[re.Match[str]]:
    """Every CPI in the body whose program id the caller can choose."""
    for match in _ANCHOR_CPI.finditer(body):
        if match.group("invoke"):
            if match.group("path"):
                continue
            local = match.group("local")
            assigned = re.search(
                rf"\b{re.escape(local)}\s*(?::[^;=]*)?=\s*([^;]*);", body
            )
            if assigned and _ANCHOR_LOCAL_KNOWN_PROGRAM.search(assigned.group(1)):
                continue
        yield match


def _anchor_unchecked_cpi(m: RustModule, f: RustFunction) -> Optional[str]:
    match = next((m for m in _anchor_cpis(f.body) if m.group("invoke")), None)
    if match is None:
        return None
    if re.search(_ANCHOR_PINNED_PROGRAM, f.body):
        return None
    return _window(f.body, match.start())


_ANCHOR_REALLOC_PAYER = r"realloc\s*::\s*payer\s*=\s*([A-Za-z_][A-Za-z0-9_]*)"


def _anchor_realloc_unsigned_payer(m: RustModule, f: RustFunction) -> Optional[str]:
    """A ``realloc`` whose payer is not a signer.

    The two directions are not symmetric. Growing transfers lamports *from* the
    payer through the system program, which refuses an unsigned ``from``; shrinking
    credits the excess directly (``Lamports::add_lamports``) and Anchor checks no
    signature. So a payer the caller merely names receives the account's lamports
    -- including any it holds beyond rent -- on any shrink, while the same
    declaration cannot grow at all. The docs' example uses a ``Signer``, but
    nothing enforces it.
    """
    fields = _anchor_fields(m, f)
    if not fields:
        return None
    by_name = {field.name: field for field in fields}
    for field in fields:
        if not re.search(r"\brealloc\s*=", field.attrs):
            continue
        match = re.search(_ANCHOR_REALLOC_PAYER, field.attrs)
        if match is None:
            continue
        payer = by_name.get(match.group(1))
        if payer is None or payer.name == field.name or "Signer" in payer.type:
            continue
        return (
            f"`{field.name}` reallocates with `realloc::payer = {payer.name}`, typed "
            f"`{payer.type}`: a shrink credits the account's excess lamports to "
            f"`{payer.name}` with no signature check (growth is refused unsigned only "
            f"because the system transfer requires one)"
        )
    return None


def _anchor_stale_read_after_cpi(m: RustModule, f: RustFunction) -> Optional[str]:
    """A caller-routed CPI followed by a typed read that does not re-check the owner.

    The mechanism is the framework's own asymmetry: ``AccountLoader::load`` /
    ``load_mut`` and ``Account::reload`` re-check the account owner, but
    ``LazyAccount``'s reads and ``AccountLoader::load_init`` do not. A CPI that
    reassigns the account therefore makes the following read return data now owned
    by another program. The read is only reachable when the CPI's program id is
    the caller's choice, so a pinned id or an intervening ``unload``/``reload``
    clears it.
    """
    body = f.body
    fields = {field.name: field.type for field in _anchor_fields(m, f)}
    cpi = next(_anchor_cpis(body), None)
    if cpi is None:
        return None
    if re.search(_ANCHOR_PINNED_PROGRAM, body):
        return None
    if cpi.group(0).startswith("CpiContext") and _typed_program_first_arg(
        body, cpi.end(), fields
    ):
        # A `Program`/`Interface` field pins the program id by its own check.
        return None
    for name, ty in fields.items():
        read = next((p for t, p in _ANCHOR_UNCHECKED_READ.items() if t in ty), None)
        if read is None:
            continue
        escaped = re.escape(name)
        hit = re.search(rf"accounts\.{escaped}\.({read})\s*\(", body[cpi.end():])
        if hit is None:
            continue
        start = cpi.end() + hit.start()
        if re.search(rf"accounts\.{escaped}\.{_ANCHOR_OWNER_RECHECK}", body[cpi.end():start]):
            continue
        return _window(body, start)
    return None


def _typed_program_first_arg(body: str, start: int, fields: dict[str, str]) -> bool:
    """Is this `CpiContext::new(...)`'s program a typed `Program`/`Interface` field?"""
    args = body[start:start + 200].split(",", 1)[0]
    for name, ty in fields.items():
        if re.search(rf"\baccounts\.{re.escape(name)}\b", args) and (
            "Program<" in ty or "Interface<" in ty
        ):
            return True
    return False

# --------------------------------------------------------------------------- #
# Solana depth: the classes the Anchor model does not execute
#
# Each rule is precision-first: it fires only on the shape whose missing check
# is the defect, and a field that carries any Anchor binding (address/owner/
# seeds/has_one/constraint) clears it. A `/// CHECK:` comment is stripped by the
# parser and never clears a field, because an assertion is not a check.
# --------------------------------------------------------------------------- #

def _anchor_fields_of(m: RustModule, f: RustFunction):
    return _anchor_fields(m, f)


def _anchor_close_unbound(m: RustModule, f: RustFunction) -> Optional[str]:
    """An account closed into a destination that is not bound to an authority."""
    for field in _anchor_fields_of(m, f):
        found = re.search(r"close\s*=\s*([A-Za-z_]\w*)", field.attrs)
        if not found:
            continue
        dest = found.group(1)
        if re.search(r"authority|owner|admin|payer|treasury|signer", dest, re.I):
            continue
        dest_field = None
        if f.accounts_struct:
            accounts = m.accounts_for(f.accounts_struct)
            dest_field = accounts.field(dest) if accounts else None
        if dest_field is not None and any(b in dest_field.attrs
                                          for b in _ANCHOR_BINDINGS):
            continue
        return (f"`{field.name}` is closed into `{dest}`, which carries no "
                f"address/owner/seeds/has_one/constraint binding to an authority")
    return None


def _anchor_mint_unbound(m: RustModule, f: RustFunction) -> Optional[str]:
    """A mint used to mint/transfer with no mint-identity constraint."""
    if not re.search(r"mint_to|token::mint|transfer_checked|token::transfer", f.body):
        return None
    accounts = m.accounts_for(f.accounts_struct) if f.accounts_struct else None
    if accounts is None:
        return None
    mint = accounts.field("mint")
    if mint is None:
        return None
    if any(b in mint.attrs for b in _ANCHOR_BINDINGS) or re.search(
            r"mint\s*=\s*|token::mint\s*=", mint.attrs):
        return None
    return ("the token account's `mint` field carries no `mint =`/`address =`/"
            "`has_one = mint` constraint, so the caller can pass a mint they "
            "control")


def _anchor_sysvar_unchecked(m: RustModule, f: RustFunction) -> Optional[str]:
    """A sysvar read from a caller-supplied account rather than the real sysvar."""
    for field in _anchor_fields_of(m, f):
        if not re.search(r"clock|rent|blockhash|instructions|sysvar", field.name, re.I):
            continue
        if any(t in field.type for t in ("Sysvar", "Clock", "Rent", "EpochSchedule",
                                         "RecentBlockhashes")):
            continue
        if any(b in field.attrs for b in _ANCHOR_BINDINGS):
            continue
        return (f"`{field.name}` is read as a sysvar but its type is "
                f"`{field.type}` and it carries no `address = sysvar::...` check")
    return None


def _anchor_init_if_needed(m: RustModule, f: RustFunction) -> Optional[str]:
    """`init_if_needed` on a security-critical account lets it be re-initialised."""
    for field in _anchor_fields_of(m, f):
        if "init_if_needed" not in field.attrs:
            continue
        if not re.search(r"authority|owner|admin|config|state|vault|treasury|pool",
                         field.name, re.I):
            continue
        return (f"`{field.name}` uses `init_if_needed`; a one-shot security account "
                f"can be re-initialised by a later caller")
    return None


#: A typed account the program itself owns. `AccountLoader` is only ever used for
#: the program's own zero-copy state; `Account<'info, T>` is the program's struct
#: unless `T` is an SPL type. Both are owner-checked and discriminator-checked by
#: Anchor, so the caller cannot substitute attacker-controlled *data* -- the only
#: question left is whether choosing a different one of the program's accounts matters.
_LOADER_TYPED = re.compile(r"\bAccountLoader\s*<")
_ACCOUNT_TYPED = re.compile(r"\b(?:Box\s*<\s*)?(?:Interface)?Account\s*<")
_SPL_TYPED = re.compile(r"\b(?:Mint|TokenAccount|Mint2022|Token2022|TokenInterface)\b")
_RAW_ACCOUNT = re.compile(r"\b(?:UncheckedAccount|AccountInfo)\b")


def _program_owned_type(type_name: str) -> bool:
    """Whether ``type_name`` is an owner-checked account the program itself owns."""
    if _LOADER_TYPED.search(type_name):
        return True
    return bool(_ACCOUNT_TYPED.search(type_name)) and not _SPL_TYPED.search(type_name)


def _anchor_pda_unchecked(m: RustModule, f: RustFunction):
    """A PDA-shaped account written with no seeds/bump derivation.

    Returns ``evidence`` for a raw account and ``(evidence, overrides)`` for a
    typed one, because the two claims are not the same: an attacker cannot forge a
    program-owned ``AccountLoader<PoolState>`` (owner + discriminator), so the
    honest finding is "the caller chooses which existing pool", not "substitute an
    account they control" -- and the second claim at `high` buried the raw leads.
    """
    for field in _anchor_fields_of(m, f):
        if not re.search(r"vault|pool|state|pda|config|escrow|treasury", field.name,
                         re.I):
            continue
        if any(b in field.attrs for b in _ANCHOR_BINDINGS):
            continue
        if "mut" not in field.attrs:
            continue
        # A `Signer` is the caller's own account by construction: there is nothing
        # to substitute, and saying otherwise was a false lead on Raydium's
        # `pool_creator`.
        if re.search(r"\b(?:Signer|SystemAccount)\b", field.type):
            continue
        if _program_owned_type(field.type):
            return (
                f"`{field.name}: {field.type}` is written and carries no `seeds`/"
                f"`address` constraint: the caller chooses which of the program's "
                f"own accounts the instruction acts on. Anchor's owner and "
                f"discriminator checks rule out attacker-controlled data, but not "
                f"selecting another existing account",
                {
                    "severity": "medium",
                    "rationale": (
                        "A typed account the program owns cannot be forged, but "
                        "nothing binds it to the pool, position or vault the rest of "
                        "the instruction requires. That is a defect only when the "
                        "instruction's own state names one particular account."
                    ),
                    "question": (
                        "Can choosing a different one of the program's accounts here "
                        "make the instruction act on state it was not meant to?"
                    ),
                },
            )
        if _ACCOUNT_TYPED.search(field.type):
            # A typed SPL account (`Account<'info, TokenAccount>`): the owner check
            # is against the token program, so the caller may pass any account of
            # that program -- what binds it is the mint and the authority, and
            # neither is constrained here. Returning None here was a blind spot.
            return (
                f"`{field.name}: {field.type}` is written and typed over an external "
                f"program, not this one: its mint and authority are what bind it, and "
                f"neither is constrained on this account",
                {
                    "severity": "medium",
                    "rationale": (
                        "Anchor's owner check for an SPL account is against the token "
                        "program, so any token account of that program passes. Only a "
                        "`token::mint`/`token::authority` constraint (or a body check) "
                        "ties it to the pool the instruction acts on."
                    ),
                    "question": (
                        "Is this token account's mint and authority bound to the "
                        "pool's, or can I pass another account of the same mint?"
                    ),
                },
            )
        if _RAW_ACCOUNT.search(field.type):
            return (f"`{field.name}` is written but carries no `seeds`/`bump` or "
                    f"`address` constraint, so the caller may substitute an account "
                    f"they control")
    return None


def _anchor_token2022_unvalidated(m: RustModule, f: RustFunction) -> Optional[str]:
    """A Token-2022 transfer hook / extension used with no validation."""
    if not re.search(r"TransferHook|transfer_hook|ExtensionType|confidential", f.body):
        return None
    if re.search(r"check_extension|verify.*hook|hook_program\s*==|address\s*=",
                 f.body):
        return None
    return _snippet(f, r"TransferHook|transfer_hook|ExtensionType|confidential")


def _anchor_multisig_unchecked(m: RustModule, f: RustFunction) -> Optional[str]:
    """A multisig membership/threshold change with no signer consent."""
    # On Anchor the consent lives in the Accounts struct (`Signer`, `has_one`,
    # `constraint`, a `signer` marker, or an `impl` `validate()` one call away),
    # and a body-level or field-level regex cannot decide whether the signer that
    # is present is bound to the account being changed. Every membership change in
    # the in-scope Squads tree is guarded that way, so the rule would be all
    # noise. A precise version needs the signer-to-account binding, not the shape.
    if m.anchor:
        return None
    shape = r"set_threshold|add_member|remove_member|change_threshold"
    if not re.search(shape, f.body):
        return None
    if re.search(r"is_signer|signer\s*==|require!\(", f.body):
        return None
    return _snippet(f, shape)


RUST_RULES: tuple[RustRule, ...] = (
    RustRule(
        "panic-in-dispatchable", "denial-of-service", "medium",
        "A panic aborts the block author's work. If any signed account can trigger it, "
        "it is a cheap way to fill blocks or halt a pallet.",
        "Can I make this dispatchable panic with an input any signed account can supply?",
        _panic_in_dispatchable,
    ),
    RustRule(
        "unbounded-storage-iteration", "denial-of-service", "medium",
        "Iterating a storage collection inside a dispatchable makes the cost depend on "
        "state an attacker may be able to grow.",
        "Can I grow this collection until the dispatchable exceeds the block weight?",
        _unbounded_storage_iteration,
    ),
    RustRule(
        "saturating-arithmetic-in-value-path", "accounting-manipulation", "medium",
        "Saturating arithmetic silently clamps. In a value path the clamp is either an "
        "unbacked credit or a debit that vanished.",
        "If this clamps, who receives the difference and who loses it?",
        _saturating_arithmetic,
    ),
    RustRule(
        "unchecked-cast", "accounting-manipulation", "medium",
        "`as` truncates. A cast in a value path lets the caller pick an amount whose "
        "narrowed value is not the value that moved.",
        "Can I choose an amount whose cast wraps, and does the wrapped value move funds?",
        _unchecked_cast,
    ),
    RustRule(
        "multiplication-without-checked", "accounting-manipulation", "low",
        "An unchecked multiplication can overflow before the result is bounded.",
        "Can I overflow this multiplication before it is checked?",
        _multiplication_without_checked,
    ),
    RustRule(
        "no-origin-check", "access-control", "medium",
        "A dispatchable with no origin, signature or permission check is callable by "
        "every signed account.",
        "What stops any signed account from calling this?",
        _no_origin_check,
    ),
    RustRule(
        "missing-weight-annotation", "denial-of-service", "low",
        "A dispatchable with no declared weight under-charges its own execution.",
        "Can I make this dispatchable cost more than it declares?",
        _missing_weight_annotation,
    ),
    RustRule(
        "event-before-state-change", "state-inconsistency", "low",
        "Emitting before the state write lets an abort leave an indexer with a record "
        "the chain never committed.",
        "If this aborts after the event, what does an indexer believe that is not true?",
        _event_before_state_change,
    ),
    RustRule(
        "time-window-comparison", "ordering-timing", "low",
        "A time or block window decides eligibility; the caller chooses when to land.",
        "Can I choose the block at which this window opens or closes?",
        _time_window_comparison,
    ),
    RustRule(
        "unchecked-transfer-result", "silent-transfer-failure", "medium",
        "Discarding a transfer result records success for a transfer that failed.",
        "If this transfer returns Err, does the state still record it as done?",
        _unchecked_transfer_result,
    ),
    RustRule(
        "unbounded-loop-in-dispatchable", "denial-of-service", "medium",
        "A while/loop whose trip count follows state an attacker can grow makes the "
        "dispatchable's cost unbounded against the block weight.",
        "Can I grow the loop's bound until this dispatchable cannot fit in a block?",
        _unbounded_loop,
    ),
    RustRule(
        "write-before-guard", "state-inconsistency", "medium",
        "A storage write that runs before the first ensure! lets a later rejection "
        "leave a committed state change behind.",
        "If a check later in this body fails, what state change has already committed?",
        _write_before_guard,
    ),
    RustRule(
        "anchor-unchecked-writable-account", "access-control", "medium",
        "An Anchor instruction whose Accounts struct carries a raw writable account "
        "with no address/owner/seeds/has_one/constraint lets the caller choose what "
        "the program writes to, and the handler may not re-check it.",
        "Is this account validated in the handler body before it is written, and can "
        "an unprivileged caller substitute an account they control?",
        _anchor_unchecked_writable,
    ),
    RustRule(
        "anchor-unchecked-cpi", "access-control", "medium",
        "A CPI to a program id taken from an account lets the caller route the call to "
        "a program they control unless the id is checked against a known program.",
        "Is the invoked program id constrained to the expected program, or can I pass "
        "my own program and have it return success?",
        _anchor_unchecked_cpi,
    ),
    RustRule(
        "anchor-stale-read-after-cpi", "access-control", "medium",
        "A caller-routed CPI followed by a read through a path that does not re-check "
        "the account owner (`LazyAccount` reads, `AccountLoader::load_init`) returns data "
        "owned by another program once that CPI reassigns the account, while the sibling "
        "paths (`AccountLoader::load`/`load_mut`, `Account::reload`) refuse it.",
        "Can I route this CPI to a program I control, reassign this account, and have "
        "the handler read the value I wrote?",
        _anchor_stale_read_after_cpi,
    ),
    RustRule(
        "anchor-realloc-unsigned-payer", "accounting-manipulation", "low",
        "`realloc` is not symmetric: growth transfers lamports from `realloc::payer` "
        "through the system program, which refuses an unsigned sender, while a shrink "
        "credits the excess lamports straight to that account with no signature check "
        "and no limit to the rent saved. A payer the caller only names therefore "
        "receives the account's lamports on any shrink.",
        "Can I name myself as `realloc::payer` on a shrink and take the account's "
        "lamports without signing anything?",
        _anchor_realloc_unsigned_payer,
    ),
    RustRule(
        "anchor-close-unbound", "asset-theft", "high",
        "An account closed into a destination the caller supplies moves the closed "
        "account's lamports to whoever that destination is, so the rent and any "
        "residual balance are stolen rather than returned to the authority.",
        "Who receives the closed account's lamports, and can I make that address mine?",
        _anchor_close_unbound,
    ),
    RustRule(
        "anchor-mint-unbound", "access-control", "high",
        "A token account used to mint or transfer whose mint is not constrained lets "
        "the caller substitute a mint they control, so the program mints or moves the "
        "wrong asset.",
        "Is the token account's mint bound to the expected mint, or can I pass my own?",
        _anchor_mint_unbound,
    ),
    RustRule(
        "anchor-sysvar-unchecked", "ordering-timing", "medium",
        "A sysvar read from a caller-supplied account rather than the real sysvar lets "
        "the caller choose the clock or rent the program reasons over.",
        "Is this Clock/Rent account the real sysvar, or can I pass one I control?",
        _anchor_sysvar_unchecked,
    ),
    RustRule(
        "anchor-init-if-needed", "access-control", "high",
        "`init_if_needed` on a security-critical account lets a later caller "
        "re-initialise state that was meant to be written once, resetting an "
        "authority or configuration.",
        "Can a later caller re-run this instruction and re-initialise the account?",
        _anchor_init_if_needed,
    ),
    RustRule(
        "anchor-pda-unchecked", "access-control", "high",
        "A PDA-shaped account that is written with no seeds/bump or address "
        "constraint lets the caller substitute an account they control for the "
        "program's own vault or state.",
        "Is this vault/state account derived from known seeds, or can I pass my own?",
        _anchor_pda_unchecked,
    ),
    RustRule(
        "anchor-token2022-unvalidated", "access-control", "medium",
        "A Token-2022 transfer hook or extension used with no validation lets a "
        "malicious mint's hook run arbitrary code or leak a confidential amount.",
        "Is the Token-2022 extension validated, or does the mint choose the hook?",
        _anchor_token2022_unvalidated,
    ),
    RustRule(
        "anchor-multisig-unchecked", "access-control", "high",
        "A multisig membership or threshold change with no signer consent lets any "
        "caller add themselves or lower the threshold.",
        "Does changing the multisig membership or threshold require the current "
        "threshold's signatures?",
        _anchor_multisig_unchecked,
    ),
)

# Linkage invariant: every rule's category must exist in the objective catalog.
_UNKNOWN = sorted({r.category for r in RUST_RULES} - set(_OBJECTIVE_CATALOG))
if _UNKNOWN:  # pragma: no cover - import-time contract violation
    raise RuntimeError(f"rust ingest rules reference unknown objective categories: {_UNKNOWN}")


def evaluate_rust(report: RustSurfaceReport) -> tuple[CandidateFlag, ...]:
    """Run every rule over every dispatchable and return the flags, most severe first."""
    flags: list[CandidateFlag] = []
    for module in report.modules:
        for func in module.dispatchables:
            for rule in RUST_RULES:
                outcome = rule.test(module, func)
                if outcome is None:
                    continue
                # A rule may return `(evidence, overrides)` when the precise claim
                # (and so its severity and wording) depends on the shape it found.
                overrides: dict[str, str] = {}
                if isinstance(outcome, tuple):
                    evidence, overrides = outcome
                else:
                    evidence = outcome
                flags.append(
                    CandidateFlag(
                        rule=rule.name,
                        category=rule.category,
                        severity_hint=overrides.get("severity", rule.severity),
                        contract=module.name,
                        function=func.name,
                        path=module.path,
                        line=func.line,
                        evidence=evidence,
                        rationale=overrides.get("rationale", rule.rationale),
                        question=overrides.get("question", rule.question),
                    )
                )
    order = {s: i for i, s in enumerate(("critical", "high", "medium", "low", "info"))}
    flags.sort(key=lambda f: (order[f.severity_hint], f.path, f.line, f.rule))
    return annotate_flags(flags, callables_from_rust(report))
