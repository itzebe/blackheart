"""An executable model of an Anchor program's account authorization.

The model answers one question: can an unprivileged caller write an account the
program did not bind to the signer? An Anchor ``#[derive(Accounts)]`` field is
authorized when it is ``Signer``, ``has_one``, ``owner`` or ``constraint``-bound;
a bare ``mut`` field is writable by anyone. The target certifies that shape.

It does **not** model the handler's lamport arithmetic -- that is ``UNMODELLED``
and named, never guessed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Optional

from ..invariants.engine import InvariantSpec, OpSpec, PureState

_BOUND = ("Signer", "has_one", "owner", "constraint")
_CPI = re.compile(r"\binvoke(_signed)?\s*\(")
# A program account is checked when it is compared with a program id. Squads V3
# compares `ms_ix.program_id != ix_program_info.key` (`.key`, no call), so both
# orders and both spellings count.
_PROGRAMISH = r"[\w\.]*program[\w\.]*"
_CPI_CHECK = re.compile(
    r"&?\s*" + _PROGRAMISH + r"\s*[!=]=\s*&?\s*[\w\.]+\.key\b"
    r"|&?\s*[\w\.]+\.key\b\s*[!=]=\s*&?\s*" + _PROGRAMISH
    + r"|address\s*=|require_keys_eq!")
# `Program<'info, T>` / `Interface<'info, T>` deserializes only when the account
# *is* `T::id()`, so a CPI through that field needs no comparison in the body.
_PROGRAM_TYPE = re.compile(r"\b(?:Program|Interface)\s*<")
_PROGRAM_LOCAL = re.compile(
    r"let\s+(\w+)\s*(?::[^=]+)?=\s*(?:self|ctx\s*\.\s*accounts)\s*\.\s*(\w+)"
    r"\s*\.\s*to_account_info\s*\(\s*\)")
_CPI_CONTEXT = re.compile(
    r"CpiContext\s*::\s*new\s*\(\s*(?:self\s*\.\s*)?(\w+)")
# The program account of a raw `invoke(&ix, &[<program>, ...])` is the first
# entry of the account-info array (Solana's ABI), so its key can be compared.
_INVOKE_FIRST = re.compile(
    r"invoke(?:_signed)?\s*\([^;]*?&\s*\[\s*(?:\w+\s*\.\s*)*(\w+)"
    r"\s*\.\s*to_account_info")
# A CPI hands accounts to a callee's `#[derive(Accounts)]` struct. The literal
# names both sides (`transaction: self.transaction.to_account_info()`), so the
# caller's field can be resolved to the callee's check.
_CPI_LITERAL = re.compile(r"\b([A-Z]\w*)\s*\{([^{}]*to_account_info[^{}]*)\}", re.S)
_CPI_PAIR = re.compile(
    r"(\w+)\s*:\s*(?:\w+\s*\.\s*)*(\w+)\s*\.\s*to_account_info")
# The program id is fixed by the constructor, not chosen by the caller.
_FIXED_PROGRAM = re.compile(
    r"invoke(?:_signed)?\s*\(\s*&\s*(?:system_instruction|spl_token|"
    r"spl_token_2022|token_instruction|spl_associated_token_account)\s*::")
# A guard binds an account to the signer only by equality: `require!(a != b)`
# restricts nothing. `multisig.is_member(member.key())` is the membership form,
# and it authorizes writes to the multisig's own accounts. A rendered guard wraps
# at the dot (`self.multisig\n    .member_has_permission`), so every dot is
# whitespace-tolerant, and the account may be reached through a path
# (`ctx.accounts.delegate.key()`).
_ACCOUNT = r"(?:\w+\s*\.\s*)*(\w+)"
_KEY_OF = _ACCOUNT + r"\s*\.\s*key\(\)"
_GUARD_SIGNER_LEFT = re.compile(r"\b" + _KEY_OF + r"\s*==\s*(\w+)\s*\.\s*(\w+)")
_GUARD_SIGNER_RIGHT = re.compile(r"\b(\w+)\s*\.\s*(\w+)\s*==\s*" + _KEY_OF)
_GUARD_MEMBER = re.compile(
    r"\b(\w+)\s*\.\s*(?:is_member|member_has_permission)\s*\(\s*"
    + _KEY_OF + r"\s*\)")
# `require_keys_eq!(account.field, signer.key(), ...)` is the macro form; it has
# no `==` for the patterns above to see.
_GUARD_KEYS_EQ_ACCOUNT_FIRST = re.compile(
    r"require_(?:keys_)?eq!\s*\(\s*(\w+)\s*\.\s*(\w+)\s*,\s*"
    + _KEY_OF + r"\s*,")
_GUARD_KEYS_EQ_SIGNER_FIRST = re.compile(
    r"require_(?:keys_)?eq!\s*\(\s*" + _KEY_OF + r"\s*,\s*"
    r"(\w+)\s*\.\s*(\w+)")
# `<acct>.<list>.contains(&<other>.key())`: a signer in the list authorizes the
# account that owns the list (a spending-limit member); any other account in the
# list is pinned by it (an allowed destination).
_GUARD_LIST = re.compile(
    r"\b(\w+)\s*\.\s*\w+\s*\.\s*contains\s*\(\s*&\s*" + _KEY_OF + r"\s*\)")
_SEEDS = re.compile(r"seeds\s*=\s*\[(.*?)\]", re.S)
# The pre-`constraint` Anchor idiom (Squads V3): derive the PDA in the handler
# and reject a mismatch by hand. The account is only pinned when the mismatch
# *reverts* -- an `if` that logs and continues checks nothing.
_LOCAL_SEEDS = re.compile(r"let\s+(\w+)\s*(?::[^=]+)?=\s*&?\s*\[(.*?)\]\s*;", re.S)
_FIND_PDA = re.compile(
    r"let\s*\(?\s*(\w+)\s*(?:,\s*\w+\s*)?\)?\s*=\s*"
    r"Pubkey::find_program_address\s*\(\s*&?\s*(\w+)\s*,", re.S)
_PDA_REJECTS_ERR = re.compile(r"\b(?:Err\s*\(|err!|error!)")
_PDA_REJECTS = (
    re.compile(r"if\s+(\w+)\s*!=\s*" + _KEY_OF + r"\s*\{([^{}]*)\}", re.S),
    re.compile(r"if\s+" + _KEY_OF + r"\s*!=\s*(\w+)\s*\{([^{}]*)\}", re.S),
)
#: A membership test against the program's own state
#: (``cold_admin.is_admin(signer.key())?``) is an authorization the model cannot
#: satisfy for an unprivileged caller: the account must already be enrolled in
#: an admin or authority registry the program owns. Recognizing only the
#: equality, ``require!`` and ``contains`` forms left every such instruction on
#: the attacker's surface, so a writable account it declares was reported as
#: "authorization broken" -- an accusation against an instruction no
#: unprivileged caller can reach. A *multisig* membership test is deliberately
#: not in this set: ``multisig.is_member(member.key())`` authorizes the member
#: who signs, which is a binding the model already applies.
_PRIVILEGED_GUARD = re.compile(
    r"\.\s*(?:is_admin|assert_is_admin|is_authority|assert_authority"
    r"|has_role|has_permission|is_whitelisted|is_privileged"
    r"|check_admin|assert_admin)\s*\(", re.I)
_EDGE_ATTRS = (re.compile(r"token\s*::\s*(?:authority|mint)\s*=\s*(\w+)"),
               re.compile(r"close\s*=\s*(\w+)"))


@dataclass(frozen=True)
class AnchorOp:
    """One instruction: its name, each ``mut`` field with its binding state, and
    whether it makes a CPI without a program-id check."""

    name: str
    mut_fields: tuple[tuple[str, bool], ...]
    cpi_unchecked: bool = False
    # caller field -> "module.Struct.field" whose check the CPI relies on
    delegated: tuple[tuple[str, str], ...] = ()
    #: Writable fields declared `AccountInfo`/`UncheckedAccount`: Anchor verifies
    #: neither the program owner nor the layout, so an unbound one is an account
    #: the caller picks freely. A typed `Account<T>`/`InterfaceAccount<T>` is
    #: owner- and layout-checked even when nothing pins which one it is, which is
    #: what the caller's own token accounts look like.
    raw_fields: tuple[str, ...] = ()


def _is_raw(field: Any) -> bool:
    """True when nothing verifies this account's owner or data but the code."""
    declared = str(getattr(field, "type", ""))
    return "AccountInfo" in declared or "UncheckedAccount" in declared


def _is_bound(field: Any) -> bool:
    if "Signer" in getattr(field, "type", "") or "Signer" in getattr(field, "attrs", ""):
        return True
    # `#[account(mut, signer)]` is the lowercase form of `Signer<'info>`: the
    # account itself must sign, which is the same authorization (Squads V3's
    # `MsAuth` uses it for the multisig PDA).
    if re.search(r"\bsigner\b", getattr(field, "attrs", "")):
        return True
    # `address = ...` pins the account to a computed address, so the caller
    # cannot choose which account is written (Squads' rent collector).
    if re.search(r"\baddress\s*=", getattr(field, "attrs", "")):
        return True
    return any(word in getattr(field, "attrs", "") for word in _BOUND)


_HAS_ONE = re.compile(r"\bhas_one\s*=\s*(\w+)")


def _has_one_pins(accounts: Any, bound: set[str]) -> set[str]:
    """Accounts pinned by a ``has_one = X`` declared on a *bound* sibling.

    ``#[account(seeds = ..., has_one = treasury_sol)]`` on ``config`` makes Anchor
    require ``config.treasury_sol == treasury_sol.key()``, so once ``config`` is
    bound the caller cannot choose ``treasury_sol`` either -- the pin lives on the
    other account's attributes, which is why reading a field's own attrs alone
    reported every SOL payout into a config-pinned treasury as an unbound writable
    account. A ``has_one`` declared on an *unbound* account pins nothing: the
    caller would pick both sides and could keep them consistent.
    """
    fields = getattr(accounts, "fields", ())
    names = {field.name for field in fields}
    pinned: set[str] = set()
    changed = True
    while changed:
        changed = False
        for field in fields:
            if field.name not in bound:
                continue
            for name in _HAS_ONE.findall(getattr(field, "attrs", "") or ""):
                if name in names and name != field.name and name not in pinned:
                    pinned.add(name)
                    changed = True
        bound = bound | pinned
    return pinned


def _params_of(signature: str) -> list[str]:
    """Parameter names of a Rust signature, in order."""
    inner = signature[signature.find("(") + 1:signature.rfind(")")]
    out: list[str] = []
    depth = 0
    cur = ""
    for ch in inner:
        if ch in "<([":
            depth += 1
        elif ch in ">)]":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
            continue
        cur += ch
    if cur.strip():
        out.append(cur)
    names: list[str] = []
    for part in out:
        # `mut a: T` / `a: &'a T` / `_a: T` -- the identifier before the colon.
        name = part.split(":", 1)[0].replace("&", " ").replace("mut", " ").strip()
        names.append(name.split()[0] if name.split() else "")
    return names


_KEY_EQ = re.compile(
    r"(?<![\w.])(\w+)\s*\.\s*key\s*\(\s*\)\s*==\s*(\w+)\s*\.\s*(\w+)"
    r"|(?<![\w.])(\w+)\s*\.\s*(\w+)\s*==\s*(\w+)\s*\.\s*key\s*\(\s*\)")
_SOME_BIND = re.compile(r"\bSome\s*\(\s*(\w+)\s*\)")
_CALL = re.compile(r"(?<![\w.])(\w+)\s*\(([^()]*)\)")


def _split_top(text: str) -> list[str]:
    parts: list[str] = []
    depth, cur = 0, ""
    for ch in text:
        if ch in "([<{":
            depth += 1
        elif ch in ")]>}":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(cur)
            cur = ""
            continue
        cur += ch
    if cur.strip():
        parts.append(cur)
    return [p.strip() for p in parts]


def _arg_field(arg: str, fields: set[str]) -> Optional[str]:
    """The accounts field an argument names directly, if it names one."""
    m = re.search(r"ctx\s*\.\s*accounts\s*\.\s*(\w+)", arg) or \
        re.search(r"^\s*&?\s*(\w+)\s*$", arg)
    if not m:
        return None
    name = m.group(1)
    return name if name in fields else None


def _helper_key_pins(text: str, accounts: Any, modules: Any,
                     bound: set[str]) -> set[str]:
    """Fields a helper pins by comparing the caller's key to a bound account.

    ``fn leader_account(a: &SolAuction, passed: &Option<UncheckedAccount>)``
    returns the account only when ``a.key() == auction.leader``; the pin is a
    *key equality inside the callee*, over a pattern binding of the parameter
    the call site fills. Reading only inline comparisons in the handler missed
    every such helper, which reported a program's own validated accounts as
    unbound writable ones.

    Four conditions keep it sound, because a wrong grant hides a real bug:
    the comparison is an **equality** (an inequality pins nothing), the value it
    compares against is stored on an account that is **itself bound** (so the
    caller cannot choose it), the callee's parameter is identified exactly (a
    bare parameter, or a ``Some(x)`` binding of one in a tuple ``match``), and
    the call site fills that position with one accounts field.
    """
    fields = {field.name for field in getattr(accounts, "fields", ())}
    by_name: dict[str, Any] = {}
    for module in modules:
        for fn in getattr(module, "functions", ()):
            by_name.setdefault(fn.name, fn)
    pinned: set[str] = set()
    for call in _CALL.finditer(text):
        callee = by_name.get(call.group(1))
        if callee is None:
            continue
        args = _split_top(call.group(2))
        if not args:
            continue
        params = _params_of(getattr(callee, "signature", ""))
        body = getattr(callee, "body", "") or ""
        for m in _KEY_EQ.finditer(body):
            ident, acct, member = (m.group(1), m.group(2), m.group(3)) if m.group(1) \
                else (m.group(6), m.group(4), m.group(5))
            if acct not in bound or acct not in fields:
                continue
            index = _param_index(ident, params, body)
            if index is None or index >= len(args):
                continue
            field = _arg_field(args[index], fields)
            if field and field != acct and field not in pinned:
                pinned.add(field)
    return pinned


def _balanced(text: str, start: int, open_ch: str, close_ch: str
              ) -> tuple[str, int]:
    """The text inside the bracket that opens at ``start``, and its close index."""
    depth = 0
    for i in range(start, len(text)):
        if text[i] == open_ch:
            depth += 1
        elif text[i] == close_ch:
            depth -= 1
            if depth == 0:
                return text[start + 1:i], i
    return text[start + 1:], len(text)


def _match_blocks(body: str) -> list[tuple[str, list[str]]]:
    """Every ``match (...) { ... }`` in a body: its scrutinee and its arms.

    A regex could not read ``match (auction.has_leader(), passed)`` because the
    scrutinee carries its own parentheses; the brackets are balanced here.
    """
    out: list[tuple[str, list[str]]] = []
    for m in re.finditer(r"\bmatch\b\s*\(", body):
        scrutinee, end = _balanced(body, body.index("(", m.start()), "(", ")")
        brace = body.find("{", end)
        if brace < 0:
            continue
        arms, _ = _balanced(body, brace, "{", "}")
        out.append((scrutinee, arms.split("\n")))
    return out


def _param_index(ident: str, params: list[str], body: str) -> Optional[int]:
    """Which parameter ``ident`` derives from, when it is unambiguous.

    ``ident`` is either the parameter itself or a ``Some(ident)`` binding in a
    tuple ``match`` whose scrutinee names that parameter in the same position.
    """
    if ident in params:
        return params.index(ident)
    for scrutinee, arms in _match_blocks(body):
        elements = _split_top(scrutinee)
        for arm in arms:
            pattern = re.split(r"=>|\bif\b", arm)[0].strip().strip("{}").strip()
            # A tuple arm is `(p0, p1)`: the parentheses group the positions, so
            # the positions are its inner text, not one element.
            if pattern.startswith("(") and pattern.endswith(")"):
                pattern = pattern[1:-1]
            if f"Some({ident})" not in pattern.replace(" ", ""):
                continue
            for i, element in enumerate(_split_top(pattern)):
                if f"Some({ident})" in element.replace(" ", "") and i < len(elements):
                    candidate = elements[i].strip()
                    if candidate in params:
                        return params.index(candidate)
    return None


def _signer_names(accounts: Any) -> set[str]:
    return {field.name for field in getattr(accounts, "fields", ())
            if _is_bound(field) and (
                "Signer" in getattr(field, "type", "")
                or re.search(r"\bsigner\b", getattr(field, "attrs", "")))}


def _guard_relations(text: str, signers: set[str]
                     ) -> tuple[set[str], dict[str, set[str]]]:
    """What a handler's guards bind, in two senses.

    *Bound to a signer* -- the write is the caller's own. *Pinned to another
    account* -- the caller cannot choose which account is written, so the write
    is only as attacker-chosen as the account it is pinned to.
    """
    bound: set[str] = set()
    pinned: dict[str, set[str]] = {}

    def account_vs_key(account: str, other: str) -> None:
        if other in signers:
            bound.add(account)
        else:
            pinned.setdefault(account, set()).add(other)

    for key_side, account, _field in _GUARD_SIGNER_LEFT.findall(text):
        if key_side in signers:
            bound.add(account)
        else:
            # `<x>.key() == <account>.<field>`: the *key* side is the one that
            # must be the fixed value, so the account is pinned to `x`.
            pinned.setdefault(key_side, set()).add(account)
    for account, _field, other in _GUARD_SIGNER_RIGHT.findall(text):
        account_vs_key(account, other)
    for account, signer in _GUARD_MEMBER.findall(text):
        if signer in signers:
            bound.add(account)
    for account, _field, other in _GUARD_KEYS_EQ_ACCOUNT_FIRST.findall(text):
        account_vs_key(account, other)
    for key_side, account, _field in _GUARD_KEYS_EQ_SIGNER_FIRST.findall(text):
        if key_side in signers:
            bound.add(account)
        else:
            pinned.setdefault(key_side, set()).add(account)
    for owner, other in _GUARD_LIST.findall(text):
        if other in signers:
            bound.add(owner)
        else:
            pinned.setdefault(other, set()).add(owner)
    return bound, pinned



def _inline_pda_pins(text: str, names: set[str]) -> dict[str, set[str]]:
    """Accounts a hand-written PDA check pins, by the seeds the PDA is made of."""
    lists = {name: body for name, body in _LOCAL_SEEDS.findall(text)}
    pdas = {pda: seeds for pda, seeds in _FIND_PDA.findall(text)}
    out: dict[str, set[str]] = {}

    def pin(pda: str, account: str, body: str) -> None:
        if not _PDA_REJECTS_ERR.search(body):
            return
        if pda not in pdas:
            return
        seeds = lists.get(pdas[pda], pdas[pda])
        parents = {name for name in re.findall(r"\b(\w+)\b", seeds)
                   if name in names and name != account}
        if parents:
            out.setdefault(account, set()).update(parents)

    for pda, account, body in _PDA_REJECTS[0].findall(text):
        pin(pda, account, body)
    for account, pda, body in _PDA_REJECTS[1].findall(text):
        pin(pda, account, body)
    return out


def _seed_parents(accounts: Any) -> dict[str, set[str]]:
    """Which sibling accounts a field's authority is derived from.

    ``seeds`` and ``token::authority``/``token::mint`` pin a PDA or token
    account to its parents; ``close = X`` sends the reclaimed lamports to X, so
    the write is only as attacker-chosen as X.
    """
    names = {field.name for field in getattr(accounts, "fields", ())}
    out: dict[str, set[str]] = {}
    for field in getattr(accounts, "fields", ()):
        attrs = getattr(field, "attrs", "")
        parents: set[str] = set()
        match = _SEEDS.search(attrs)
        if match is not None and re.search(r"\bbump\b", attrs):
            parents |= {name for name in re.findall(r"\b(\w+)\b", match.group(1))
                        if name in names and name != field.name}
        for pattern in _EDGE_ATTRS:
            parents |= {name for name in pattern.findall(attrs)
                        if name in names and name != field.name}
        if parents:
            out[field.name] = parents
    return out


def _singleton_pdas(accounts: Any) -> set[str]:
    """A PDA seeded only on constants has one address; the caller cannot pick it.

    A seed list needs ``bump`` to be verified at all, and it can only reference
    the struct's own fields or the instruction's ``args`` -- so a list with
    neither is a constant address. A string literal is stripped by the scanner,
    which is why the test is "names no field and no args", not "is all caps".
    """
    names = {field.name for field in getattr(accounts, "fields", ())}
    out: set[str] = set()
    for field in getattr(accounts, "fields", ()):
        attrs = getattr(field, "attrs", "")
        match = _SEEDS.search(attrs)
        if match is None or not re.search(r"\bbump\b", attrs):
            continue
        identifiers = set(re.findall(r"\b(\w+)\b", match.group(1)))
        if not (identifiers & (names - {field.name})) and not (
                identifiers & {"args", "_args"}):
            out.add(field.name)
    return out


def _with_seed_authority(bound: set[str],
                         parents: dict[str, set[str]]) -> set[str]:
    """A field pinned to an authorized account is authorized the same way."""
    out = set(bound)
    changed = True
    while changed:
        changed = False
        for field, owners in parents.items():
            if field not in out and out & owners:
                out.add(field)
                changed = True
    return out


def _guard_text(fn: Any, accounts: Any, modules: Any) -> str:
    """The handler's checks plus the accounts struct's ``impl`` helpers.

    Anchor puts a handler's authorization in
    ``#[access_control(ctx.accounts.validate())]`` -- a method on the accounts
    struct, not in the handler body -- which is where Squads keeps every one of
    its guards. Reading only the body saw none of them.
    """
    parts = [text for _name, text, _impl in _reachable(fn, modules)]
    struct_name = _bare_type(getattr(accounts, "name", ""))
    impls = [methods for impl_name, methods in _helper_index(modules)[2].items()
             if _bare_type(impl_name) == struct_name]
    # The accounts struct's impl declares the handler; a *state* struct that
    # shares its name (Squads has two `ProgramConfig`s) declares only its
    # `invariant`. Prefer the impl that carries the handler.
    own = [methods for methods in impls if fn.name in methods]
    for methods in (own or impls):
        parts.extend(methods.values())
    # `self.<field>` inside the accounts struct's impl is that field.
    return re.sub(r"\bself\s*\.\s*", "", "\n".join(parts))


def _helper_index(modules: Any) -> tuple[dict[str, list[str]], dict[str, str],
                                        dict[str, dict[str, str]]]:
    by_name: dict[str, list[str]] = {}
    by_qual: dict[str, str] = {}
    by_impl: dict[str, dict[str, str]] = {}
    for module in modules:
        for f in getattr(module, "functions", ()):
            by_name.setdefault(f.name, []).append(f.body)
            enclosing = getattr(f, "enclosing_mod", "")
            if enclosing:
                by_qual[f"{enclosing}::{f.name}"] = f.body
            impl = getattr(f, "enclosing_impl", "")
            if impl:
                by_impl.setdefault(impl, {})[f.name] = f.body
    return by_name, by_qual, by_impl


def _parse_use(raw: str) -> list[tuple[str, str]]:
    """Expand one ``use`` statement into ``(local_name, qualified_path)`` pairs."""
    text = raw.strip()
    if "{" in text:
        prefix = text[:text.index("{")].rstrip(":")
        inner = text[text.index("{") + 1:text.rindex("}")]
        out: list[tuple[str, str]] = []
        for part in inner.split(","):
            part = part.strip()
            if not part:
                continue
            if " as " in part:
                name, alias = part.rsplit(" as ", 1)
                out.append((alias.strip(), f"{prefix}::{name.strip()}"))
            else:
                out.append((part, f"{prefix}::{part}"))
        return out
    if " as " in text:
        base, alias = text.rsplit(" as ", 1)
        return [(alias.strip(), base.strip())]
    return [(text.split("::")[-1], text)]


def _file_imports(module: Any) -> dict[str, str]:
    """Local name -> imported path; a name two ``use``s disagree on is dropped."""
    out: dict[str, str] = {}
    for raw in getattr(module, "uses", ()):
        for name, target in _parse_use(raw):
            if name in out and out[name] != target:
                out.pop(name, None)  # ambiguous: never guess
            else:
                out[name] = target
    return out


def _resolve(call: str, by_name: dict[str, list[str]],
             by_qual: dict[str, str], imports: dict[str, str],
             impl_scope: str = "", by_impl: Optional[dict[str, dict[str, str]]] = None,
             is_self: bool = False) -> Optional[str]:
    """Resolve a call (``fn`` or ``path::fn``) to its body; ambiguous is ``None``.

    ``self.method()`` resolves inside the caller's own ``impl`` block, so a
    method name shared by several impls is no longer ambiguous there.
    """
    if is_self and by_impl is not None:
        body = by_impl.get(impl_scope, {}).get(call)
        if body is not None:
            return body
    parts = call.lstrip(":").split("::")
    if parts and parts[0] in imports:
        parts = imports[parts[0]].split("::") + parts[1:]
    for k in (len(parts), 2):
        if 2 <= k <= len(parts):
            body = by_qual.get("::".join(parts[-k:]))
            if body is not None:
                return body
    if len(parts) == 1:
        bodies = by_name.get(parts[0], [])
        return bodies[0] if len(bodies) == 1 else None
    return None


def _reachable(fn: Any, modules: Any) -> list[tuple[str, str, str]]:
    """Every function body the handler can reach, by the resolver's own rules."""
    by_name, by_qual, by_impl = _helper_index(modules)
    imports: dict[str, str] = {}
    for module in modules:
        if fn in getattr(module, "functions", ()):
            imports = _file_imports(module)
            break
    seen: set[str] = set()
    stack: list[tuple[str, str, str]] = [
        (fn.name, getattr(fn, "body", ""), getattr(fn, "enclosing_impl", ""))]
    out: list[tuple[str, str, str]] = []
    while stack:
        name, text, impl = stack.pop()
        if name in seen:
            continue
        seen.add(name)
        out.append((name, text, impl))
        for receiver, called in re.findall(r"(?:(\w+)\.)?([\w:]+)(?=\s*\()", text):
            called = called.lstrip(":")
            if called in seen:
                continue
            resolved = _resolve(called, by_name, by_qual, imports,
                                impl_scope=impl, by_impl=by_impl,
                                is_self=(receiver == "self"))
            if resolved is not None:
                stack.append((called, resolved, impl if receiver == "self" else ""))
    return out


def _cpi_program_fields(text: str, accounts: Any) -> set[str]:
    """The accounts struct fields that are the program of a CPI in this text."""
    locals_ = dict(_PROGRAM_LOCAL.findall(text))
    names = {field.name for field in accounts.fields}
    found: set[str] = set()
    for target in _CPI_CONTEXT.findall(text) + _INVOKE_FIRST.findall(text):
        field = locals_.get(target, target)
        if field in names:
            found.add(field)
    return found


def _typed_program_cpi(text: str, accounts: Any) -> bool:
    """A CPI whose program account is checked: a ``Program<'info, T>`` field
    (Anchor enforces ``T::id()``), a fixed instruction constructor, or a key
    comparison against the program account itself."""
    if _FIXED_PROGRAM.search(text):
        return True
    targets = _cpi_program_fields(text, accounts)
    for field in targets:
        pattern = (r"\b" + re.escape(field) + r"\s*\.\s*key\(\)\s*[!=]="
                   r"|[!=]=\s*[\w\.]*" + re.escape(field) + r"\s*\.\s*key\(\)")
        if re.search(pattern, text):
            return True
    typed = {field.name for field in accounts.fields
             if _PROGRAM_TYPE.search(getattr(field, "type", "") or "")}
    return bool(targets & typed)


def _callee_registry(reports: Any) -> dict[str, tuple[str, Any]]:
    """``StructName -> (module name, accounts)`` for the callees in reach."""
    out: dict[str, tuple[str, Any]] = {}
    for report in reports or ():
        for module in getattr(report, "modules", ()):
            for accounts in getattr(module, "accounts", ()) or ():
                out.setdefault(getattr(accounts, "name", ""),
                               (module.name, accounts))
    return out


def _callee_binds(field: Any, accounts: Any) -> bool:
    """The callee binds the account: a signer/constraint/has_one, an ``init``
    (the program creates it, so it cannot be an existing victim's account), or
    a PDA seeded only on constants."""
    if _is_bound(field):
        return True
    if re.search(r"\binit\b", getattr(field, "attrs", "") or ""):
        return True
    return field.name in _singleton_pdas(accounts)


def _delegated(text: str, accounts: Any,
               callees: dict[str, tuple[str, Any]]) -> dict[str, str]:
    """Caller fields whose account is handed to a callee that binds it."""
    own = {field.name for field in accounts.fields}
    out: dict[str, str] = {}
    for struct_name, body in _CPI_LITERAL.findall(text):
        callee = callees.get(struct_name)
        if callee is None:
            continue
        module_name, callee_accounts = callee
        for callee_field, caller_field in _CPI_PAIR.findall(body):
            if caller_field not in own:
                continue
            field = next((f for f in callee_accounts.fields
                          if f.name == callee_field), None)
            if field is not None and _callee_binds(field, callee_accounts):
                out[caller_field] = f"{module_name}.{struct_name}.{callee_field}"
    return out


def _cpi_unchecked(fn: Any, modules: Any, accounts: Any = None) -> bool:
    """True when the instruction reaches an ``invoke`` with no program-id check
    anywhere in the call graph it can reach across every module. A qualified
    call (``helpers::check``) is resolved by its path; an ambiguous bare name is
    unchecked, never assumed checked."""
    if not _CPI.search(getattr(fn, "body", "")):
        return False
    joined = "\n".join(text for _name, text, _impl in _reachable(fn, modules))
    if _CPI_CHECK.search(joined):
        return False
    if accounts is not None and _typed_program_cpi(joined, accounts):
        return False
    return True


class SolanaTarget(PureState):
    """An executable reference model of an Anchor program's account writes.

    ``declared`` and ``skipped`` are the denominator: every instruction the tree
    declares, and the ones whose ``#[derive(Accounts)]`` struct could not be
    resolved. A target built from a subset must never read as complete, so the
    coverage ledger is carried on the target itself.
    """

    name = "anchor-program"

    def __init__(self, ops: tuple[AnchorOp, ...],
                 declared: tuple[str, ...] = (),
                 skipped: tuple[tuple[str, str], ...] = ()) -> None:
        self._ops = {op.name: op for op in ops}
        self._declared = declared or tuple(op.name for op in ops)
        self._skipped = skipped
        self.name = "anchor:" + (ops[0].name.split(".", 1)[0] if ops else "program")

    @property
    def declared_instructions(self) -> tuple[str, ...]:
        return self._declared

    @property
    def skipped_instructions(self) -> tuple[tuple[str, str], ...]:
        return self._skipped

    @property
    def model_coverage(self) -> dict:
        """Every declared instruction, with the unresolved ones as named gaps."""
        contract = self.name
        functions = []
        for name in self._declared:
            functions.append({
                "contract": contract, "name": name, "signature": name,
                "path": "", "line": 0, "visibility": "external",
                "reachable": True, "status": "MODELLED",
                "reason": "declared operation of an Anchor accounts struct",
                "modelled_statements": 0,
            })
        for name, reason in self._skipped:
            functions.append({
                "contract": contract, "name": name, "signature": name,
                "path": "", "line": 0, "visibility": "external",
                "reachable": True, "status": "UNMODELLED", "reason": reason,
                "modelled_statements": 0,
            })
        delegated = [(name, field, where)
                     for name, op in self._ops.items()
                     for field, where in op.delegated]
        notes = [f"anchor target: {len(self._declared)} of "
                 f"{len(self._declared) + len(self._skipped)} declared "
                 f"operation(s) modelled"]
        if delegated:
            name, field, where = delegated[0]
            notes.append(
                f"{len(delegated)} account(s) trusted through a callee CPI "
                f"(first: {name} {field} -> {where}); the callee's own struct "
                f"binds it")
        return {
            "contracts": [contract],
            "functions": functions,
            "notes": tuple(notes),
            "available": True,
        }

    def reset(self) -> dict[str, Any]:
        return {"written": {}, "owner": {}, "signer": "", "cpi_unchecked": False,
                "raw_unbound": {}, "typed_unbound": {}}

    def ops(self) -> list[OpSpec]:
        return [OpSpec(name, ["attacker", "victim"], {}, description="instruction")
                for name in self._ops]

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec("authorization",
                          "no unbound raw writable account", _authorized),
            # Reported, never dropped: an unbound typed account is usually the
            # caller's own, so it is a lead rather than the attack class.
            InvariantSpec("unbound-account",
                          "no unbound typed account Anchor already validates",
                          _typed_unbound, severity_if_broken="low"),
            InvariantSpec("cpi-program-id", "no unchecked CPI program id", _cpi_checked),
        ]

    def step(self, state: dict[str, Any], op_name: str, actor: str,
             params: dict[str, Any]) -> None:
        op = self._ops.get(op_name)
        if op is None:
            return
        state["signer"] = actor
        state["cpi_unchecked"] = op.cpi_unchecked
        for field, bound in op.mut_fields:
            state["written"][field] = actor
            state["owner"][field] = actor if bound else "victim"
            if not bound:
                bucket = ("raw_unbound" if field in op.raw_fields
                          else "typed_unbound")
                state[bucket][field] = True

    def snapshot(self, state: dict[str, Any]) -> dict[str, Any]:
        return {"written": dict(state["written"]), "owner": dict(state["owner"])}


def _authorized(state: Any) -> bool:
    """No instruction writes a raw account that nothing binds.

    ``AccountInfo``/``UncheckedAccount`` verify no program owner and deserialize
    no layout, so an unbound one is an account the caller chooses and the
    program then writes -- the class the doctrine names.
    """
    return not state["raw_unbound"]


def _typed_unbound(state: Any) -> bool:
    """No instruction writes an unbound typed account either.

    Anchor checks the owner and the layout of an ``Account<T>`` /
    ``InterfaceAccount<T>``, so this is normally the caller's own account. It is
    a lead, not the attack class, and it is still reported.
    """
    return not state["typed_unbound"]


def _cpi_checked(state: Any) -> bool:
    """No instruction makes a CPI without a program-id check."""
    return not state["cpi_unchecked"]


def _bare_type(name: str) -> str:
    """``<'info> VaultTransactionCreate<'info>@1451`` -> ``VaultTransactionCreate``."""
    text = str(name).split("@", 1)[0].strip()
    while text.startswith("<"):
        depth = 0
        for index, char in enumerate(text):
            if char == "<":
                depth += 1
            elif char == ">":
                depth -= 1
                if depth == 0:
                    text = text[index + 1:].strip()
                    break
        else:
            return ""
    return text.split("<", 1)[0].strip()


def _accounts_registry(modules: list[Any]) -> dict[str, Any]:
    """Every ``#[derive(Accounts)]`` struct in the tree, by name.

    Anchor programs commonly declare the struct in the instruction's own module
    and the ``#[program]`` entry in ``lib.rs``; resolving only within one module
    silently dropped every handler that used ``Context<Self>`` or an imported
    struct.
    """
    registry: dict[str, Any] = {}
    for module in modules:
        for accounts in getattr(module, "accounts", ()) or ():
            name = getattr(accounts, "name", "")
            if name:
                registry.setdefault(name, accounts)
    return registry


def build_solana_target(report: Any,
                        callees: Any = ()) -> Optional[SolanaTarget]:
    """Build a :class:`SolanaTarget` from an Anchor ``RustSurfaceReport``.

    Every instruction the tree declares is accounted for. ``Self`` resolves to
    the enclosing ``impl`` type, a struct declared in another module resolves
    through the tree-wide registry, and an instruction whose struct cannot be
    resolved is carried as a named gap rather than silently dropped. ``callees``
    are the reports of the programs this one can CPI into, used only to resolve
    a delegation: an account the caller does not bind is trusted only when the
    callee's own struct binds it, and the evidence travels with the op.
    """
    modules = list(getattr(report, "modules", ()))
    callee_registry = _callee_registry(callees)
    registry = _accounts_registry(modules)
    candidates: list[tuple[bool, str, str, Any, Any]] = []
    skipped: list[tuple[str, str]] = []
    for module in modules:
        if not getattr(module, "anchor", False):
            continue
        for fn in getattr(module, "functions", ()):
            struct_name = getattr(fn, "accounts_struct", "")
            if not struct_name:
                continue
            label = f"{module.name}.{fn.name}"
            if struct_name == "Self":
                struct_name = _bare_type(getattr(fn, "enclosing_impl", ""))
                if not struct_name:
                    own = list(getattr(module, "accounts", ()) or ())
                    if len(own) == 1:
                        struct_name = _bare_type(getattr(own[0], "name", ""))
            else:
                struct_name = _bare_type(struct_name)
            if not struct_name:
                skipped.append((label, "the accounts struct could not be "
                                       "resolved from `Self`"))
                continue
            accounts = module.accounts_for(struct_name)
            if accounts is None:
                accounts = registry.get(struct_name)
            if accounts is None:
                skipped.append((label, f"the accounts struct `{struct_name}` "
                                       f"was not resolved in this tree"))
                continue
            # The handler (a free function in the instruction's module) is the
            # body; the `lib.rs` wrapper only forwards to it.
            candidates.append((module.name == "lib", module.name, fn.name, fn,
                               accounts))

    ops: list[AnchorOp] = []
    declared: list[str] = []
    seen: set[tuple[str, str]] = set()
    for _is_lib, module_name, fn_name, fn, accounts in sorted(
            candidates, key=lambda c: (c[0], c[1], c[2])):
        key = (fn_name, getattr(accounts, "name", ""))
        if key in seen:
            continue
        seen.add(key)
        signers = _signer_names(accounts)
        text = _guard_text(fn, accounts, modules)
        if _PRIVILEGED_GUARD.search(text):
            # Named, never silent: the instruction leaves the attacker's surface
            # and the coverage ledger reports it as a gap.
            skipped.append((f"{module_name}.{fn_name}",
                            "guarded by an admin/authority membership check "
                            "(`is_admin`-shaped) that an unprivileged caller "
                            "cannot satisfy; outside this attacker's surface"))
            continue
        declared.append(f"{module_name}.{fn_name}")
        guard_bound, pinned = _guard_relations(text, signers)
        bound = ({field.name for field in accounts.fields if _is_bound(field)}
                 | _singleton_pdas(accounts) | guard_bound)
        bound |= _has_one_pins(accounts, bound)
        bound |= _helper_key_pins(text, accounts, modules, bound)
        parents = _seed_parents(accounts)
        pinned.update(_inline_pda_pins(text, {f.name for f in accounts.fields}))
        for field, owners in pinned.items():
            parents.setdefault(field, set()).update(owners)
        bound = _with_seed_authority(bound, parents)
        delegated = _delegated(text, accounts, callee_registry)
        bound |= set(delegated)
        mut_fields = tuple(
            (field.name, field.name in bound)
            for field in accounts.fields
            if "mut" in getattr(field, "attrs", "")
        )
        raw_fields = tuple(field.name for field in accounts.fields
                           if _is_raw(field))
        cpi = _cpi_unchecked(fn, modules, accounts)
        if mut_fields or cpi:
            ops.append(AnchorOp(f"{module_name}.{fn_name}", mut_fields,
                                cpi_unchecked=cpi,
                                delegated=tuple(sorted(delegated.items())),
                                raw_fields=raw_fields))
    if not ops:
        return None
    return SolanaTarget(tuple(ops), declared=tuple(declared),
                        skipped=tuple(skipped))
