"""Sibling access-control asymmetry: one path checks the guard, its sibling does not.

The VeryLazyTech habit applied to contracts: *a check exists on one path and is
missing on the next.* For each **authority** state slot (owner/admin/role/...)
that is written by several externally-callable functions, if at least one writer
carries a recognised access-control guard and another writer of the **same slot**
does not, the unguarded writer is a lead -- a sibling that most likely should
have been guarded (an unguarded ``setOwner`` next to a guarded
``transferOwnership``, an unguarded ``setAdmin`` next to a guarded one).

It is a **lead, never a finding**: the operator triages whether the slot is
genuinely authority-bearing. Only authority-named slots are compared, because a
non-authority slot (``balances`` written by a guarded ``mint`` and an unguarded
``transfer``) is normal, and comparing it would bury the real signal.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Iterable

from .solidity import ContractSurface, FunctionSurface, scan_source

#: State slots whose name marks them as authority-bearing. A guard on one writer
#: of such a slot is strong evidence the sibling writer was meant to have it too.
AUTHORITY_SLOT_RE = re.compile(
    r"(owner|admin|role|operator|governor|minter|pauser|upgrader|manager|"
    r"authority|controller|guardian|keeper|signer|relayer)",
    re.IGNORECASE,
)

#: A write operator. Excludes ``==``/``<=``/``>=``/``!=`` so a comparison is not
#: read as a write.
_WRITE_OP = r"(?:(?:<<|>>|[+\-*/%&|^])?=(?!=)|\+\+|--)"

#: Build output / vendored trees and harness trees, skipped like every reader.
_SKIP_DIRS = {
    ".git", "node_modules", "lib", "out", "cache", "artifacts", "build",
    "vendor", "dependencies", "test", "tests", "testing", "script", "scripts",
    "mock", "mocks", "snapshots", "dev",
}
_SKIP_SUFFIX = (".t.sol", ".s.sol")


@dataclass(frozen=True)
class GuardAsymmetry:
    """One authority slot written by both a guarded and an unguarded function."""

    contract: str
    path: str
    slot: str
    guarded: tuple[str, ...]
    unguarded: tuple[str, ...]
    guard_kinds: tuple[str, ...]
    line: int
    #: ``LEAD`` when a writer is genuinely unguarded; ``UNKNOWN`` when the only
    #: non-guarded writer applies a guard-shaped modifier whose body is nowhere in
    #: the tree (an unvendored dependency), so "unguarded" would be a guess.
    status: str = "LEAD"
    unknown: tuple[str, ...] = ()
    unknown_modifiers: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        out = {
            "kind": "guard_asymmetry",
            "status": self.status,
            "contract": self.contract,
            "path": self.path,
            "line": self.line,
            "slot": self.slot,
            "guarded": list(self.guarded),
            "unguarded": list(self.unguarded),
            "guard_kinds": list(self.guard_kinds),
            "unknown": list(self.unknown),
            "unknown_modifiers": list(self.unknown_modifiers),
        }
        if self.status == "LEAD":
            out["reason"] = (
                f"authority slot {self.slot!r} is written by guarded "
                f"{', '.join(self.guarded)} but also by unguarded "
                f"{', '.join(self.unguarded)}; the unguarded sibling is a likely "
                f"access-control omission (a lead, not a finding)"
                + (
                    f"; {', '.join(self.unknown)} could not be judged because "
                    f"{', '.join(self.unknown_modifiers)} is not declared in the "
                    f"tree (vendor the dependency that declares it)"
                    if self.unknown else ""
                )
            )
        else:
            out["reason"] = (
                f"authority slot {self.slot!r} is written by guarded "
                f"{', '.join(self.guarded)} and by {', '.join(self.unknown)}, whose "
                f"guard cannot be resolved because "
                f"{', '.join(self.unknown_modifiers)} is not declared in the tree; "
                f"this is UNKNOWN, not an unguarded writer and not a clean result "
                f"(vendor the dependency that declares the modifier)"
            )
        return out

    def render(self) -> str:
        kinds = "/".join(self.guard_kinds)
        if self.status != "LEAD":
            return (
                f"{self.path}:{self.line} {self.contract}.{self.slot} - guarded "
                f"({kinds}) by {', '.join(self.guarded)} but UNKNOWN by "
                f"{', '.join(self.unknown)}: {', '.join(self.unknown_modifiers)} "
                f"is not declared in the tree (not a finding, not a clean result)"
            )
        extra = (f"; {', '.join(self.unknown)} UNKNOWN "
                 f"({', '.join(self.unknown_modifiers)} unresolved)"
                 if self.unknown else "")
        return (
            f"{self.path}:{self.line} {self.contract}.{self.slot} - guarded "
            f"({kinds}) by {', '.join(self.guarded)} but unguarded by "
            f"{', '.join(self.unguarded)}{extra} (lead, not a finding)"
        )


def _modifier_body(contract: ContractSurface, name: str) -> str:
    for mod_name, body in contract.modifier_bodies:
        if mod_name == name:
            return body or ""
    return ""


_ALIAS_RE = re.compile(r"\b([A-Za-z_]\w*)\s*=\s*(?:self\.)?([A-Za-z_]\w*)\s*;")


def _aliases(text: str, state_vars: set[str]) -> dict[str, tuple[str, int]]:
    """Locals bound once to a state slot (``_admin: address = self.future_admin``).

    The two-step ownership handover checks ``msg.sender == _admin``, so the guard
    is real but names a local. A name assigned more than once is not trusted as
    an alias -- the later value may be anything.
    """
    seen: dict[str, int] = {}
    for m in _ALIAS_RE.finditer(text):
        seen[m.group(1)] = seen.get(m.group(1), 0) + 1
    out: dict[str, tuple[str, int]] = {}
    for m in _ALIAS_RE.finditer(text):
        name, src = m.group(1), m.group(2)
        if name in state_vars or seen[name] != 1:
            continue
        if src in state_vars or src == "owner":
            out[name] = (src, m.start())
    return out


#: A negated sender comparison that is followed by a revert. ``if (msg.sender !=
#: pendingOwner) revert`` is the ordinary spelling of a two-step handover's
#: second half, and reading only ``require(msg.sender == X)`` reported the
#: handover as an unguarded sibling of ``transferOwnership``.
_NEGATED_COMPARE_RE = re.compile(
    r"(?:msg\.sender\s*!=\s*([A-Za-z_]\w*)|([A-Za-z_]\w*)\s*!=\s*msg\.sender)")
_REVERT_AFTER = re.compile(r"\b(?:revert|throw|raise)\b|\b\w*Error\s*\(")


#: A sender expression: ``msg.sender``, or a value the code derives from one --
#: Across's ``_requireAdminSender`` checks
#: ``crossChainSender(MESSENGER) != crossDomainAdmin``, the L2-messenger spelling
#: of the same guard, and reading only ``msg.sender`` reported every
#: ``onlyAdmin`` writer as unguarded.
_SENDER_EXPR = r"(?:msg\.sender|[A-Za-z_][\w.]*[Ss]ender(?:\s*\([^()]*\))?)"

_SENDER_COMPARE_RE = re.compile(
    rf"(?:require|assert)\s*\(\s*(?:{_SENDER_EXPR}\s*==\s*([A-Za-z_]\w*)"
    rf"|([A-Za-z_]\w*)\s*==\s*{_SENDER_EXPR})")
_SENDER_NEGATED_RE = re.compile(
    rf"(?:{_SENDER_EXPR}\s*!=\s*([A-Za-z_]\w*)"
    rf"|([A-Za-z_]\w*)\s*!=\s*{_SENDER_EXPR})")


def _sender_slot(text: str, state_vars: set[str]) -> "str | None":
    """A *derived* sender compared against an authority slot.

    Narrower than ``_owner_slot`` on purpose: the compared slot must look like an
    authority, because a derived sender compared against a recipient is a
    self-only restriction, not access control.
    """
    for pattern in (_SENDER_COMPARE_RE, _SENDER_NEGATED_RE):
        for m in pattern.finditer(text):
            if pattern is _SENDER_NEGATED_RE and not _REVERT_AFTER.search(
                    text[m.end():m.end() + 240]):
                continue
            name = m.group(1) or m.group(2)
            if name in state_vars and AUTHORITY_SLOT_RE.search(name):
                return name
    return None


def _owner_slot(text: str, state_vars: set[str]) -> "str | None":
    """The state slot a sender comparison guards, if any.

    Only a **state** slot (or ``owner()``), directly or through a local alias
    bound earlier, counts: comparing ``msg.sender`` to a parameter (a
    self-transfer check) is not access control. Both spellings count -- the
    positive ``require(msg.sender == X)`` and the negated comparison that
    reverts (``if (msg.sender != X) revert``) -- because they express the same
    guard. A negated comparison with no revert after it is a branch or a
    restriction, never a guard.
    """
    ident = r"([A-Za-z_]\w*)(?:\s*\(\s*\))?"
    aliases = _aliases(text, state_vars)
    for pattern in (rf"require\s*\(\s*msg\.sender\s*==\s*{ident}",
                    rf"require\s*\(\s*{ident}\s*==\s*msg\.sender"):
        for m in re.finditer(pattern, text):
            name = m.group(1)
            if name in state_vars or name == "owner":
                return name
            bound = aliases.get(name)
            if bound and bound[1] < m.start():
                return bound[0]
    for m in _NEGATED_COMPARE_RE.finditer(text):
        if not _REVERT_AFTER.search(text[m.end():m.end() + 240]):
            continue
        name = m.group(1) or m.group(2)
        if name in state_vars or name == "owner":
            return name
        bound = aliases.get(name)
        if bound and bound[1] < m.start():
            return bound[0]
    return _sender_slot(text, state_vars)


#: ``require(roles[ADMIN_ROLE][msg.sender])`` -- a role table indexed by a role
#: *and* the caller. The single-index form is the same guard, so both are read.
_MEMBERSHIP_MAP_RE = re.compile(
    r"(?:require|assert)\s*\(\s*([A-Za-z_]\w*)\s*"
    r"(?:\[[^\]]*\]\s*)*\[\s*msg\.sender\s*\]"
)
_MEMBERSHIP_IN_RE = re.compile(
    r"(?:require|assert)\s*\(\s*msg\.sender\s+in\s+([A-Za-z_]\w*)")
_MEMBERSHIP_INDEX_RE = re.compile(
    r"if\s*\(?\s*([A-Za-z_]\w*)\s*\[\s*[A-Za-z_0-9]+\s*\]\s*==\s*msg\.sender")


def _membership_guard(text: str, state_vars: set[str]) -> "str | None":
    """``assert msg.sender in self.admins`` (or the loop form) over an authority set.

    The container must be authority-named: membership in a ``blacklist`` is a
    restriction, not an authorization, and must not excuse an unguarded writer.
    """
    aliases = _aliases(text, state_vars)
    for m in _MEMBERSHIP_MAP_RE.finditer(text):
        name = m.group(1)
        target = name if name in state_vars else (aliases.get(name) or (name,))[0]
        if AUTHORITY_SLOT_RE.search(target):
            return target
    for m in _MEMBERSHIP_IN_RE.finditer(text):
        name = m.group(1)
        target = name
        if name not in state_vars:
            bound = aliases.get(name)
            if not bound or bound[1] > m.start():
                continue
            target = bound[0]
        if AUTHORITY_SLOT_RE.search(target):
            return target
    # The loop form only guards if the loop can fail the caller: ``for ...: if
    # admins[i] == msg.sender: ... ; raise``. A matching ``if`` with no revert
    # is a branch, not an authorization.
    if not re.search(r"\braise\b|\brevert\b", text):
        return None
    for m in _MEMBERSHIP_INDEX_RE.finditer(text):
        name = m.group(1)
        target = name
        if name not in state_vars:
            bound = aliases.get(name)
            if not bound or bound[1] > m.start():
                continue
            target = bound[0]
        if AUTHORITY_SLOT_RE.search(target):
            return target
    return None


#: A one-shot initialiser. ``initialize`` writes the same config slots a guarded
#: setter writes, and calling it an unguarded sibling reported 22 false leads on
#: one real tree -- the write is gated to exactly once, which is a guard.
_ONE_SHOT_RE = re.compile(r"\b(?:initializer|reinitializer|onlyInitializing)\b")


def _guard_kind(text: str, state_vars: set[str]) -> "str | None":
    """The access-control guard a body/modifier checks, or ``None``."""
    if _owner_slot(text, state_vars):
        return "owner"
    if _membership_guard(text, state_vars):
        return "membership"
    if re.search(r"\b_checkOwner\s*\(", text):
        return "owner"
    if re.search(r"\b(?:hasRole|_checkRole)\s*\(", text):
        return "role"
    if "ecrecover(" in text or "ECDSA.recover(" in text:
        return "signature"
    if _ONE_SHOT_RE.search(text):
        return "one-shot"
    return None


#: How many internal helper hops a guard may live behind. ``onlyAdmin`` ->
#: ``_onlyAdmin()`` -> ``require(msg.sender == admin)`` is the ordinary shape of
#: every OpenZeppelin-style modifier, and reading only the modifier body made
#: that guard invisible -- which turned the guarded writer of a proxy's
#: ``pendingAdmin`` into a reported sibling of the unguarded one.
_MAX_GUARD_HOPS = 2

_INTERNAL_CALL_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(")


def _helper_text(contract: ContractSurface, text: str, depth: int = 0) -> str:
    """``text`` plus the bodies of the internal helpers it calls, bounded."""
    if depth >= _MAX_GUARD_HOPS:
        return text
    bodies = {f.name: (f.body or "") for f in contract.functions}
    extra: list[str] = []
    for name in set(_INTERNAL_CALL_RE.findall(text)):
        body = bodies.get(name)
        if body and body not in text:
            extra.append(_helper_text(contract, body, depth + 1))
    return " ".join([text, *extra]) if extra else text


#: A modifier name that *looks* like access control. Only such a modifier can make a
#: writer UNKNOWN when its body is absent: an unvendored ``nonReentrant`` must never
#: silence a real omission.
_GUARD_MODIFIER_RE = re.compile(
    r"(?i)(only|auth|owner|admin|role|guardian|governance|permission|restrict|signer)")


def _modifier_declared(contract: ContractSurface, name: str) -> bool:
    return any(mod_name == name for mod_name, _ in contract.modifier_bodies)


def guard_kind(func: FunctionSurface, contract: ContractSurface) -> "str | None":
    """The strongest recognised access-control guard on ``func`` (modifiers first).

    A modifier whose body only calls a guard-only helper (``onlyAdmin`` ->
    ``_onlyAdmin()``) is resolved through that helper, because the guard is one
    hop away from the modifier, not absent.

    A guard-shaped modifier that is applied but declared nowhere in the tree means
    the dependency that declares it is not vendored: the guard may well exist, so
    the writer is ``unresolved:<mod>`` (UNKNOWN) and never "unguarded".
    """
    state_vars = set(contract.state_vars)
    unresolved: "str | None" = None
    for mod in func.modifiers:
        if _ONE_SHOT_RE.fullmatch(mod or ""):
            return "one-shot"
        body = _modifier_body(contract, mod)
        if (not body and mod and _GUARD_MODIFIER_RE.search(mod)
                and not _modifier_declared(contract, mod)):
            unresolved = unresolved or mod
            continue
        kind = (_guard_kind(_helper_text(contract, body), state_vars)
                or _helper_modifier_guard(contract, body, state_vars))
        if kind:
            return kind
    body = func.body or ""
    kind = (_guard_kind(_helper_text(contract, body), state_vars)
            or _helper_modifier_guard(contract, body, state_vars))
    if kind:
        return kind
    return f"unresolved:{unresolved}" if unresolved else None


def _helper_modifier_guard(contract: ContractSurface, text: str,
                           state_vars: set[str], depth: int = 0) -> "str | None":
    """A helper declared ``internal override onlyOwner {}`` carries its guard in a
    modifier, so the body alone reads as unguarded.

    Across's ``Ethereum_SpokePool._requireAdminSender() internal override
    onlyOwner {}`` is exactly that shape.
    """
    if depth >= _MAX_GUARD_HOPS:
        return None
    for name in set(_INTERNAL_CALL_RE.findall(text)):
        for helper in contract.functions:
            if helper.name != name:
                continue
            for mod in helper.modifiers:
                if _ONE_SHOT_RE.fullmatch(mod or ""):
                    return "one-shot"
                body = _modifier_body(contract, mod)
                kind = (_guard_kind(_helper_text(contract, body), state_vars)
                        or _helper_modifier_guard(contract, body, state_vars, depth + 1))
                if kind:
                    return kind
    return None


def written_slots(func: FunctionSurface, contract: ContractSurface) -> set[str]:
    """State slots ``func`` writes (assignment, compound assignment, inc/dec, delete)."""
    body = func.body or ""
    out: set[str] = set()
    for name in contract.state_vars:
        esc = re.escape(name)
        if re.search(rf"\b{esc}\b\s*(?:\[[^\]]*\]\s*)*{_WRITE_OP}", body):
            out.add(name)
        elif re.search(rf"\bdelete\s+{esc}\b", body):
            out.add(name)
    return out


#: A call in the assigned expression: ``rewardPerTokenStored = rewardPerToken()``
#: computes the next value, so the slot is an accumulator, not a configuration.
_CALL_IN_RHS_RE = re.compile(r"\b[A-Za-z_]\w*(?:\.\w+)*\s*\(")

_CONFIG_WRITE_RE = re.compile(
    rf"\b([A-Za-z_]\w*)\b\s*(?:\[[^\]]*\]\s*)*({_WRITE_OP})")


def is_config_write(body: str, slot: str) -> bool:
    """Whether every write to ``slot`` in ``body`` *sets* it rather than moves it.

    A setter assigns a value that does not read the slot (``fee = v``); a counter
    moves a running total (``fee += v``), derives the next value from the current
    one (``fee = fee * 2``) or clears it (``delete fee``). Only the first is a
    configuration the author gated, so only the first makes an unguarded sibling
    an authority question -- a counter written by an unguarded ``claim`` is
    accounting, not access control.
    """
    if re.search(rf"\bdelete\s+{re.escape(slot)}\b", body):
        return False
    for match in _CONFIG_WRITE_RE.finditer(body):
        if match.group(1) != slot:
            continue
        if match.group(2) != "=":
            return False
        rhs = body[match.end():match.end() + 120].split(";", 1)[0]
        if re.search(rf"\b{re.escape(slot)}\b", rhs):
            return False
        if _CALL_IN_RHS_RE.search(rhs):
            return False
    return True


def _is_entry(func: FunctionSurface) -> bool:
    return (
        not func.is_constructor
        and not func.declaration_only
        and func.externally_callable
        and func.state_changing
    )


def find_contract_asymmetries(contract: ContractSurface) -> list[GuardAsymmetry]:
    """Authority-slot writers that disagree on whether they are guarded."""
    writers: dict[str, list[tuple[FunctionSurface, "str | None", bool]]] = {}
    for func in contract.functions:
        if not _is_entry(func):
            continue
        kind = guard_kind(func, contract)
        for slot in written_slots(func, contract):
            writers.setdefault(slot, []).append(
                (func, kind, is_config_write(func.body or "", slot)))

    leads: list[GuardAsymmetry] = []
    types = dict(contract.state_types)
    for slot in sorted(writers):
        entries = writers[slot]
        if not AUTHORITY_SLOT_RE.search(slot):
            # A non-authority slot is compared only when it is a **configuration**:
            # a scalar every writer *sets*, not a running total. A guarded ``mint``
            # beside an unguarded ``transfer`` writes a per-actor ledger (a mapping,
            # and a counter), which is normal and must stay quiet.
            typ = (types.get(slot) or "").strip()
            if typ.startswith("mapping") or "[" in typ:
                continue
            if not all(is_config for _, _, is_config in entries):
                continue
        guarded = [(f, k) for f, k, _ in entries
                   if k and not k.startswith("unresolved:")]
        unknown = [(f, k) for f, k, _ in entries
                   if k and k.startswith("unresolved:")]
        unguarded = [(f, k) for f, k, _ in entries if not k]
        if not guarded or not (unguarded or unknown):
            continue
        leads.append(
            GuardAsymmetry(
                contract=contract.name,
                path=contract.path,
                slot=slot,
                guarded=tuple(sorted({f.name for f, _ in guarded})),
                unguarded=tuple(sorted({f.name for f, _ in unguarded})),
                guard_kinds=tuple(sorted({k for _, k in guarded})),
                line=min(f.line for f, _ in (unguarded or unknown)),
                status="LEAD" if unguarded else "UNKNOWN",
                unknown=tuple(sorted({f.name for f, _ in unknown})),
                unknown_modifiers=tuple(sorted(
                    {k.split(":", 1)[1] for _, k in unknown})),
            )
        )
    return leads


def iter_solidity_files(root: str | Path) -> Iterable[Path]:
    """Every production ``.sol`` under ``root`` (build/vendor/harness trees skipped)."""
    base = Path(root)
    if base.is_file():
        yield base
        return
    for path in sorted(base.rglob("*.sol")):
        # Judge the path relative to the root the operator named: naming a
        # harness directory directly means it *is* the target, exactly as
        # control.load_source_tree treats it. Using absolute parts silently
        # skipped every fixture under tests/.
        try:
            parts = set(path.relative_to(base).parts)
        except ValueError:
            parts = set(path.parts)
        if parts & _SKIP_DIRS:
            continue
        if path.name.endswith(_SKIP_SUFFIX):
            continue
        yield path


def _inheritance_registry(base: Path) -> dict[str, ContractSurface]:
    """Every surface the tree can name: its own contracts, then resolved dependencies.

    A guard is usually *inherited*: ``onlyRole`` and ``onlyOwner`` are declared by
    an OpenZeppelin base, so a lexer-only read of the child finds no modifier body
    and reports every role-guarded writer as unguarded. The registry is what lets
    the merge see the base, and it is built lazily -- a tree with no inheritance
    never pays for it.
    """
    from ..control import load_source_tree
    from .import_resolve import resolve_tree
    from .model_gap import _scan_registry

    registry = _scan_registry(load_source_tree(base, suffixes=(".sol",)))
    try:
        resolved, _gaps = resolve_tree(base)
    except Exception:  # noqa: BLE001 - resolution must not sink the scan
        resolved = {}
    for name, surface in resolved.items():
        registry.setdefault(name, surface)
    return registry


def scan_tree(root: str | Path) -> list[GuardAsymmetry]:
    """Find guard asymmetries in every production Solidity file under ``root``."""
    from .synthesize import _resolve_inheritance

    base = Path(root)
    leads: list[GuardAsymmetry] = []
    registry: "dict[str, ContractSurface] | None" = None
    for path in iter_solidity_files(base):
        rel = str(path.relative_to(base)) if base.is_dir() else path.name
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for contract in scan_source(text, rel):
            if contract.kind != "contract":
                continue
            surface = contract
            if contract.bases:
                if registry is None:
                    registry = _inheritance_registry(base if base.is_dir()
                                                     else base.parent)
                try:
                    surface = _resolve_inheritance(contract, registry)
                except Exception:  # noqa: BLE001 - one contract's merge is not the tree's
                    surface = contract
            leads.extend(find_contract_asymmetries(surface))
    return leads


def iter_vyper_files(root: str | Path) -> Iterable[Path]:
    """Every production ``.vy`` under ``root`` (build/vendor/harness trees skipped)."""
    base = Path(root)
    if base.is_file():
        yield base
        return
    for path in sorted(base.rglob("*.vy")):
        if set(path.parts) & _SKIP_DIRS:
            continue
        yield path


def scan_vyper_tree(root: str | Path) -> list[GuardAsymmetry]:
    """Find guard asymmetries in every production Vyper module under ``root``.

    The Vyper front end reuses :func:`blackheart.ingest.vyper_synth.vyper_to_surface`,
    so a body reaches the same ``require(msg.sender == <slot>)`` form the Solidity
    reader sees. A slot renamed to dodge a parameter collision is reported under
    its source name.
    """
    from .vyper_synth import vyper_to_surface

    base = Path(root)
    leads: list[GuardAsymmetry] = []
    for path in iter_vyper_files(base):
        rel = str(path.relative_to(base)) if base.is_dir() else path.name
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        contract = vyper_to_surface(text, name=path.stem, path=rel)
        for lead in find_contract_asymmetries(contract):
            leads.append(replace(lead, slot=lead.slot.removesuffix("__state")))
    return leads
