"""Source-level bugs to create, each mapped to the invariant that should catch it.

A mutation is not a finding and not a test of the target: it is a probe of the
*engine*. Each entry states the bug class it creates, the objective category it
belongs to, and the invariant family that must notice it. A mutant the engine
misses is a named gap in the engine, which is what makes the catalogue useful.

Every pattern is deliberately narrow. A mutation that fires on a shape it does
not understand would score the engine against a bug nobody wrote, so an entry
that does not match is ``NOT_APPLICABLE`` rather than a miss.
"""

from __future__ import annotations

import re

from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class SourceMutation:
    """One source-level bug, its class, and the family that should catch it."""

    key: str
    title: str
    category: str
    #: Invariant-family prefixes (``authorization``, ``solvency``, ``cap``, ...)
    #: that count as catching this mutant. Empty means no invariant expresses
    #: the class, so a clean result is an honest survivor rather than a defect.
    expects: tuple[str, ...]
    pattern: str
    replacement: str
    #: Substrings that must appear before the mutation is applicable at all.
    requires: tuple[str, ...] = ()
    #: A multi-statement mutation: ``(mutated_text, replacements)``, given the
    #: source and the contract it must act on. Used where a regex over one
    #: statement cannot express the bug (a statement reorder, an injected member).
    transform: Callable[..., tuple[str, int]] | None = None
    #: The bug only exists under wrapping arithmetic. On ``^0.8`` the subtraction
    #: this mutation exposes reverts instead of wrapping, so removing the check
    #: creates no bug and scoring it as a miss would accuse the engine of missing
    #: something that is not there.
    wrapping_only: bool = False

    def applies(self, text: str) -> bool:
        if self.wrapping_only and re.search(r"pragma\s+solidity[^;]*0\.8", text):
            return False
        if not all(token in text for token in self.requires):
            return False
        if self.transform is not None:
            return self.transform(text, contract="")[1] > 0
        return bool(re.search(self.pattern, text, re.MULTILINE))

    def apply(self, text: str, contract: str = "") -> tuple[str, int]:
        """Return ``(mutated_text, replacements)``; the first match only."""
        if self.transform is not None:
            return self.transform(text, contract=contract)
        return re.subn(self.pattern, self.replacement, text, count=1, flags=re.MULTILINE)

    def caught_by(self, invariant_id: str) -> bool:
        if not self.expects:
            return False
        return any(f":{family}:" in invariant_id for family in self.expects)

    def to_dict(self) -> dict:
        return {"key": self.key, "title": self.title, "category": self.category,
                "expects": list(self.expects)}


_DEBIT_LINE = re.compile(r"^[ \t]*balanceOf\[\s*msg\.sender\s*\]\s*-=\s*[^;\n]+;[ \t]*$")


def reorder_debit_after_call(text: str, contract: str = "") -> tuple[str, int]:
    """Move a ledger debit after the external call that follows it.

    The checks-effects-interactions violation: while the call is out, the
    ledger still reads as if the funds were there. One statement moves, so a
    regex over a single statement cannot express it.
    """
    lines = text.splitlines(keepends=True)
    for i, line in enumerate(lines):
        if not _DEBIT_LINE.match(line.rstrip("\n")):
            continue
        for j in range(i + 1, min(i + 8, len(lines))):
            if "call{value:" not in lines[j]:
                continue
            end = j
            while end < len(lines) and not lines[end].rstrip().endswith(";"):
                end += 1
            debit = lines.pop(i)
            lines.insert(end, debit)
            return "".join(lines), 1
    return text, 0


def _contract_close(text: str, contract: str) -> int:
    """The index of the closing brace of ``contract``'s own block, or -1."""
    if not contract:
        return -1
    match = re.search(rf"\bcontract\s+{re.escape(contract)}\b[^{{]*\{{", text)
    if match is None:
        return -1
    depth = 0
    for index in range(match.end() - 1, len(text)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return index
    return -1


def _append_member(body: str) -> Callable[..., tuple[str, int]]:
    """Insert a member into the target contract's block, not the file's last brace.

    A file that declares an interface after the contract would otherwise receive
    the injected backdoor, which is a mutation of code nobody asked about.
    """
    def transform(text: str, contract: str = "") -> tuple[str, int]:
        idx = _contract_close(text, contract)
        if idx < 0:
            idx = text.rstrip().rfind("}")
        if idx < 0:
            return text, 0
        return text[:idx] + body + "\n" + text[idx:], 1
    return transform


_SUPPLY_WRITE = re.compile(r"([A-Za-z_]\w*)\s*\+=\s*[^;]*;")
_LEDGER_WRITE = re.compile(r"([A-Za-z_]\w*)\[\s*[^\]]+\]\s*\+=\s*[^;]*;")
_AUTHORITY_WRITE = re.compile(
    r"^[ \t]*((?:owner|_owner|admin|_admin|curator|governor|controller))\s*=", re.M)


def inject_unauthorized_mint(text: str, contract: str = "") -> tuple[str, int]:
    """Add an unguarded mint, naming the ledger and supply the source actually uses.

    A hardcoded ``balanceOf``/``totalSupply`` writes a phantom slot on a contract
    that spells its state ``_balances``/``_totalSupply`` -- the mutation would be
    a bug nobody wrote. The names come from the source's own writes.
    """
    supply = next((m.group(1) for m in _SUPPLY_WRITE.finditer(text)
                   if "supply" in m.group(1).lower() or m.group(1).lower() == "total"),
                  "")
    ledger = next((m.group(1) for m in _LEDGER_WRITE.finditer(text)
                   if "balance" in m.group(1).lower()), "")
    if not supply or not ledger:
        return text, 0
    return _append_member(
        f"    function __bfMint() external {{ {ledger}[msg.sender] += {supply}; }}"
    )(text, contract=contract)


def inject_owner_overwrite(text: str, contract: str = "") -> tuple[str, int]:
    """Add an unguarded authority overwrite, naming the slot the source writes."""
    match = _AUTHORITY_WRITE.search(text)
    if match is None:
        return text, 0
    slot = match.group(1)
    return _append_member(
        f"    function __bfTake() external {{ {slot} = msg.sender; }}")(text, contract=contract)


CATALOGUE: tuple[SourceMutation, ...] = (
    SourceMutation(
        key="drop-owner-guard",
        title="an authority setter loses its owner check",
        category="access-control",
        expects=("authorization",),
        requires=("owner",),
        pattern=r"^[ \t]*require\(\s*msg\.sender\s*==\s*(?:owner|admin|curator)\s*\);[ \t]*\n",
        replacement="",
    ),
    SourceMutation(
        key="drop-balance-check",
        title="a withdrawal loses its balance precondition (wrapping arithmetic)",
        category="accounting-manipulation",
        expects=("solvency", "conservation"),
        requires=("balanceOf",),
        wrapping_only=True,
        pattern=(r"^[ \t]*require\(\s*balanceOf\[\s*msg\.sender\s*\]\s*>=\s*"
                 r"[^;\n]+\);[ \t]*\n"),
        replacement="",
    ),
    SourceMutation(
        key="flip-ledger-debit",
        title="a ledger debit becomes a credit",
        category="accounting-manipulation",
        expects=("solvency", "conservation"),
        requires=("balanceOf",),
        pattern=r"(balanceOf\[\s*msg\.sender\s*\])\s*-=\s*([^;\n]+);",
        replacement=r"\1 += \2;",
    ),
    SourceMutation(
        key="duplicate-credit",
        title="a ledger credit is applied twice",
        category="accounting-manipulation",
        expects=("conservation", "solvency"),
        requires=("balanceOf",),
        pattern=r"^([ \t]*)(balanceOf\[\s*msg\.sender\s*\]\s*\+=\s*[^;\n]+;)[ \t]*$",
        replacement=r"\1\2\n\1\2",
    ),
    SourceMutation(
        key="drop-supply-cap",
        title="a mint loses its supply cap",
        category="unbacked-debt",
        expects=("cap",),
        requires=("cap",),
        pattern=r"^[ \t]*require\(\s*totalSupply[^;\n]*cap[^;\n]*\);[ \t]*\n",
        replacement="",
    ),
    SourceMutation(
        key="reorder-debit-after-call",
        title="a ledger debit moves after the external call (reentrancy)",
        category="callback-reentrancy",
        expects=("solvency",),
        requires=("balanceOf", "call{value:"),
        pattern="",
        replacement="",
        transform=reorder_debit_after_call,
        # On ^0.8 the second debit underflows and reverts, so the reorder is not
        # exploitable with a per-actor ledger; the bug is the wrapping-arithmetic
        # one. Scoring the ^0.8 shape as a miss would accuse a correct model.
        wrapping_only=True,
    ),
    SourceMutation(
        key="duplicate-supply-credit",
        title="a mint raises the supply twice",
        category="accounting-manipulation",
        expects=("conservation", "cap"),
        requires=("totalSupply",),
        pattern=r"^([ \t]*)(totalSupply\s*\+=\s*[^;\n]+;)[ \t]*$",
        replacement=r"\1\2\n\1\2",
    ),
    SourceMutation(
        key="drop-allowance-debit",
        title="a transferFrom spends a holder's balance without consuming the allowance",
        category="access-control",
        expects=("allowance-consumption",),
        requires=("allowance", "transferFrom"),
        pattern=r"^[ \t]*allowance\[\s*[^\]]+\]\[\s*msg\.sender\s*\]\s*-=\s*[^;\n]+;[ \t]*$",
        replacement="",
    ),
    SourceMutation(
        key="drop-allowance-assignment",
        title="a transferFrom spends a holder's balance without consuming the allowance (assignment spelling)",
        category="access-control",
        expects=("allowance-consumption",),
        requires=("allowance", "transferFrom"),
        pattern=(r"^[ \t]*allowance\[\s*(?!msg\.sender\b)[A-Za-z_]\w*\s*\]\[\s*msg\.sender\s*\]"
                 r"\s*=[^=;][^;]*;[ \t]*$"),
        replacement="",
    ),
    SourceMutation(
        key="inject-unauthorized-mint",
        title="an unguarded mint is injected into the contract",
        category="unbacked-debt",
        expects=("conservation", "cap"),
        requires=(),
        pattern="",
        replacement="",
        transform=inject_unauthorized_mint,
    ),
    SourceMutation(
        key="inject-owner-overwrite",
        title="an unguarded authority overwrite is injected",
        category="access-control",
        expects=("authorization",),
        requires=(),
        pattern="",
        replacement="",
        transform=inject_owner_overwrite,
    ),
    SourceMutation(
        key="drop-nonzero-amount",
        title="a zero-amount input check is removed",
        category="accounting-manipulation",
        expects=(),
        requires=("amount",),
        pattern=r"^[ \t]*require\(\s*(?:amount|_amount)\s*>\s*0\s*\);[ \t]*\n",
        replacement="",
    ),
)


def validate() -> None:
    """Every entry names a real objective category; the catalogue cannot drift."""
    from ..objectives import _OBJECTIVE_CATALOG

    unknown = sorted({m.category for m in CATALOGUE} - set(_OBJECTIVE_CATALOG))
    if unknown:
        raise ValueError(f"bugfactory: unknown objective categor(ies): {unknown}")


validate()


def by_key(key: str) -> SourceMutation | None:
    return next((m for m in CATALOGUE if m.key == key), None)
