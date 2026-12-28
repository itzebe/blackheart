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
    #: The bug only exists under wrapping arithmetic. On ``^0.8`` the subtraction
    #: this mutation exposes reverts instead of wrapping, so removing the check
    #: creates no bug and scoring it as a miss would accuse the engine of missing
    #: something that is not there.
    wrapping_only: bool = False

    def applies(self, text: str) -> bool:
        if self.wrapping_only and re.search(r"pragma\s+solidity[^;]*0\.8", text):
            return False
        return all(token in text for token in self.requires) and bool(
            re.search(self.pattern, text, re.MULTILINE))

    def apply(self, text: str) -> tuple[str, int]:
        """Return ``(mutated_text, replacements)``; the first match only."""
        return re.subn(self.pattern, self.replacement, text, count=1, flags=re.MULTILINE)

    def caught_by(self, invariant_id: str) -> bool:
        if not self.expects:
            return False
        return any(f":{family}:" in invariant_id for family in self.expects)

    def to_dict(self) -> dict:
        return {"key": self.key, "title": self.title, "category": self.category,
                "expects": list(self.expects)}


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
