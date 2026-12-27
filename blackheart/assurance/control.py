"""Find the control instead of manufacturing it.

A witness means nothing until the same sequence is rejected by a control. The
pipeline has always accepted a control the *operator* supplied
(``--control-source``), and the capability statement named that as an external
input BLACKHEART could not supply: "it cannot manufacture the control (a patched
twin must exist or be supplied)".

Manufacturing one would be dishonest -- an in-engine "fix" I wrote myself would
prove only that my patch rejects my attack. What is honest and automatic is to
**find** a genuinely different implementation of the same interface and use it:

  * a guarded twin in the same tree (``SafeBank``/``FixedVault``/``PatchedToken``),
  * a reference implementation of the same interface from a dependency (the
    canonical ERC20 beside a bespoke token).

The rule that keeps this honest is that a control must be *different code with
the same external surface*: same interface, different body. A twin that shares
the vulnerable body is the vulnerable contract under another name, so its
agreement proves nothing and it is refused. When no twin exists the answer is
``NOT_FOUND`` -- a named gap in the record, never a guessed control and never a
silent clean.

Nothing here executes anything; it selects the pair, and the existing certifier
proves the witness does not reproduce on it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Mapping, Sequence

if TYPE_CHECKING:  # a type-only import: the module stays stdlib-light
    from ..ingest.solidity import ContractSurface

#: Names that mark an implementation as the corrected counterpart. Kept narrow:
#: a name is a hint that picks between candidates, never the reason a control is
#: accepted (the interface and the body decide that).
GUARDED_NAME = re.compile(
    r"(?:^|_)(?:safe|fixed|patched|secure|guard(?:ed)?|reference|canonical|"
    r"correct(?:ed)?|mitigated)(?:$|_)|(?:Safe|Fixed|Patched|Secure|Guarded|"
    r"Reference|Canonical|Corrected|Mitigated)",
)

#: A surface is compared on the functions an attacker can actually call: the
#: external entry points, by name and arity. Visibility is not enough on its own
#: because a twin may legitimately expose the same API as ``external`` where the
#: vulnerable one used ``public``.
def _external_api(surface) -> set[str]:
    api: set[str] = set()
    for fn in surface.functions:
        if fn.is_constructor or fn.declaration_only:
            continue
        if fn.visibility not in ("public", "external"):
            continue
        api.add(f"{fn.name}/{len(fn.params)}")
    return api


def _body_of(surface) -> str:
    return "\n".join(fn.body for fn in surface.functions if fn.body).strip()


def _normalise(body: str) -> str:
    return re.sub(r"\s+", " ", body).strip()


@dataclass(frozen=True)
class AutoControl:
    """The result of looking for a control. ``status`` is the only honest answer."""

    #: FOUND | NOT_FOUND | AMBIGUOUS | IDENTICAL | NOT_APPLICABLE (a model
    #: this rule does not read, e.g. a Python tree).
    status: str
    contract: str = ""
    path: str = ""
    reason: str = ""
    #: Contracts that matched the interface but were not selected, with why.
    rejected: tuple[tuple[str, str], ...] = ()
    #: 0.0-1.0: the fraction of the vulnerable surface's API the twin implements.
    interface_overlap: float = 0.0

    @property
    def found(self) -> bool:
        return self.status == "FOUND"

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "contract": self.contract,
            "path": self.path,
            "reason": self.reason,
            "rejected": [{"contract": n, "why": w} for n, w in self.rejected],
            "interface_overlap": round(self.interface_overlap, 3),
        }


def _interface_score(vulnerable, twin) -> tuple[float, int]:
    """How much of the vulnerable API the twin implements, and how much extra it adds.

    A control should be a *drop-in*: it must answer the same calls the witness
    makes. Extra API is allowed (a guarded twin often exposes ``pause``), so the
    score counts the covered share first and prefers the smallest superset.
    """
    mine, theirs = _external_api(vulnerable), _external_api(twin)
    if not mine:
        return 0.0, 0
    covered = len(mine & theirs) / len(mine)
    extra = len(theirs - mine)
    return covered, extra


def discover_in_tree(source: str, contract: str) -> "AutoControl":
    """Find the guarded twin of ``contract`` inside ``source``'s own tree.

    The same selection rule the source pipeline uses (`find_guarded_twin`), read
    through the one tree-hygiene rule (`control.load_source_tree`: build output,
    vendored dependencies and harness trees are not part of the target). It never
    invents a control: an unnamed vulnerable contract is ``NOT_FOUND`` with that
    reason, and a same-body sibling is refused rather than used as a fabricated
    fix.
    """
    if not contract:
        return AutoControl("NOT_FOUND",
                           reason="no vulnerable contract was named, so a guarded "
                                  "twin cannot be selected (pass --contract)")
    from ..control import load_source_tree
    from ..ingest.solidity import scan_source

    try:
        files = load_source_tree(source)
    except Exception as exc:  # noqa: BLE001 -- an unreadable tree is a reason
        return AutoControl("NOT_FOUND", reason=f"the tree could not be read: {exc}")

    surfaces = [surface for path, text in sorted(files.items())
                for surface in scan_source(text, path)]
    if not surfaces:
        return AutoControl("NOT_FOUND",
                           reason=f"no Solidity contract was recovered from {source}")
    return find_guarded_twin(surfaces, contract)


def find_guarded_twin(
    surfaces: Mapping[str, "ContractSurface"] | Sequence["ContractSurface"],
    vulnerable: str,
    *,
    min_overlap: float = 0.6,
    require_name_hint: bool = True,
) -> AutoControl:
    """Select the corrected counterpart of ``vulnerable`` from the same sources.

    ``surfaces`` is an iterable of :class:`ContractSurface` (or a mapping name ->
    surface). Selection order:

      1. a different contract that covers >= ``min_overlap`` of the vulnerable
         external API **and** carries a guarded-name hint;
      2. otherwise, if exactly one contract covers the API and has a *different
         body*, it is still not selected by name -- it is reported ``AMBIGUOUS``
         so an operator names it, because an unlabelled sibling is as likely to be
         a second vulnerable variant as a fix.

    A candidate whose body is identical to the vulnerable one is refused: it is
    the same code, so its rejection of the witness would be fabricated.
    """
    items = list(surfaces.values()) if isinstance(surfaces, Mapping) else list(surfaces)
    by_name = {s.name: s for s in items}
    if vulnerable not in by_name:
        return AutoControl("NOT_FOUND", reason=f"no recovered surface named {vulnerable!r}")
    mine = by_name[vulnerable]
    vulnerable_body = _normalise(_body_of(mine))

    scored: list[tuple[float, int, "ContractSurface"]] = []
    rejected: list[tuple[str, str]] = []
    for surface in items:
        if surface.name == vulnerable:
            continue
        overlap, extra = _interface_score(mine, surface)
        if overlap < min_overlap:
            continue
        if _normalise(_body_of(surface)) == vulnerable_body:
            rejected.append((surface.name, "identical body: it is the same code, "
                                           "so it cannot prove the fix"))
            continue
        scored.append((overlap, extra, surface))

    if not scored:
        return AutoControl(
            "NOT_FOUND",
            reason=(f"no contract covers at least {min_overlap:.0%} of {vulnerable}'s "
                    "external API with a different body"),
            rejected=tuple(rejected),
        )

    hinted = [c for c in scored if GUARDED_NAME.search(c[2].name)]
    if not hinted:
        names = ", ".join(f"{c[2].name} ({c[0]:.0%})" for c in scored)
        return AutoControl(
            "AMBIGUOUS",
            reason=(f"{names} implement the same interface but none is named as a "
                    "guarded twin; name the control explicitly"),
            rejected=tuple(rejected),
            interface_overlap=max(c[0] for c in scored),
        )

    # Highest interface coverage, then the smallest superset, then a name hint.
    hinted.sort(key=lambda c: (-c[0], c[1], c[2].name))
    overlap, _extra, chosen = hinted[0]
    return AutoControl(
        "FOUND",
        contract=chosen.name,
        path=getattr(chosen, "path", ""),
        reason=(f"{chosen.name} implements {overlap:.0%} of {vulnerable}'s external "
                "API with a different body and is named as a guarded twin"),
        rejected=tuple(rejected) + tuple(
            (c[2].name, "a higher-coverage or smaller twin was preferred")
            for c in hinted[1:]),
        interface_overlap=overlap,
    )
