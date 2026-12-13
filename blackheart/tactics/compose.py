"""Match learned tactics to a target, and compose new ones from what is learned.

Two jobs, both deterministic and both bounded:

* **Match.** A usable tactic applies when at least one of its signals appears in
  the target and, when it declares a conjunction (``context``), at least one of
  those appears too. A match is a lead with a line number -- never a finding.
* **Compose.** Two tactics whose classes chain (a manipulated oracle that feeds a
  withdrawal) become a *new* tactic the corpus records as ``PROPOSED``: it needs
  both mechanisms' fingerprints in one target before it applies, and it stays a
  lead until a witness certifies it. That is how the corpus grows without a new
  engine: every composed tactic still probes through the objective model of the
  class it ends in.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional

from .corpus import TacticCorpus
from .model import Tactic, make_tactic

#: ``A then B``: the classes that chain in the doctrine's own vocabulary. A pair
#: absent from this table is not composed -- composition is declared, not guessed.
COMPOSES: dict[str, tuple[str, ...]] = {
    "oracle-manipulation": ("asset-theft", "slippage-manipulation", "liquidation-bypass"),
    "callback-reentrancy": ("asset-theft", "accounting-manipulation"),
    "access-control": ("privilege-escalation", "asset-theft"),
    "accounting-manipulation": ("unbacked-debt", "asset-theft"),
    "governance-manipulation": ("asset-theft", "privilege-escalation"),
    "signature-bypass": ("replay-forgery", "asset-theft"),
    "ordering-timing": ("slippage-manipulation", "asset-theft"),
    "state-inconsistency": ("asset-theft", "accounting-manipulation"),
    "unbacked-debt": ("asset-theft",),
    "liquidation-bypass": ("asset-theft",),
    "silent-transfer-failure": ("accounting-manipulation", "asset-theft"),
    "rounding-precision": ("asset-theft", "unbacked-debt"),
    "cross-protocol-trust": ("asset-theft", "oracle-manipulation"),
    "cross-chain-replay": ("asset-theft",),
    "reward-manipulation": ("asset-theft",),
    "decimals-mismatch": ("accounting-manipulation",),
    "denial-of-service": ("state-inconsistency",),
}

MAX_COMPOSED = 40


@dataclass(frozen=True)
class Match:
    """One tactic's evidence against one target."""

    tactic_id: str
    category: str
    hits: tuple[str, ...]
    context_hits: tuple[str, ...]
    line: int = 0
    file: str = ""

    @property
    def matched(self) -> bool:
        return bool(self.hits)

    def to_dict(self) -> dict:
        return {
            "tactic": self.tactic_id,
            "category": self.category,
            "hits": list(self.hits),
            "context_hits": list(self.context_hits),
            "line": self.line,
            "file": self.file,
            "matched": self.matched,
        }


def match_text(tactic: Tactic, text: str) -> Optional[Match]:
    """The tactic's evidence in ``text``, or ``None`` when it does not apply."""
    if not tactic.usable:
        return None
    hits = tuple(s for s in tactic.signals if s in text)
    if not hits:
        return None
    context_hits = tuple(c for c in tactic.context if c in text)
    if tactic.context and not context_hits:
        return None
    return Match(tactic_id=tactic.id, category=tactic.category, hits=hits,
                 context_hits=context_hits)


def _first_line(text: str, needles: Iterable[str]) -> int:
    best = 0
    for needle in needles:
        position = text.find(needle)
        if position < 0:
            continue
        line = text.count("\n", 0, position) + 1
        if best == 0 or line < best:
            best = line
    return best


def match_tree(tactics: Iterable[Tactic], path: str | Path, *,
               max_files: int = 200) -> list[Match]:
    """Every tactic that applies to a source tree, with the file and line."""
    root = Path(path)
    files: list[Path] = []
    if root.is_file():
        files = [root]
    elif root.is_dir():
        for candidate in sorted(root.rglob("*")):
            if candidate.is_file() and candidate.suffix in (".sol", ".vy", ".rs", ".go",
                                                            ".js", ".ts", ".py"):
                files.append(candidate)
            if len(files) >= max_files:
                break
    out: list[Match] = []
    for tactic in tactics:
        if not tactic.usable:
            continue
        for file in files:
            try:
                text = file.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            found = match_text(tactic, text)
            if found is None:
                continue
            out.append(Match(
                tactic_id=found.tactic_id, category=found.category, hits=found.hits,
                context_hits=found.context_hits,
                line=_first_line(text, found.hits), file=str(file),
            ))
    return out


def compose(corpus: TacticCorpus, *, max_chains: int = MAX_COMPOSED) -> tuple[Tactic, ...]:
    """New ``A then B`` tactics from the usable ones, declared pairs only."""
    usable = corpus.usable()
    by_category: dict[str, list[Tactic]] = {}
    for tactic in usable:
        by_category.setdefault(tactic.category, []).append(tactic)
    composed: list[Tactic] = []
    seen: set[tuple[str, str]] = set()
    for first in usable:
        for second_category in COMPOSES.get(first.category, ()):
            pair = (first.category, second_category)
            # One chain per class pair: a second tactic of the same class would
            # repeat the same question under a different name.
            if pair in seen or second_category not in by_category:
                continue
            seen.add(pair)
            if len(composed) >= max_chains:
                return tuple(composed)
            composed.append(_chain(first, by_category[second_category][0]))
    return tuple(composed)


def _chain(first: Tactic, second: Tactic) -> Tactic:
    from .model import Provenance

    name = f"{first.name} then {second.name}"
    text = f"{name}|{first.id}|{second.id}"
    return make_tactic(
        name=name,
        family=second.family,
        mechanism=(f"{first.mechanism} Then, once the target is in that state, "
                   f"{second.mechanism}"),
        provenance=Provenance.of("blackheart-composition", text),
        category=second.category,
        signals=first.signals,
        context=second.signals,
        preconditions=first.preconditions + second.preconditions,
        probe=f"run the {second.category} model with the {first.category} precondition",
        evidence="a witness that needs both mechanisms, and the guarded twin's rejection",
        limitations=(
            "a declared composition: it says the two classes can chain, not that this "
            "target chains them; both fingerprints must appear before it applies"
        ),
        primitive="",
        proposed=True,
        ident=f"chain-{first.category}-{second.category}",
    )
