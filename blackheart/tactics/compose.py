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

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional

from .corpus import TacticCorpus
from .extract import MECHANISM_SIGNALS
from .model import Tactic, UNMAPPED, make_tactic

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


def _catalog() -> dict[str, str]:
    """The modelled classes and their own words, read from the objective catalog.

    Reading the catalog instead of restating it means a new modelled class is
    immediately composable and immediately nameable by ``nearest_category``.
    """
    from ..objectives import _OBJECTIVE_CATALOG

    return {key: f"{value.get('title', '')} {value.get('description', '')}"
            for key, value in _OBJECTIVE_CATALOG.items()}


_CATALOG_WORDS = _catalog()
#: The modelled classes, in a stable order.
MODELLED: tuple[str, ...] = tuple(sorted(_CATALOG_WORDS))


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


#: Source suffixes a tactic can match. Move and TON are here so a lesson learned
#: on Sui, Aptos or TON is not silently unmatchable.
CODE_SUFFIXES = frozenset({
    ".sol", ".vy", ".rs", ".go", ".js", ".ts", ".py",
    ".move", ".fc", ".func", ".tact", ".tolk",
})

#: Vendored and generated trees that never belong to the target's own code.
_SKIP_DIRS = frozenset({
    "node_modules", ".git", "__pycache__", "target", "build", "dist",
    "vendor", "third_party", "artifacts", "cache", "out", "lib",
})

#: How many code files one plan reads. Large enough for a real protocol, small
#: enough to finish; when it is hit the report says so instead of going quiet.
MAX_MATCH_FILES = 2000


@dataclass(frozen=True)
class MatchReport:
    """The matches, and how much of the tree was actually read."""

    matches: tuple["Match", ...] = ()
    files_scanned: int = 0
    files_available: int = 0

    @property
    def truncated(self) -> bool:
        return self.files_available > self.files_scanned

    def to_dict(self) -> dict:
        return {"matches": len(self.matches), "files_scanned": self.files_scanned,
                "files_available": self.files_available,
                "truncated": self.truncated}


def _code_files(root: Path) -> list[Path]:
    if root.is_file():
        return [root] if root.suffix in CODE_SUFFIXES else []
    out: list[Path] = []
    for directory, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            name for name in dirnames
            if name not in _SKIP_DIRS
            and not (Path(directory) / name).is_symlink())
        for name in sorted(filenames):
            path = Path(directory) / name
            if path.suffix in CODE_SUFFIXES and path.is_file():
                out.append(path)
    return out


def match_tree_report(tactics: Iterable[Tactic], path: str | Path, *,
                      max_files: int = MAX_MATCH_FILES) -> MatchReport:
    """Every tactic that applies to a tree, with the files actually read.

    Each file is read once and tested against every tactic, so the cost is one
    pass over the tree rather than one pass per tactic.
    """
    usable = [tactic for tactic in tactics if tactic.usable]
    files = _code_files(Path(path))
    scanned = files[:max_files]
    out: list[Match] = []
    for file in scanned:
        try:
            text = file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for tactic in usable:
            found = match_text(tactic, text)
            if found is None:
                continue
            out.append(Match(
                tactic_id=found.tactic_id, category=found.category, hits=found.hits,
                context_hits=found.context_hits,
                line=_first_line(text, found.hits), file=str(file),
            ))
    return MatchReport(tuple(out), len(scanned), len(files))


def match_tree(tactics: Iterable[Tactic], path: str | Path, *,
               max_files: int = MAX_MATCH_FILES) -> list[Match]:
    """Every tactic that applies to a source tree, with the file and line."""
    return list(match_tree_report(tactics, path, max_files=max_files).matches)


def class_pairs(corpus: TacticCorpus, *,
                min_support: int = 2) -> tuple[tuple[str, str, str, int], ...]:
    """The class pairs the corpus will compose, with where each came from.

    **Executed** pairs come first: the engine reproduced the chain on real code,
    which outranks prose. **Observed** pairs follow -- two or more distinct public
    documents name both classes. **Declared** pairs fill what neither covers, and
    are marked as a prior. One entry per ordered pair, strongest origin winning.
    """
    pairs: dict[tuple[str, str], tuple[str, str, str, int]] = {}
    for edge in corpus.executed_edges().values():
        first, second = str(edge["first"]), str(edge["second"])
        pairs[(first, second)] = (first, second, "executed", int(edge.get("support", 1)))
    for edge in corpus.observed_edges(min_support=min_support).values():
        first, second = str(edge["first"]), str(edge["second"])
        pairs.setdefault((first, second), (first, second, "observed",
                                          int(edge["support"])))
    for first, seconds in COMPOSES.items():
        for second in seconds:
            pairs.setdefault((first, second), (first, second, "declared", 0))
    order = {"executed": 0, "observed": 1, "declared": 2}
    return tuple(pairs[key] for key in
                 sorted(pairs, key=lambda k: (order.get(pairs[k][2], 3), k)))


def compose(corpus: TacticCorpus, *, max_chains: int = MAX_COMPOSED,
            min_support: int = 2) -> tuple[Tactic, ...]:
    """New ``A then B`` tactics, learned from documents and filled from the prior."""
    usable = corpus.usable()
    by_category: dict[str, list[Tactic]] = {}
    for tactic in usable:
        by_category.setdefault(tactic.category, []).append(tactic)
    composed: list[Tactic] = []
    for first, second, origin, support in class_pairs(corpus,
                                                      min_support=min_support):
        if len(composed) >= max_chains:
            break
        head, tail = by_category.get(first), by_category.get(second)
        if not head or not tail:
            # A pair with no usable tactic on either side is not a question the
            # corpus can ask yet: it is a gap, not a chain.
            continue
        composed.append(_chain(head[0], tail[0], origin=origin, support=support))
    return tuple(composed)


def nearest_category(tactic: Tactic, *, limit: int = 3) -> tuple[tuple[str, int], ...]:
    """The modelled classes closest to an unmapped mechanism, by shared words.

    This is a lead for the next model to build, not a classification: the score
    is the count of distinct distinctive words the class and the tactic share, and
    a zero score says the corpus has nothing near it.
    """
    words = _words(f"{tactic.name} {tactic.mechanism}")
    scored: list[tuple[str, int]] = []
    for category in MODELLED:
        shared = len(words & _words(" ".join(MECHANISM_SIGNALS.get(category, ()))
                                    + " " + _CATALOG_WORDS.get(category, "")))
        if shared:
            scored.append((category, shared))
    scored.sort(key=lambda item: (-item[1], item[0]))
    return tuple(scored[:limit])


def unmodelled_mechanisms(corpus: TacticCorpus, text: str, *,
                          limit: int = 5) -> tuple[dict, ...]:
    """Learned mechanisms that speak like this target but have no model.

    An ``UNMAPPED`` tactic is a public write-up whose class the engine cannot
    execute. If the target shares its distinctive words, the target may exhibit a
    mechanism the engine is blind to -- and that must be reported, because a
    search that cannot name it cannot look for it. This is a coverage warning, not
    a finding: the words are shared, nothing is proven.
    """
    lowered = text.lower()
    out: list[dict] = []
    for tactic in corpus.tactics:
        if tactic.status != UNMAPPED:
            continue
        words = _words(f"{tactic.name} {tactic.mechanism}")
        if len(words) < 3:
            continue
        shared = {w for w in words if w in lowered}
        if len(shared) < 2 or len(shared) < 0.4 * len(words):
            continue
        out.append({
            "tactic": tactic.id,
            "name": tactic.name,
            "shared": sorted(shared)[:6],
            "nearest": [{"category": c, "score": n}
                        for c, n in nearest_category(tactic, limit=2)],
        })
        if len(out) >= limit:
            break
    return tuple(out)


_STOP = set("the a an of to in on for with and or is are be by as at from that this "
            "it its their into when which while not no".split())


def _words(text: str) -> set[str]:
    return {w for w in re.findall(r"[a-z][a-z\-]{3,}", text.lower()) if w not in _STOP}


def _chain(first: Tactic, second: Tactic, *, origin: str = "declared",
           support: int = 0) -> Tactic:
    from .model import Provenance

    name = f"{first.name} then {second.name}"
    text = f"{name}|{first.id}|{second.id}"
    source = f"blackheart-composition:{origin}"
    if support:
        text += f"|support={support}"
    return make_tactic(
        name=name,
        family=second.family,
        mechanism=(f"{first.mechanism} Then, once the target is in that state, "
                   f"{second.mechanism}"),
        provenance=Provenance.of(source, text),
        category=second.category,
        signals=first.signals,
        context=second.signals,
        preconditions=first.preconditions + second.preconditions,
        probe=f"run the {second.category} model with the {first.category} precondition",
        evidence="a witness that needs both mechanisms, and the guarded twin's rejection",
        limitations=(
            (f"reproduced {support} time(s) by this engine: the chain is proven on the "
             f"targets in the corpus, not on this one; both fingerprints must appear "
             f"before it applies")
            if origin == "executed" else
            (f"observed in {support} public document(s): they name both classes, which "
             f"is evidence the two chain in practice -- not that this target chains "
             f"them; both fingerprints must appear before it applies")
            if origin == "observed" else
            ("a declared composition: it says the two classes can chain, not that this "
             "target chains them; both fingerprints must appear before it applies")
        ),
        primitive="",
        proposed=True,
        ident=f"chain-{first.category}-{second.category}",
    )
