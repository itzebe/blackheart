"""Per-chain depth: what BLACKHEART can actually *do* with each language in a tree.

``blackheart languages`` states the depth each language has in the abstract.  This
module answers the question a target asks: of the chains this tree actually
carries production code in, which ones can be *executed* against, which can only
be replayed from a spec, and which are a rule pack whose hits are leads only.

The verdict is fail-closed by construction: a chain whose deepest layer is a rule
pack is ``SHALLOW`` no matter how many files it has, because a clean scan is not a
secure program.  ``scan`` never upgrades a tier -- it reads
:mod:`blackheart.languages`, which is the one place the tier is decided.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from . import languages
from .source_tree import is_production_path

DEEP = "DEEP"
REPRO_ONLY = "REPRO_ONLY"
LEADS_ONLY = "LEADS_ONLY"
INFRA = "INFRA"

STATUS_ORDER = (DEEP, REPRO_ONLY, LEADS_ONLY, INFRA)


@dataclass(frozen=True)
class ChainDepth:
    """One language present in a tree, and the deepest layer that can run on it."""

    language: str
    tier: str
    files: int
    models: tuple[str, ...] = ()
    repro: str = ""
    command: str = ""
    limitation: str = ""

    @property
    def status(self) -> str:
        if self.tier == languages.TIER_EXECUTABLE:
            return DEEP
        if self.tier == languages.TIER_REPRO_ONLY:
            return REPRO_ONLY
        if self.tier == languages.TIER_INFRA:
            return INFRA
        return LEADS_ONLY

    @property
    def shallow(self) -> bool:
        return self.status in (REPRO_ONLY, LEADS_ONLY)

    @property
    def next_action(self) -> str:
        if not self.shallow:
            return ""
        if self.status == REPRO_ONLY:
            return (
                f"derive an executable model for {self.language}: today only a "
                f"spec can be replayed ({self.repro}), so no witness can be "
                f"produced from this tree's own source"
            )
        return (
            f"raise {self.language} above a rule pack: a LEAD is never a finding, "
            f"so this chain can be flagged but not certified"
        )


@dataclass
class DepthReport:
    source: str
    chains: list[ChainDepth] = field(default_factory=list)
    unreadable_dirs: list[str] = field(default_factory=list)

    @property
    def gaps(self) -> list[ChainDepth]:
        return [c for c in self.chains if c.shallow]

    @property
    def verdict(self) -> str:
        return "SHALLOW" if self.gaps else DEEP

    @property
    def code_chains(self) -> list[ChainDepth]:
        return [c for c in self.chains if c.status != INFRA]


def _suffix_index() -> dict[str, str]:
    index: dict[str, str] = {}
    for language in languages.all_languages():
        for suffix in language.extensions:
            index.setdefault(suffix.lower(), language.name)
    return index


def _count_by_language(root: Path) -> tuple[dict[str, int], list[str]]:
    index = _suffix_index()
    counts: dict[str, int] = {}
    unreadable: list[str] = []

    def walk(directory: Path) -> None:
        try:
            entries = list(directory.iterdir())
        except OSError:
            unreadable.append(str(directory))
            return
        for entry in entries:
            if entry.is_symlink():
                continue
            if entry.is_dir():
                walk(entry)
                continue
            try:
                relative = entry.relative_to(root).as_posix()
            except ValueError:
                relative = entry.name
            if not is_production_path(relative):
                continue
            language = index.get(entry.suffix.lower())
            if language:
                counts[language] = counts.get(language, 0) + 1

    walk(root)
    return counts, unreadable


def scan(source: str | Path) -> DepthReport:
    """Measure every chain the tree carries production code in."""

    root = Path(source).expanduser().resolve()
    if not root.is_dir():
        raise NotADirectoryError(str(root))
    counts, unreadable = _count_by_language(root)
    report = DepthReport(source=str(root), unreadable_dirs=unreadable)
    for name, files in sorted(counts.items()):
        language = languages.get(name)
        if language is None:  # pragma: no cover - the index comes from the registry
            continue
        report.chains.append(
            ChainDepth(
                language=language.name,
                tier=language.tier,
                files=files,
                models=language.models,
                repro=language.repro,
                command=language.command,
                limitation=language.limitation,
            )
        )
    return report


def render(report: DepthReport) -> str:
    deep = [c for c in report.code_chains if not c.shallow]
    lines = [
        f"depth-scan: {len(report.code_chains)} code chain(s) in {report.source}; "
        f"{len(deep)} executable, {len(report.gaps)} shallow",
    ]
    for chain in report.chains:
        lines.append(
            f"  {chain.language:<20} {chain.status:<11} tier={chain.tier:<12} "
            f"files={chain.files:<4} deepest={chain.command or '-'}"
        )
    if report.gaps:
        lines.append("")
        lines.append("shallow chains -- a lead or a replay is not a certification:")
        for chain in report.gaps:
            lines.append(f"  {chain.language}: {chain.next_action}")
    if report.unreadable_dirs:
        lines.append("")
        lines.append(f"could not read {len(report.unreadable_dirs)} directory(ies); "
                     f"a partial walk is not a complete depth scan")
    lines.append(
        "note: a tier states what a chain can be derived into; it is not a coverage "
        "claim. `blackheart funnel --source` measures how much of a given tree the "
        "model actually read, and fails closed when it read but derived nothing"
    )
    lines.append("")
    if report.verdict == "SHALLOW":
        lines.append(
            "SHALLOW - at least one chain in this tree has no executable model, so a "
            "no-violation verdict over it would be clean over code the engine cannot run"
        )
    else:
        lines.append("DEEP - every chain in this tree has an executable model")
    return "\n".join(lines)


def as_dict(report: DepthReport) -> dict:
    return {
        "source": report.source,
        "verdict": report.verdict,
        "chains": [
            {
                "language": c.language,
                "status": c.status,
                "tier": c.tier,
                "files": c.files,
                "models": list(c.models),
                "reproduction": c.repro,
                "deepest": c.command,
                "limitation": c.limitation,
                "next_action": c.next_action,
            }
            for c in report.chains
        ],
        "gaps": [c.language for c in report.gaps],
        "unreadable_dirs": report.unreadable_dirs,
    }


def shallow_languages(report: Iterable[DepthReport]) -> list[str]:
    names: list[str] = []
    for item in report:
        for chain in item.gaps:
            if chain.language not in names:
                names.append(chain.language)
    return names
