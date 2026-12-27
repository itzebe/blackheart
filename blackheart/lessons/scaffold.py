"""Write the failing-first test for a lesson the engine cannot execute yet.

A backlog entry names a model that does not exist. This writes the test that
will only pass once it does: the pair must be registered, the vulnerable model
must produce a counterexample, and the guarded twin must hold. Run it now and it
fails -- that is the deliverable. It is the implementation's acceptance bar, not
a substitute for the implementation.

It never writes a model. A generated target would be a fake model, and a fake
model is worse than a named gap.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from ..invariants.registry import TARGET_SPECS
from ..tactics.compose import nearest_category
from ..tactics.corpus import TacticCorpus

SCAFFOLDED = "SCAFFOLDED"
EXISTS = "EXISTS"
UNKNOWN = "UNKNOWN"
NAME_ONLY = "NAME_ONLY"
REFUSED = "REFUSED"

_TEMPLATE = '''"""Failing-first scaffold: {name} [{tactic}].

Learned from: {source}
Mechanism: {mechanism}
Nearest modelled class: {category}

This test fails until the model pair exists and behaves. Do not weaken it to
pass: register the targets, make the vulnerable one break, and make the guarded
twin hold. The acceptance bar is the same one `blackheart lessons backlog`
states.
"""

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.invariants import make_target

TACTIC = "{tactic}"
CATEGORY = "{category}"
VULNERABLE = "{vulnerable}"
GUARDED = "{guarded}"


def test_the_model_pair_is_registered():
    make_target(VULNERABLE)
    make_target(GUARDED)


def test_the_vulnerable_model_breaks_and_the_guard_holds():
    vulnerable = certify(make_target(VULNERABLE),
                         CertifyConfig(max_depth=3, price_findings=False))
    guarded = certify(make_target(GUARDED),
                      CertifyConfig(max_depth=3, price_findings=False))
    assert vulnerable.broke, "the vulnerable model must produce a counterexample"
    assert not guarded.broke, "the guarded twin must hold"
'''


@dataclass(frozen=True)
class Scaffold:
    tactic_id: str
    name: str
    category: str
    vulnerable: str
    guarded: str
    status: str
    path: str = ""
    detail: str = ""

    def to_dict(self) -> dict:
        return {"tactic_id": self.tactic_id, "name": self.name,
                "category": self.category, "vulnerable": self.vulnerable,
                "guarded": self.guarded, "status": self.status,
                "path": self.path, "detail": self.detail}


def _stem(tactic_id: str) -> str:
    return "".join(part.capitalize() for part in tactic_id.split("-")) or "Learned"


def scaffold(corpus: TacticCorpus, tactic_id: str, *, out: str | Path,
             force: bool = False) -> Scaffold:
    """Write the failing-first test for one backlog entry."""
    tactic = next((t for t in corpus.tactics if t.id == tactic_id), None)
    if tactic is None:
        return Scaffold(tactic_id, "", "", "", "", UNKNOWN,
                        detail="no such tactic in the corpus")
    if not tactic.signals:
        return Scaffold(tactic_id, tactic.name, "", "", "", NAME_ONLY,
                        detail="a name is not a mechanism; there is nothing to test yet")
    nearest = nearest_category(tactic)
    category = nearest[0][0] if nearest else ""
    stem = _stem(tactic.id)
    vulnerable, guarded = stem, f"{stem}Guarded"
    registered = {spec.name for spec in TARGET_SPECS}
    if vulnerable in registered or guarded in registered:
        return Scaffold(tactic_id, tactic.name, category, vulnerable, guarded, EXISTS,
                        detail="the pair is already registered; implement, do not scaffold")
    directory = Path(out).expanduser()
    target = directory / f"test_{tactic.id.replace('-', '_')}.py"
    if target.exists() and not force:
        return Scaffold(tactic_id, tactic.name, category, vulnerable, guarded, REFUSED,
                        str(target), "the scaffold already exists (use --force to rewrite)")
    directory.mkdir(parents=True, exist_ok=True)
    source = tactic.provenance.source if tactic.provenance else "unknown"
    target.write_text(_TEMPLATE.format(
        name=tactic.name, tactic=tactic.id, source=source,
        mechanism=tactic.mechanism[:300], category=category or "none modelled nearby",
        vulnerable=vulnerable, guarded=guarded), encoding="utf-8")
    return Scaffold(tactic_id, tactic.name, category, vulnerable, guarded, SCAFFOLDED,
                    str(target), "fails until the pair is registered and behaves")


def scaffolded_tactics(directory: str | Path) -> frozenset[str]:
    """Tactic ids that already have a scaffold, so the backlog can skip them."""
    path = Path(directory).expanduser()
    if not path.is_dir():
        return frozenset()
    found: set[str] = set()
    for file in sorted(path.glob("test_*.py")):
        try:
            text = file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        match = re.search(r'^TACTIC\s*=\s*"([^"]+)"', text, re.M)
        if match:
            found.add(match.group(1))
    return frozenset(found)


def render(result: Scaffold) -> str:
    head = f"scaffold: {result.status}  {result.tactic_id or '(unknown)'}"
    lines = [head]
    if result.vulnerable:
        lines.append(f"  pair: {result.vulnerable} / {result.guarded}"
                     f"  (class: {result.category or 'unmapped'})")
    if result.path:
        lines.append(f"  file: {result.path}")
    if result.detail:
        lines.append(f"  {result.detail}")
    if result.status == SCAFFOLDED:
        lines.append("  run it now: it must fail. Implement the pair until it passes; "
                     "do not weaken the test.")
    return "\n".join(lines)
