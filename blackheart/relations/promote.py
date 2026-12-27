"""Promote an UNNAMED broken relation into a class record and a failing-first test.

``relations.unnamed`` answers "what is wrong here that nobody has named yet": a
relation the target breaks, that its own invariants do not express, and that an
independent implementation holds. Today that is a *lead*. This turns the lead into
a durable artifact a human can act on:

  * a machine-readable **class record** -- the relation, its fields, the objective
    category it maps to, the witness sequence, the oracle that held it, and a
    proposed pair name;
  * a **failing-first test scaffold** that documents the class and stays skipped
    until a vulnerable/guarded pair is registered.

It is deliberately a *plan*, never a model. Registering a model is a decision that
must be made by a human and proven by a test; a generated model would be a fake
model, which this repository forbids. Promotion therefore writes files and names
the next action -- it never edits the registry, the coverage map or a target.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Iterable

PROMOTABLE = ("UNNAMED",)


def _record_id(target: str, rel_id: str, witness: Any) -> str:
    """A content-derived id, so the same class run twice is the same record."""
    payload = json.dumps([target, rel_id, witness], sort_keys=True, default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:12]


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")[:48] or "class"


def class_record(verdict: Any, *, target: str) -> dict:
    """A durable record of one UNNAMED broken relation (a plan, not a model)."""
    relation = verdict.relation
    witness = [list(step) for step in verdict.sequence]
    rid = _record_id(target, relation.rel_id, witness)
    return {
        "id": rid,
        "target": target,
        "rel_id": relation.rel_id,
        "kind": relation.kind,
        "fields": list(relation.fields),
        "title": relation.title,
        "category": verdict.category or relation.to_dict().get("catalogue", ""),
        "oracle": verdict.oracle,
        "witness": witness,
        "steps": [dict(step) for step in verdict.steps],
        "before": dict(verdict.before),
        "after": dict(verdict.after),
        "proposed_pair": f"{_slug(target)}-{_slug(relation.kind)}",
        "status": "UNNAMED",
        "next_action": (
            "register a vulnerable/guarded pair that reproduces this relation, add "
            "it to invariants.registry and coverage, and replace the scaffold's "
            "skip with the assertion -- a scaffold is a plan, never a model"),
    }


def render_class_record(record: dict) -> str:
    return json.dumps(record, indent=2, sort_keys=True, default=str)


def render_scaffold(record: dict) -> str:
    """A valid, skipped pytest module that documents the class (a plan)."""
    name = _slug(record["rel_id"])
    witness = " -> ".join(
        f"{step[0]}:{step[1]}" for step in record["witness"]
    ) or "(not recorded)"
    return f'''"""Failing-first scaffold for the UNNAMED class {record['id']}.

Relation:  {record['rel_id']}  ({record['kind']})
Title:     {record['title']}
Category:  {record['category'] or 'unmapped'}
Oracle:    {record['oracle'] or 'none'}
Witness:   {witness}

This is a PLAN, not a model. It is skipped until a vulnerable/guarded pair that
reproduces this relation is registered. When it is, replace the skip with an
assertion that the vulnerable member breaks the relation and the guarded twin
holds it. Do not register a model from this file by hand without proving it.
"""

import pytest

pytest.skip(
    "UNNAMED class {record['id']} is not yet modelled: register a "
    "vulnerable/guarded pair and replace this skip (a scaffold is a plan, never "
    "a model)",
    allow_module_level=True,
)


def test_{name}_breaks_on_the_target_and_holds_on_the_control():
    raise AssertionError("unreachable until a pair is registered")
'''


def promote(report: Any, out_dir: str, *, target: str = "") -> list[dict]:
    """Write a class record and a scaffold for every UNNAMED verdict in ``report``.

    Only ``UNNAMED`` verdicts are promoted: ``DECLARED``/``NAMED`` are already
    expressed by a model or the author's prose, and ``UNVERIFIED``/``BLIND`` have no
    oracle, so neither is a new class. Returns the records written.
    """
    root = Path(out_dir)
    root.mkdir(parents=True, exist_ok=True)
    name = target or getattr(report, "target", "target")
    written: list[dict] = []
    seen: set[str] = set()
    verdicts: Iterable[Any] = getattr(report, "unnamed", [])
    for verdict in verdicts:
        if getattr(verdict, "status", "") not in PROMOTABLE:
            continue
        record = class_record(verdict, target=name)
        if record["id"] in seen:
            continue
        seen.add(record["id"])
        (root / f"{record['id']}.json").write_text(
            render_class_record(record), encoding="utf-8")
        scaffold = root / f"test_class_{record['id']}.py"
        scaffold.write_text(render_scaffold(record), encoding="utf-8")
        # A scaffold must at least be valid Python; a syntax error would be a bug.
        compile(scaffold.read_text(encoding="utf-8"), str(scaffold), "exec")
        written.append(record)
    return written


__all__ = [
    "PROMOTABLE",
    "class_record",
    "promote",
    "render_class_record",
    "render_scaffold",
]
