"""Structured engagement ledger: hypotheses, attack chains, findings, evidence index.

The ledger is a directory of append-only JSONL files plus an evidence index. It is
the durable memory of BLACKHEART across sandboxes. It deliberately never deletes:
prior engagement artefacts are preserved, and new records are added.

Layout (under a chosen ledger root, e.g. ``research/private/<engagement>/``)::

    hypotheses.jsonl      attacker objectives + attack chains (structured)
    findings.jsonl        candidate and confirmed findings
    evidence_index.jsonl  one row per preserved evidence artefact
    authorization.json    dated authorization decisions (append-only array)
"""

from __future__ import annotations

import os
from typing import Any

from .models import (
    AttackChain,
    AttackerObjective,
    AuthorizationDecision,
    Evidence,
    Finding,
)
from .util import append_jsonl, read_json, read_jsonl, write_json

HYPOTHESES = "hypotheses.jsonl"
FINDINGS = "findings.jsonl"
EVIDENCE_INDEX = "evidence_index.jsonl"
AUTHORIZATION = "authorization.json"


class Ledger:
    def __init__(self, root: str):
        self.root = root
        os.makedirs(root, exist_ok=True)

    # -- paths -------------------------------------------------------------
    def path(self, name: str) -> str:
        return os.path.join(self.root, name)

    # -- hypotheses --------------------------------------------------------
    def add_objective(self, objective: AttackerObjective) -> str:
        append_jsonl(self.path(HYPOTHESES), {"record": "objective", **objective.to_dict()})
        return objective.objective_id

    def add_chain(self, chain: AttackChain) -> str:
        append_jsonl(self.path(HYPOTHESES), {"record": "chain", **chain.to_dict()})
        return chain.chain_id

    def objectives(self) -> list[dict[str, Any]]:
        return [r for r in read_jsonl(self.path(HYPOTHESES)) if r.get("record") == "objective"]

    def chains(self) -> list[dict[str, Any]]:
        return [r for r in read_jsonl(self.path(HYPOTHESES)) if r.get("record") == "chain"]

    # -- findings ----------------------------------------------------------
    def add_finding(self, finding: Finding) -> str:
        append_jsonl(self.path(FINDINGS), finding.to_dict())
        return finding.finding_id

    def findings(self) -> list[dict[str, Any]]:
        return read_jsonl(self.path(FINDINGS))

    # -- evidence ----------------------------------------------------------
    def add_evidence(self, evidence: Evidence) -> str:
        append_jsonl(self.path(EVIDENCE_INDEX), evidence.to_dict())
        return evidence.evidence_id

    def evidence(self) -> list[dict[str, Any]]:
        return read_jsonl(self.path(EVIDENCE_INDEX))

    # -- authorization -----------------------------------------------------
    def append_authorization(self, decision: AuthorizationDecision) -> None:
        rows = read_json(self.path(AUTHORIZATION), default=[])
        if not isinstance(rows, list):
            rows = []
        rows.append(decision.to_dict())
        write_json(self.path(AUTHORIZATION), rows)

    def authorizations(self) -> list[dict[str, Any]]:
        rows = read_json(self.path(AUTHORIZATION), default=[])
        return rows if isinstance(rows, list) else []

    # -- summary -----------------------------------------------------------
    def summary(self) -> dict[str, Any]:
        findings = self.findings()
        by_class: dict[str, int] = {}
        for f in findings:
            by_class[f.get("classification", "?")] = by_class.get(f.get("classification", "?"), 0) + 1
        return {
            "root": self.root,
            "objectives": len(self.objectives()),
            "chains": len(self.chains()),
            "findings": len(findings),
            "findings_by_classification": by_class,
            "evidence": len(self.evidence()),
            "authorizations": len(self.authorizations()),
        }
