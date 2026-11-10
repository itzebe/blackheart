"""Bounty program registry.

Programs live as JSON documents under ``blackheart/data/programs/``. Each document is
the machine-readable record of a *verified* scope plus the eligibility facts required
by Section 5 of the mission. The registry never invents facts: fields default to
``"unknown"`` and the authorization gate refuses active testing while any mandatory
check is unknown or failing.
"""

from __future__ import annotations

import os
from typing import Any

from .models import BountyProgram, ScopeAsset
from .util import read_json

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "programs")


def _asset_from_dict(d: dict[str, Any]) -> ScopeAsset:
    return ScopeAsset(
        name=d.get("name", ""),
        asset_type=d.get("asset_type", ""),
        classification=d.get("classification", "UNKNOWN"),
        address=d.get("address", ""),
        repository=d.get("repository", ""),
        max_bounty=d.get("max_bounty", ""),
        notes=d.get("notes", ""),
        evidence_url=d.get("evidence_url", ""),
    )


def program_from_dict(d: dict[str, Any]) -> BountyProgram:
    return BountyProgram(
        program_id=d["program_id"],
        name=d.get("name", d["program_id"]),
        platform=d.get("platform", ""),
        program_url=d.get("program_url", ""),
        status=d.get("status", "unknown"),
        scope_url=d.get("scope_url", ""),
        self_owned=bool(d.get("self_owned", False)),
        in_scope=[_asset_from_dict(a) for a in d.get("in_scope", [])],
        out_of_scope=[_asset_from_dict(a) for a in d.get("out_of_scope", [])],
        rules=list(d.get("rules", [])),
        safe_harbor=d.get("safe_harbor", "unknown"),
        poc_required=d.get("poc_required", "unknown"),
        kyc_required=d.get("kyc_required", "unknown"),
        nigerian_eligible=d.get("nigerian_eligible", "unknown"),
        payout_feasible=d.get("payout_feasible", "unknown"),
        zero_cost=d.get("zero_cost", "unknown"),
        last_verified=d.get("last_verified", ""),
        evidence=list(d.get("evidence", [])),
    )


class ProgramRegistry:
    """Loads programs from disk; falls back to nothing when the directory is empty."""

    def __init__(self, data_dir: str = DATA_DIR):
        self.data_dir = data_dir

    def list_programs(self) -> list[str]:
        if not os.path.isdir(self.data_dir):
            return []
        return sorted(
            f[:-5] for f in os.listdir(self.data_dir) if f.endswith(".json")
        )

    def load(self, program_id: str) -> BountyProgram:
        path = os.path.join(self.data_dir, f"{program_id}.json")
        raw = read_json(path)
        if raw is None:
            raise KeyError(f"unknown program: {program_id!r} (looked in {path})")
        return program_from_dict(raw)

    def load_all(self) -> list[BountyProgram]:
        return [self.load(p) for p in self.list_programs()]
