"""One driver: authorization -> hunt -> adversary -> pipeline -> bounty gate.

It introduces no new engine. It composes the layers that already exist and
refuses an unauthorized or out-of-scope target *before* any engine runs, so the
boundary is a decision, not a comment. A run ends with one machine-readable
decision: the bounty gate's determination when a policy is supplied, otherwise
the hunt's own verdict, otherwise ``REFUSED`` / ``UNMODELLED`` / ``NO_DECISION``.

The authorization is the same one ``blackheart autonomy`` enforces: a program
name, an authorizer, and a path scope. An empty field is a refusal.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .autonomy import _authorized, _in_scope

_DEFAULT_DIR = Path("research/private/drivers")


def _slug(text: str) -> str:
    name = Path(text).name or "driver"
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", name).strip("-") or "driver"


@dataclass
class DriverConfig:
    source: str
    contract: str = ""
    #: The program's published policy. Its scope also authorizes the target.
    program: dict = field(default_factory=dict)
    #: A policy URL or file, read into ``program`` when no record is supplied.
    #: The document's own text, retrieval time and hash become the record, so a
    #: driver run is priced against the same policy a mission is.
    policy_source: str = ""
    #: An explicit authorization when no policy is supplied.
    authorization: dict = field(default_factory=dict)
    profile: str = ""
    #: Model the target's link closure, not one contract in isolation. ``mission``
    #: composes by default, so the driver's own mission must too -- otherwise the
    #: one command under-reports relative to the command it wraps.
    protocol: bool = True
    depth: int = 4
    max_sequences: int = 200_000
    #: The mission's bounded-exhaustive budget. It is not the hunt budget: the
    #: two searches are different, and charging the mission the hunt's default
    #: made the driver report INCOMPLETE where `mission` itself finds the witness
    #: (200k vs 1M on the solvency fixture). `mission`'s own default is used.
    certify_max_sequences: int = 1_000_000
    corpus_sequences: int = 4000
    random_runs: int = 400
    strategies: tuple[str, ...] = ()
    known_issues: Any = None
    #: Where a program-name reference is resolved (`preflight` writes there).
    known_issues_root: str = ""
    dedupe: bool = False
    severity: str = ""
    output: str = ""

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "contract": self.contract,
            "program": self.program,
            "policy_source": self.policy_source,
            "authorization": self.authorization,
            "profile": self.profile,
            "protocol": self.protocol,
            "depth": self.depth,
            "max_sequences": self.max_sequences,
            "certify_max_sequences": self.certify_max_sequences,
            "corpus_sequences": self.corpus_sequences,
            "random_runs": self.random_runs,
            "strategies": list(self.strategies),
            "known_issues_root": self.known_issues_root,
            "dedupe": self.dedupe,
            "severity": self.severity,
            "output": self.output,
        }


@dataclass
class DriverResult:
    source: str
    decision: str = "NO_DECISION"
    authorized: bool = False
    reason: str = ""
    scope: list[str] = field(default_factory=list)
    stages: list[dict] = field(default_factory=list)
    hunt: dict = field(default_factory=dict)
    adversary: dict = field(default_factory=dict)
    mission: dict = field(default_factory=dict)
    output_path: str = ""

    @property
    def residual(self) -> dict:
        """What the driver could not establish, in the shared vocabulary.

        A driver decision is the strongest evidence the run produced; the residual
        is what that evidence still lacks, so a reader cannot mistake "no
        determination" for "nothing there".
        """
        from .pursuit import residual_for_status

        return residual_for_status(self.decision, self.reason).to_dict()

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "decision": self.decision,
            "residual": self.residual,
            "authorized": self.authorized,
            "reason": self.reason,
            "scope": list(self.scope),
            "stages": list(self.stages),
            "hunt": dict(self.hunt),
            "adversary": dict(self.adversary),
            "mission": dict(self.mission),
            "output": self.output_path,
        }

    def verdict_line(self) -> str:
        if self.decision == "REFUSED":
            return f"REFUSED: {self.reason}"
        if self.decision == "UNMODELLED":
            return f"UNMODELLED: {self.reason}"
        return f"DRIVER: {self.decision}"


def _resolve_program(config: DriverConfig) -> dict:
    """The explicit record, else the document the operator named."""
    if config.program:
        return config.program
    if config.policy_source:
        from .mission import program_from_policy_source

        return program_from_policy_source(
            config.policy_source,
            program=str((config.authorization or {}).get("program") or ""),
            severity=config.severity)
    return {}


def _authorization(config: DriverConfig) -> dict:
    program = _resolve_program(config)
    explicit = config.authorization or {}
    if not program:
        return dict(explicit)
    return {
        "program": program.get("program") or explicit.get("program") or "",
        "authorized_by": (program.get("authorized_by")
                          or explicit.get("authorized_by") or ""),
        "scope": list(program.get("scope") or explicit.get("scope") or []),
    }


def _hunt_status(result: Any) -> str:
    if result.verified:
        return "VERIFIED"
    if result.reproduced:
        return "REPRODUCED"
    if result.certified:
        return "CERTIFIED"
    return "NOT_FOUND"


def run_driver(config: DriverConfig, *, hunt_fn: Any = None,
               adversary_fn: Any = None, mission_fn: Any = None) -> DriverResult:
    """Run the composed mission, or refuse it at the authorization boundary."""
    auth = _authorization(config)
    result = DriverResult(source=config.source, scope=list(auth.get("scope") or []))
    ok, reason = _authorized(auth)
    if not ok:
        result.decision = "REFUSED"
        result.reason = reason
        _write(result, config.output)
        return result
    result.authorized = True
    if not _in_scope(config.source, result.scope):
        result.decision = "REFUSED"
        result.reason = "the target is outside the authorized scope"
        _write(result, config.output)
        return result

    from .ingest.source_model import (
        ModelNotDerivable,
        derive_model_target,
        source_authority,
    )

    try:
        derived = derive_model_target(config.source, contract=config.contract)
    except ModelNotDerivable as exc:
        result.decision = "UNMODELLED"
        result.reason = str(exc)
        _write(result, config.output)
        return result
    target = derived.target

    from .adversary import profile as get_profile
    from .adversary import search_for_profile as default_adversary
    from .hunt import HuntConfig, hunt as default_hunt
    from .mission import load_known_corpus, run_mission as default_mission
    from .pipeline import PipelineConfig

    hunt_fn = hunt_fn or default_hunt
    adversary_fn = adversary_fn or default_adversary
    mission_fn = mission_fn or default_mission

    def factory() -> Any:
        return derive_model_target(config.source, contract=config.contract).target

    hcfg = HuntConfig(
        profile=config.profile,
        certify_depth=config.depth,
        certify_max_sequences=config.max_sequences,
        corpus_sequences=config.corpus_sequences,
        random_runs=config.random_runs,
        strategies=config.strategies,
        target_factory=factory,
        in_scope=True,
        authorization_gate_passed=True,
    )
    try:
        with source_authority():
            hunted = hunt_fn(target, hcfg, compatibility=None)
        result.hunt = {
            "status": _hunt_status(hunted),
            "verdict": hunted.verdict_line(),
            "certified": len(hunted.certified),
            "verified": len(hunted.verified),
            "reproduced": len(hunted.reproduced),
            "stages": [s.to_dict() for s in hunted.stages],
        }
        result.stages.append({"stage": "hunt", "status": result.hunt["status"]})
    except Exception as exc:  # noqa: BLE001 -- one stage must not sink the driver
        result.hunt = {"error": f"{type(exc).__name__}: {exc}"}
        result.stages.append({"stage": "hunt", "status": "ERROR", "error": str(exc)})

    if config.profile:
        try:
            campaign = adversary_fn(
                target, get_profile(config.profile), depth=config.depth,
                max_sequences=config.max_sequences)
            result.adversary = {
                "verdict": campaign.summary(),
                "witnesses": [
                    {"invariant_id": w.invariant_id, "length": w.length,
                     "reproducible": w.reproducible,
                     "reachable": w.reachable_by_attacker}
                    for w in campaign.witnesses
                ],
            }
            result.stages.append({"stage": "adversary", "status": "SEARCHED",
                                  "witnesses": len(campaign.witnesses)})
        except Exception as exc:  # noqa: BLE001
            result.adversary = {"error": f"{type(exc).__name__}: {exc}"}
            result.stages.append({"stage": "adversary", "status": "ERROR",
                                  "error": str(exc)})
    else:
        result.adversary = {"skipped": "no adversary profile"}
        result.stages.append({"stage": "adversary", "status": "SKIPPED",
                              "reason": "no profile"})

    try:
        with source_authority():
            artifacts = mission_fn(
                PipelineConfig(
                    source_path=config.source,
                    contract_name=config.contract,
                    protocol=config.protocol,
                    max_depth=config.depth,
                    certify_max_sequences=config.certify_max_sequences,
                    write_finding=False,
                    in_scope=True,
                    authorization_gate_passed=True,
                ),
                program=_resolve_program(config) or None,
                corpus=load_known_corpus(config.known_issues,
                                         config.known_issues_root),
                dedupe=config.dedupe,
                severity=config.severity,
            )
        result.mission = {
            "status": artifacts.result.status,
            "finding": artifacts.result.finding_id,
            "payable": artifacts.payable.to_dict() if artifacts.payable else None,
        }
        result.stages.append({"stage": "mission", "status": artifacts.result.status})
    except Exception as exc:  # noqa: BLE001
        result.mission = {"error": f"{type(exc).__name__}: {exc}"}
        result.stages.append({"stage": "mission", "status": "ERROR",
                              "error": str(exc)})

    result.decision = _decide(result)
    _write(result, config.output)
    return result


def _decide(result: DriverResult) -> str:
    payable = (result.mission or {}).get("payable") or {}
    determination = payable.get("determination")
    if determination:
        return str(determination)
    mission_status = str((result.mission or {}).get("status") or "")
    if mission_status in ("CONFIRMED", "STRONGLY_SUPPORTED", "REPRODUCED"):
        return mission_status
    hunt_status = str((result.hunt or {}).get("status") or "")
    if hunt_status:
        return hunt_status
    return mission_status or "NO_DECISION"


def _write(result: DriverResult, output: str) -> None:
    path = Path(output) if output else (_DEFAULT_DIR / f"{_slug(result.source)}.json")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result.to_dict(), indent=2), encoding="utf-8")
    result.output_path = str(path)
