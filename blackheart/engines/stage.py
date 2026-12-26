"""Run external engines as a gated stage for the source pipeline.

This is the bridge between the engine adapters (:mod:`blackheart.engines`) and
the research loops (:mod:`blackheart.pipeline`). It adds no engine and no
verdict: every engine keeps its own state, and every finding it returns is a
*lead* that still has to be certified and independently verified.

The order is the rule:

1. An engine that is not installed is ``MISSING`` and is **not invoked**.
2. An engine that is installed but has no compatibility record bound to the
   target is ``BLOCKED`` and is **not invoked** -- the gate fails closed.
3. An engine that runs reports its own state; a failure is recorded, never
   raised into the caller.
4. No result here is ever called clean. An engine that found nothing within its
   budget is "no lead within budget", which is not a proof of safety.
"""

from __future__ import annotations

import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from ..control import load_source_tree
from . import get_adapter
from .contract import EngineState, EngineUnavailable
from .harnessgen import (
    PROPERTY_ENGINES,
    HarnessError,
    generate_harness as generate_property_harness,
    write_harness,
)

#: The engines this stage runs by default. All three take a Solidity project
#: and return a counterexample (or a clean run) on their own budget: the two
#: property fuzzers and the symbolic executor.
DEFAULT_ENGINES: tuple[str, ...] = ("echidna", "medusa", "halmos")

#: Engine states that mean "this engine can actually be invoked".
_RUNNABLE = frozenset({EngineState.INSTALLED, EngineState.READY})


@dataclass
class EngineStageEntry:
    """What one external engine did in this stage."""

    engine: str
    state: str
    invoked: bool = False
    detail: str = ""
    findings: list[dict] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)
    #: The generated harness this entry ran, when auto-generation was requested.
    harness: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "engine": self.engine,
            "state": self.state,
            "invoked": self.invoked,
            "detail": self.detail,
            "finding_count": len(self.findings),
            "findings": self.findings,
            "metadata": self.metadata,
            "harness": self.harness,
        }


@dataclass
class EngineStageReport:
    """The whole stage: per-engine outcomes and one honest summary."""

    source: str
    entries: list[EngineStageEntry] = field(default_factory=list)

    @property
    def invoked(self) -> list[EngineStageEntry]:
        return [e for e in self.entries if e.invoked]

    @property
    def findings(self) -> list[dict]:
        """Every engine's normalized finding, tagged with its engine."""
        out: list[dict] = []
        for entry in self.entries:
            for finding in entry.findings:
                lead = dict(finding)
                lead.setdefault("engine", entry.engine)
                out.append(lead)
        return out

    @property
    def blocked(self) -> list[EngineStageEntry]:
        return [e for e in self.entries if e.state == "BLOCKED"]

    def verdict_line(self) -> str:
        if self.findings:
            engines = sorted({f.get("engine", "?") for f in self.findings})
            return (f"LEADS ONLY: {len(self.findings)} candidate(s) from "
                    f"{', '.join(engines)}; none is certified or verified here.")
        if self.invoked:
            return ("NO LEAD within the external engines' own budgets. This is "
                    "'not found within budget', never a proof of safety.")
        reasons = "; ".join(f"{e.engine}={e.state}" for e in self.entries) or "no engine"
        return (f"NOT RUN: no external engine was invoked ({reasons}). "
                "A blocked or missing engine is not a clean target.")

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "entries": [e.to_dict() for e in self.entries],
            "invoked": [e.engine for e in self.invoked],
            "finding_count": len(self.findings),
            "findings": self.findings,
            "verdict": self.verdict_line(),
        }


def _default_workspace() -> Path:
    return Path(tempfile.gettempdir()) / "blackheart-engines"


def run_engine_stage(
    source: str,
    *,
    compatibility: Any = None,
    engines: tuple[str, ...] = DEFAULT_ENGINES,
    workspace: Optional[str | Path] = None,
    config: Optional[dict] = None,
    options: Optional[dict] = None,
    generate_harness: bool = False,
    contract: str = "",
    asset: str = "",
    harness_template: str = "",
    control: str = "",
    oracle: str = "",
    control_oracle: str = "",
    target_component: str = "",
    repository: str = "",
    commit: str = "",
    aliases: tuple[str, ...] = (),
) -> EngineStageReport:
    """Run ``engines`` over ``source`` behind the compatibility gate.

    ``compatibility`` is a record path, a record dict, or a
    :class:`~blackheart.toolchain.enforce.CompatibilityRecord`. ``None`` means
    "no record", and every installed engine is reported ``BLOCKED`` without being
    invoked. A missing engine is reported ``MISSING`` without being invoked.

    With ``generate_harness=True``, a property harness is generated from the
    recovered surface for each property engine (Echidna/Medusa) and the engine
    runs against that project. A surface the generator cannot model is
    ``UNMODELLED`` with the reason, never a clean result. The harness is a
    derived execution of the named component, so ``target_component`` (and the
    record's repository/commit) authorise it without pretending the scratch
    project is a new target.
    """
    if not source:
        raise ValueError("an external engine stage needs a source path")
    work = Path(workspace) if workspace else _default_workspace()
    work.mkdir(parents=True, exist_ok=True)
    opts = dict(options or {})
    report = EngineStageReport(source=str(source))

    for name in engines:
        scan_target = str(source)
        harness_entry: dict = {}
        if generate_harness:
            if name not in PROPERTY_ENGINES:
                report.entries.append(EngineStageEntry(
                    engine=name, state="UNMODELLED",
                    detail=(f"auto-harness generation supports "
                            f"{', '.join(PROPERTY_ENGINES)}; {name} needs a "
                            "different harness")))
                continue
            try:
                files = load_source_tree(source)
                ast: dict = {}
                try:
                    from ..ingest.solc import compile_sources
                    compiled = compile_sources(files, project_root=str(source))
                    artifact = compiled.artifacts.get(contract) if contract else None
                    ast = artifact.ast if artifact else {}
                except Exception:  # noqa: BLE001 -- the AST is an enhancement, not a gate
                    ast = {}
                plan = generate_property_harness(
                    files, contract, asset=asset, engine=name,
                    template=harness_template or "auto",
                    project_root=str(source),
                    control=control, oracle=oracle,
                    control_oracle=control_oracle, ast=ast)
                project = work / f"autoharness-{name}-{plan.contract}"
                write_harness(plan, project, project_root=source)
            except (HarnessError, ValueError, OSError) as exc:
                report.entries.append(EngineStageEntry(
                    engine=name, state="UNMODELLED",
                    detail=f"auto-harness refused: {exc}"))
                continue
            scan_target = str(project)
            harness_entry = plan.to_dict()

        try:
            adapter = get_adapter(name, work, config=config)
        except Exception as exc:  # noqa: BLE001 -- an unknown/broken adapter is a result
            report.entries.append(EngineStageEntry(
                engine=name, state="FAILED",
                detail=f"adapter could not be constructed: {type(exc).__name__}: {exc}",
                harness=harness_entry))
            continue

        try:
            health = adapter.verify_health()
        except Exception as exc:  # noqa: BLE001 -- a probe failure is not clean
            report.entries.append(EngineStageEntry(
                engine=name, state="FAILED",
                detail=f"health probe failed: {type(exc).__name__}: {exc}",
                harness=harness_entry))
            continue

        if health.state not in _RUNNABLE:
            report.entries.append(EngineStageEntry(
                engine=name, state=health.state.value, detail=health.detail,
                harness=harness_entry))
            continue

        if compatibility is None:
            report.entries.append(EngineStageEntry(
                engine=name, state="BLOCKED",
                detail=("no compatibility record bound to this target; the engine "
                        "was not invoked (the gate fails closed)"),
                harness=harness_entry))
            continue

        try:
            result = adapter.execute_scan(
                scan_target,
                compatibility=compatibility,
                target_component=(target_component
                                  or harness_entry.get("contract", "")),
                repository=repository,
                commit=commit,
                aliases=tuple(aliases),
                **opts,
            )
        except EngineUnavailable as exc:
            report.entries.append(EngineStageEntry(
                engine=name, state="MISSING", detail=str(exc),
                harness=harness_entry))
            continue
        except Exception as exc:  # noqa: BLE001 -- one engine must not sink the stage
            state = "BLOCKED" if type(exc).__name__ == "CompatibilityError" else "FAILED"
            report.entries.append(EngineStageEntry(
                engine=name, state=state,
                detail=f"{type(exc).__name__}: {exc}",
                harness=harness_entry))
            continue

        try:
            normalized = adapter.normalize_findings(result)
        except Exception as exc:  # noqa: BLE001 -- an unreadable report is PARTIAL
            normalized = []
            detail = f"output could not be normalized: {type(exc).__name__}: {exc}"
        else:
            detail = health.detail

        findings: list[dict] = []
        # An adapter is duck-typed at this seam: the contract says schema objects,
        # a third-party adapter may still hand back dicts.
        rows: list[Any] = list(normalized)
        for finding in rows:
            if isinstance(finding, dict):
                findings.append(dict(finding))
            elif hasattr(finding, "to_dict"):
                findings.append(finding.to_dict())
            else:
                findings.append(dict(finding))

        report.entries.append(EngineStageEntry(
            engine=name,
            state=result.state.value,
            invoked=True,
            detail=detail,
            findings=findings,
            metadata=result.metadata.to_dict(),
            harness=harness_entry,
        ))

    return report
