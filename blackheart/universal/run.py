"""The one command that runs a whole engagement, and resumes it safely.

Given a programme bundle, this orchestrator runs the lifecycle end to end and adds
**no new engine**. Every phase calls an existing, tested module and records that
module's own verdict:

``ingest``       -> :mod:`blackheart.universal.ingest` (policy normaliser + record)
``materialize``  -> :func:`blackheart.recruit.materialize.clone_read_only`
``discover``     -> :mod:`blackheart.universal.discovery`
``gaps``         -> :mod:`blackheart.universal.gaps`
``provision``    -> :mod:`blackheart.universal.toolchain` (pinned installers only)
``adapters``     -> :mod:`blackheart.universal.adapters` (validated, not trusted on build)
``semantics``    -> :mod:`blackheart.universal.semantics`
``research``     -> :func:`blackheart.pipeline.run_source_pipeline` (certifier, value
                    engine, independent verifier, findings repository)
``verify``       -> the pipeline's own verification stage, read back honestly
``report``       -> a Markdown run record

Two operational properties are required and implemented here:

* **Resume.** Each phase writes ``<phase>.json`` plus an input *fingerprint* to
  ``state.json``. A resumed run skips a phase whose artifact exists and whose
  fingerprint still matches, and re-runs it when the input changed. An
  interrupted run therefore continues from the last completed phase instead of
  re-cloning, re-installing or re-searching.
* **Isolation.** Every engagement has its own root, and its findings, evidence and
  reports stores are pointed inside it, so two engagements never share a record,
  a credential path or a research state. The toolchain and adapter stores are
  shared (that is the point of reuse) but keyed by tree digest and name.

It never claims more than the engines did. A run whose research stage was
``INCOMPLETE`` is reported ``INCOMPLETE``; a source-only witness stays
``STRONGLY_SUPPORTED``; a phase that could not run names its blocker.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from ..jsonio import dumps as _json_dumps
from ..models import utcnow
from .adapters import AdapterFactory, load_descriptors
from .discovery import TechnologyReport, discover_technology
from .ecosystems import EcosystemRegistry
from .gaps import GapReport, analyse_gaps
from .ingest import EngagementDecision, IngestBundle, ingest_bundle
from .record import EngagementRecord
from .semantics import SemanticGraph, build_semantic_graph
from .store import CapabilityStore
from .toolchain import ToolchainBuild, ToolchainBuilder

__all__ = ["PHASES", "UniversalResult", "UniversalRunner", "default_root"]

PHASES: tuple[str, ...] = (
    "ingest", "materialize", "discover", "gaps", "provision",
    "adapters", "semantics", "research", "verify", "report",
)


def default_root() -> Path:
    return Path.home() / ".blackheart" / "universal" / "engagements"


def _fingerprint(value: Any) -> str:
    return hashlib.sha256(_json_dumps(value).encode("utf-8")).hexdigest()[:32]


@dataclass
class PhaseRecord:
    phase: str
    status: str = "PENDING"      # COMPLETED | SKIPPED | REUSED | BLOCKED | INCOMPLETE | FAILED
    summary: str = ""
    artifact: str = ""
    fingerprint: str = ""
    at: str = field(default_factory=utcnow)

    def to_dict(self) -> dict:
        return {"phase": self.phase, "status": self.status, "summary": self.summary,
                "artifact": self.artifact, "fingerprint": self.fingerprint,
                "at": self.at}


class EngagementBusy(RuntimeError):
    """Another live run holds this engagement's working directory."""


@dataclass
class UniversalResult:
    engagement_id: str
    root: str
    status: str = "BLOCKED"       # READY | INCOMPLETE | BLOCKED | FINDING
    phases: list[PhaseRecord] = field(default_factory=list)
    record: Optional[EngagementRecord] = None
    decision: Optional[EngagementDecision] = None
    technology: Optional[TechnologyReport] = None
    gaps: Optional[GapReport] = None
    toolchain: Optional[ToolchainBuild] = None
    adapters: list[dict] = field(default_factory=list)
    semantics: Optional[SemanticGraph] = None
    research: dict = field(default_factory=dict)
    verification: dict = field(default_factory=dict)
    findings: list[str] = field(default_factory=list)
    blockers: list[str] = field(default_factory=list)
    artifacts: dict = field(default_factory=dict)
    resumed_from: int = 0
    started_at: str = field(default_factory=utcnow)
    updated_at: str = field(default_factory=utcnow)

    def to_dict(self) -> dict:
        return {
            "engagement_id": self.engagement_id, "root": self.root,
            "status": self.status, "started_at": self.started_at,
            "updated_at": self.updated_at, "resumed_from": self.resumed_from,
            "phases": [p.to_dict() for p in self.phases],
            "record": self.record.to_dict() if self.record else None,
            "decision": self.decision.to_dict() if self.decision else None,
            "technology": self.technology.to_dict() if self.technology else None,
            "gaps": self.gaps.to_dict() if self.gaps else None,
            "toolchain": self.toolchain.to_dict() if self.toolchain else None,
            "adapters": list(self.adapters),
            "semantics": self.semantics.to_dict() if self.semantics else None,
            "research": dict(self.research), "verification": dict(self.verification),
            "findings": list(self.findings), "blockers": list(self.blockers),
            "artifacts": dict(self.artifacts),
            "honesty": (
                "every phase records the verdict of the engine it called; a "
                "source-only run is never PAYABLE, a bounded negative is never "
                "clean, and no tool, adapter or finding is reported as real "
                "unless a command actually produced it"),
        }

    def render(self) -> str:
        lines = [f"engagement {self.engagement_id}: {self.status}"]
        for phase in self.phases:
            lines.append(f"  {phase.phase:12} {phase.status:10} {phase.summary}"[:160])
        if self.findings:
            lines.append("  findings: " + ", ".join(self.findings))
        if self.blockers:
            lines.append("  blockers: " + "; ".join(self.blockers))
        return "\n".join(lines)


class UniversalRunner:
    """Run (and resume) one engagement end to end."""

    def __init__(self, *, base_root: str | os.PathLike[str] | None = None,
                 store_root: str | os.PathLike[str] | None = None,
                 registry: Optional[EcosystemRegistry] = None) -> None:
        self.base_root = Path(base_root).expanduser() if base_root else default_root()
        self.store_root = Path(store_root).expanduser() if store_root else (
            Path.home() / ".blackheart" / "universal")
        self.registry = registry
        self.store = CapabilityStore(self.store_root)

    # ------------------------------------------------------------------ #

    def engagement_dir(self, engagement_id: str) -> Path:
        return self.base_root / engagement_id

    def _state_path(self, root: Path) -> Path:
        return root / "state.json"

    def _load_state(self, root: Path) -> dict:
        path = self._state_path(root)
        if path.is_file():
            try:
                return json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                pass
        return {"phases": {}}

    def _save_state(self, root: Path, state: dict) -> None:
        state["updated_at"] = utcnow()
        self._state_path(root).write_text(
            json.dumps(state, indent=2, sort_keys=True, default=str), encoding="utf-8")

    def _write(self, root: Path, name: str, payload: Any) -> str:
        path = root / name
        path.write_text(json.dumps(payload, indent=2, sort_keys=True, default=str),
                        encoding="utf-8")
        return str(path)

    def _done(self, state: dict, phase: str, fingerprint: str) -> bool:
        entry = state.get("phases", {}).get(phase)
        return bool(entry and entry.get("status") in
                    ("COMPLETED", "REUSED", "SKIPPED")
                    and entry.get("fingerprint") == fingerprint)

    def _mark(self, state: dict, phase: str, status: str, summary: str,
              artifact: str, fingerprint: str) -> PhaseRecord:
        rec = PhaseRecord(phase=phase, status=status, summary=summary,
                          artifact=artifact, fingerprint=fingerprint)
        state.setdefault("phases", {})[phase] = rec.to_dict()
        return rec

    # -- engagement lock ------------------------------------------------ #

    @staticmethod
    def _acquire_lock(root: Path) -> bool:
        """One engagement, one working directory, one live run.

        The lock records the holder's pid and start time so a lock left by a
        crashed process is recovered rather than bricking the engagement -- that
        is what makes an interrupted run resumable.
        """
        lock = root / ".run.lock"
        payload = json.dumps({"pid": os.getpid(), "at": utcnow()})
        try:
            fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            try:
                held = json.loads(lock.read_text(encoding="utf-8") or "{}")
            except (OSError, json.JSONDecodeError):
                held = {}
            pid = int(held.get("pid") or 0)
            if pid and _pid_alive(pid):
                return False
            # Stale: the holder is gone, so the engagement is ours to resume.
            try:
                lock.unlink()
                fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            except (OSError, FileExistsError):
                return False
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
        return True

    @staticmethod
    def _release_lock(root: Path) -> None:
        lock = root / ".run.lock"
        try:
            held = json.loads(lock.read_text(encoding="utf-8") or "{}")
        except (OSError, json.JSONDecodeError):
            return
        if int(held.get("pid") or 0) == os.getpid():
            try:
                lock.unlink()
            except OSError:
                pass

    @staticmethod
    def _reusable(state: dict, name: str, fingerprint: str) -> bool:
        """A completed phase whose inputs did not change is not re-run.

        This is what makes a resumed engagement cheap: the research is the
        expensive part, and re-running it after an interruption wastes the
        budget the operator already spent.
        """
        prev = (state.get("phases") or {}).get(name) or {}
        return (prev.get("fingerprint") == fingerprint
                and prev.get("status") in ("COMPLETED", "REUSED", "SKIPPED"))

    # ------------------------------------------------------------------ #

    def run(self, bundle: IngestBundle | dict | str | os.PathLike[str], *,
            source: str = "", install_tools: bool = False,
            search_tools: bool = False, search_tool_limit: int = 3,
            allow_repo_installer: bool = False,
            adapter_dirs: tuple[str, ...] = (),
            time_budget: float = 300.0, max_depth: int = 4,
            protocol: bool = True, contract: str = "",
            control_source: str = "",
            resume: bool = True,
            read: Optional[Callable[..., str]] = None,
            pipeline_runner: Optional[Callable[..., Any]] = None) -> UniversalResult:
        if isinstance(bundle, (str, os.PathLike)):
            from .ingest import load_bundle
            bundle = load_bundle(bundle)
        if isinstance(bundle, dict):
            bundle = IngestBundle.from_dict(bundle)

        from .ingest import _slug

        previous = None
        pending_id = getattr(bundle, "engagement_id", "") or _slug(bundle.program)
        existing = self.engagement_dir(pending_id) / "engagement.json"
        if existing.is_file():
            from .record import EngagementRecord

            try:
                previous = EngagementRecord.from_dict(
                    json.loads(existing.read_text(encoding="utf-8")))
            except (OSError, json.JSONDecodeError, KeyError):
                previous = None
        record, decision = ingest_bundle(bundle, read=read, previous=previous)
        eid = record.engagement_id
        root = self.engagement_dir(eid)
        root.mkdir(parents=True, exist_ok=True)
        if not self._acquire_lock(root):
            raise EngagementBusy(
                f"another run holds engagement {eid} ({root}); one engagement is "
                f"one working directory, so concurrent runs of the same programme "
                f"must not share it")
        for sub in ("evidence", "reports", "adapters", "artifacts"):
            (root / sub).mkdir(exist_ok=True)

        state = self._load_state(root) if resume else {"phases": {}}
        completed_before = sum(1 for p in state.get("phases", {}).values()
                               if p.get("status") in ("COMPLETED", "REUSED", "SKIPPED"))

        result = UniversalResult(engagement_id=eid, root=str(root), record=record,
                                 decision=decision, resumed_from=completed_before)

        def phase(name: str, status: str, summary: str, artifact: str,
                  fp: str) -> PhaseRecord:
            rec = self._mark(state, name, status, summary, artifact, fp)
            result.phases.append(rec)
            self._save_state(root, state)
            return rec

        # -- ingest -------------------------------------------------- #
        fp = _fingerprint(record.body())
        self._write(root, "engagement.json", record.to_dict())
        self._write(root, "decision.json", decision.to_dict())
        phase("ingest", "COMPLETED", decision.status, str(root / "engagement.json"), fp)
        result.artifacts["engagement"] = str(root / "engagement.json")

        if not decision.ready:
            result.status = "BLOCKED"
            result.blockers.append(f"{decision.status}: " + "; ".join(decision.reasons))
            for name in PHASES[1:]:
                phase(name, "SKIPPED", "engagement not ready", "", "")
            result.updated_at = utcnow()
            self._write(root, "run.json", result.to_dict())
            self._release_lock(root)
            return result

        # -- materialize --------------------------------------------- #
        source_root = self._materialize(root, record, source=source, phase=phase)
        if not source_root:
            result.status = "BLOCKED"
            result.blockers.append("no readable source tree (clone failed and no "
                                   "--source was supplied)")
            for name in PHASES[2:]:
                phase(name, "SKIPPED", "no source tree", "", "")
            result.updated_at = utcnow()
            self._write(root, "run.json", result.to_dict())
            self._release_lock(root)
            return result

        # -- discover ------------------------------------------------ #
        tech = discover_technology(source_root, registry=self.registry)
        result.technology = tech
        fp = _fingerprint({"root": source_root, "ecosystem": tech.ecosystem})
        self._write(root, "technology.json", tech.to_dict())
        phase("discover", "COMPLETED",
              f"{tech.ecosystem} / {tech.vm}", str(root / "technology.json"), fp)
        result.artifacts["technology"] = str(root / "technology.json")

        # -- gaps ---------------------------------------------------- #
        # `--search-tools` makes the layer fill the registry's blind spot: a
        # capability no recipe covers is searched for on the web, and the
        # proposals are recorded with their provenance. Nothing is installed --
        # the operator accepts one and the next run sees it as PRESENT.
        searcher = None
        if search_tools:
            from .toolsearch import ToolSearch

            searcher = ToolSearch()
        gaps = analyse_gaps(tech, search=searcher,
                            search_limit=search_tool_limit)
        result.gaps = gaps
        fp = _fingerprint(gaps.to_dict())
        self._write(root, "gaps.json", gaps.to_dict())
        detail = gaps.status
        if gaps.searchable:
            names = ", ".join(g.tool or g.capability for g in gaps.searchable)
            detail += (f"; searched: installable proposal for {names} "
                       f"(accept with `blackheart universal tools accept --name ...`)")
        phase("gaps", "COMPLETED", detail, str(root / "gaps.json"), fp)
        result.artifacts["gaps"] = str(root / "gaps.json")

        # -- provision ----------------------------------------------- #
        builder = ToolchainBuilder(store_root=self.store_root)
        build = builder.build(tech, gaps, install=install_tools,
                              allow_repo_installer=allow_repo_installer)
        result.toolchain = build
        fp = _fingerprint({"digest": build.tree_digest, "install": install_tools})
        self._write(root, "toolchain.json", build.to_dict())
        self.store.record_toolchain(build, ecosystem=tech.ecosystem)
        phase("provision", "REUSED" if build.reused else
              ("COMPLETED" if build.executable else "INCOMPLETE"),
              build.status, str(root / "toolchain.json"), fp)
        result.artifacts["toolchain"] = str(root / "toolchain.json")
        if not build.executable:
            result.blockers.append(
                "toolchain not fully executable: "
                + ", ".join(str(r.get("tool") or r.get("capability"))
                            for r in build.remaining))

        # -- adapters ------------------------------------------------ #
        factory = AdapterFactory(store_root=self.store_root)
        from ..environments.registry import EnvironmentRegistry
        env_registry = EnvironmentRegistry()
        descriptors = []
        for directory in adapter_dirs:
            descriptors.extend(load_descriptors(directory))
        for desc in descriptors:
            built = factory.build(desc, workdir=source_root, registry=env_registry,
                                  write_tests=True)
            result.adapters.append(built.to_dict())
            self.store.record_adapter(built)
        fp = _fingerprint([d.to_dict() for d in descriptors])
        self._write(root, "adapters.json", result.adapters)
        validated = sum(1 for a in result.adapters if a.get("validated"))
        phase("adapters",
              "COMPLETED" if descriptors else "SKIPPED",
              f"{validated}/{len(descriptors)} validated",
              str(root / "adapters.json"), fp)
        result.artifacts["adapters"] = str(root / "adapters.json")

        # -- semantics ----------------------------------------------- #
        graph = build_semantic_graph(source_root, ecosystem=tech.ecosystem, vm=tech.vm)
        result.semantics = graph
        fp = _fingerprint({"root": source_root, "summary": graph.summary()})
        self._write(root, "semantics.json", graph.to_dict())
        self.store.record_semantics(graph)
        phase("semantics", "COMPLETED", str(graph.summary()), str(root / "semantics.json"), fp)
        result.artifacts["semantics"] = str(root / "semantics.json")

        # -- research ------------------------------------------------ #
        research_fp = _fingerprint({
            "root": source_root, "digest": build.tree_digest,
            "depth": max_depth, "protocol": protocol, "contract": contract,
            "control": control_source, "budget": time_budget,
            # Scope changes the verification disposition, so it changes the
            # result: a cached run from an unauthorized context must never be
            # reused inside an authorized one.
            "authorized": sorted(record.authorized_assets),
            "install": install_tools})
        cached = root / "research.json"
        if resume and cached.is_file() and self._reusable(state, "research", research_fp):
            research = json.loads(cached.read_text(encoding="utf-8"))
            phase("research", "REUSED", str(research.get("verdict", ""))[:200],
                  str(cached), research_fp)
        else:
            research = self._research(root, source_root, record, tech, graph,
                                      control_source=control_source,
                                      contract=contract, protocol=protocol,
                                      time_budget=time_budget, max_depth=max_depth,
                                      install_tools=install_tools,
                                      pipeline_runner=pipeline_runner)
            self._write(root, "research.json", research)
            phase("research", research.get("phase_status", "INCOMPLETE"),
                  research.get("verdict", ""), str(cached), research_fp)
        result.research = research
        result.artifacts["research"] = str(cached)

        # -- verify -------------------------------------------------- #
        verification = research.get("verification", {})
        result.verification = verification
        vpath = root / "verification.json"
        if not vpath.is_file() or not self._reusable(state, "verify", research_fp):
            self._write(root, "verification.json", verification)
            phase("verify", research.get("verify_status", "INCOMPLETE"),
                  verification.get("disposition", ""), str(vpath), research_fp)
        else:
            phase("verify", "REUSED", verification.get("disposition", ""),
                  str(vpath), research_fp)
        result.artifacts["verification"] = str(vpath)

        result.findings = list(research.get("findings", []))
        excluded, why = self._excluded_asset(research, record)
        if excluded:
            demoted = self._demote_findings(root, excluded)
            if demoted:
                result.blockers.append(
                    f"{len(demoted)} engagement finding(s) demoted to "
                    f"STRONGLY_SUPPORTED: {excluded} is out of scope")
            result.blockers.append(
                f"BLOCKED -- TARGET OUT OF SCOPE: {why}, so its witness is a lead "
                f"and must not be reported as a finding")
        if (str(verification.get("disposition", "")).upper() == "INDEPENDENTLY_VERIFIED"
                and not (record.authorized_assets)):
            result.blockers.append(
                "BLOCKED -- TARGET NOT AUTHORIZED: the witness was independently "
                "verified, but no in-scope asset is authorized for this engagement, "
                "so it is a lead and not a finding")
        result.status = self._final_status(result)
        self.store.record_engagement({**record.to_dict(), "status": result.status})

        # -- report -------------------------------------------------- #
        report_path = self._write_report(root, result)
        phase("report", "COMPLETED", result.status, report_path, fp)
        result.artifacts["report"] = report_path
        result.updated_at = utcnow()
        self._write(root, "run.json", result.to_dict())
        self._release_lock(root)
        return result

    @staticmethod
    def _demote_findings(root: Path, contract: str) -> list[str]:
        """Keep the engagement store consistent with the run's own verdict.

        The pipeline records a finding in the engagement's store *before* the
        scope decision is applied here, so an excluded contract's record would
        stay ``CONFIRMED`` while the run reports a lead. The permanent record is
        the one that matters, so it is downgraded with the reason.
        """
        from ..findings import FindingRepository, FindingVerdict

        repo = FindingRepository(root / "evidence" / "findings")
        demoted: list[str] = []
        for record in repo.all():
            component = (record.component or "").split(":")[0]
            if contract and contract not in component:
                continue
            if record.status != FindingVerdict.CONFIRMED.value:
                continue
            record.status = FindingVerdict.STRONGLY_SUPPORTED.value
            reason = f"demoted: {contract} is excluded by the programme's policy"
            record.remaining_uncertainty = "; ".join(
                filter(None, [record.remaining_uncertainty, reason]))
            repo.save(record)
            demoted.append(record.finding_id)
        return demoted

    # ------------------------------------------------------------------ #

    def _materialize(self, root: Path, record: EngagementRecord, *,
                     source: str, phase) -> str:
        if source:
            path = Path(source).expanduser().resolve()
            if not path.exists():
                phase("materialize", "FAILED", f"--source does not exist: {source}",
                      "", _fingerprint(source))
                return ""
            dest = root / "source"
            if dest.exists() and any(dest.iterdir()):
                shutil.rmtree(dest)
            if path.is_dir():
                shutil.copytree(path, dest, symlinks=False, dirs_exist_ok=True,
                                ignore=shutil.ignore_patterns(".git", "node_modules",
                                                              "target", "build"))
            else:
                # A single file is a legitimate target: copy it into the
                # engagement's own source directory so the model sees a tree.
                dest.mkdir(parents=True, exist_ok=True)
                shutil.copy2(path, dest / path.name)
            phase("materialize", "COMPLETED", f"local source copied: {path}",
                  str(dest), _fingerprint(source))
            return str(dest)

        repo = next((r for r in record.repositories
                     if not re_is_archive(r)), "")
        if not repo:
            phase("materialize", "SKIPPED", "no repository in scope", "",
                  _fingerprint(record.repositories))
            return ""
        from ..recruit.materialize import clone_read_only
        dest = root / "source"
        materialized = clone_read_only(repo, dest)
        if not materialized.ok:
            phase("materialize", "FAILED",
                  f"clone failed: {materialized.error}", "", _fingerprint(repo))
            return ""
        phase("materialize", "COMPLETED",
              f"cloned {repo} at {materialized.commit or 'HEAD'} "
              f"({materialized.files} files)", str(dest), _fingerprint(repo))
        return str(dest)

    # ------------------------------------------------------------------ #

    def _research(self, root: Path, source_root: str, record: EngagementRecord,
                  tech: TechnologyReport, graph: SemanticGraph, *,
                  contract: str, protocol: bool, time_budget: float,
                  max_depth: int, install_tools: bool,
                  control_source: str = "",
                  pipeline_runner: Optional[Callable[..., Any]]) -> dict:
        # The pipeline models Solidity/Vyper; every other executable language is
        # served by the same hunt that `blackheart hunt --source` runs. Dispatch
        # on the derived model, never on a guessed chain.
        if graph.model_kind and graph.model_kind not in ("solidity", "vyper"):
            return self._hunt_model(root, source_root, record, graph,
                                    max_depth=max_depth,
                                    in_scope=bool(record.authorized_assets),
                                    control_source=control_source)
        return self._pipeline_research(root, source_root, record, tech, graph,
                                       contract=contract, protocol=protocol,
                                       time_budget=time_budget,
                                       max_depth=max_depth,
                                       install_tools=install_tools,
                                       control_source=control_source,
                                       pipeline_runner=pipeline_runner)

    def _hunt_model(self, root: Path, source_root: str, record: EngagementRecord,
                    graph: SemanticGraph, *, max_depth: int,
                    in_scope: bool, control_source: str = "") -> dict:
        from ..hunt.orchestrator import HuntConfig, hunt
        from ..ingest.source_model import derive_model_target, source_authority

        def factory():
            with source_authority():
                return derive_model_target(source_root).target

        cfg = HuntConfig(
            certify_depth=max_depth,
            in_scope=(True if in_scope else None),
            scope_reference=f"engagement:{record.engagement_id}",
            authorization_gate_passed=(True if in_scope else None),
            target_factory=factory,
        )
        try:
            with source_authority():
                result = hunt(factory(), cfg, compatibility=None)
        except Exception as exc:  # noqa: BLE001 -- a crash is a named failure
            return {"phase_status": "FAILED", "verify_status": "FAILED",
                    "status": "ERROR", "verdict": f"{type(exc).__name__}: {exc}",
                    "findings": [], "verification": {}}
        payload = result.to_dict()
        verdict = result.verdict_line()
        reproduced = payload.get("reproduced") or []
        verified = payload.get("verified") or []
        certified = payload.get("certified") or []
        verification: dict[str, Any] = {
            "disposition": ("INDEPENDENTLY_VERIFIED" if verified
                            else ("REPRODUCED" if reproduced else "")),
            "verified": len(verified), "reproduced": len(reproduced),
            "certified": len(certified),
            "detail": verdict,
        }
        # The hunt has no source-level control for a language model, so the
        # universal layer runs one itself: the same witness, executed on the
        # target and on the guarded twin by the language's own runtime.
        control: dict = {}
        if control_source and certified:
            from .control import replay_control
            steps = (certified[0].get("certificate") or {}).get("witness") or []
            replay = replay_control(source=source_root, control=control_source,
                                    steps=list(steps)).to_dict()
            control = replay
            verification["control"] = replay
            if replay.get("discriminates") and in_scope:
                verification["disposition"] = "INDEPENDENTLY_VERIFIED"
                verdict = (
                    f"VERIFIED: {result.target} reproduced by the model and by the "
                    f"language runtime, and the guarded control rejects the same "
                    f"sequence ({replay.get('verifier_semantics')} vs "
                    f"{replay.get('producer_semantics')})")
                verification["detail"] = verdict
            elif replay.get("status") == "CONTROL_ALSO_VULNERABLE":
                verdict = (f"CONTROL ALSO VULNERABLE: {result.target} reproduces "
                           f"the witness on the twin as well, so it is not a defect "
                           f"of the target's code")
                verification["detail"] = verdict
        status = ("VERIFIED" if verification["disposition"] == "INDEPENDENTLY_VERIFIED"
                  else
                  ("REPRODUCED" if reproduced else
                   ("CERTIFIED" if certified else
                    ("CANDIDATES" if payload.get("candidates") else "NO_FINDINGS"))))
        findings = []
        for item in (*verified, *reproduced, *certified):
            inv = item.get("invariant_id")
            if inv:
                findings.append(f"{result.target}:{inv}")
        return {
            "phase_status": "COMPLETED", "verify_status": "COMPLETED",
            "status": status, "verdict": verdict,
            "confirmed": bool(verified),
            "finding_status": ("CONFIRMED"
                               if verification["disposition"] == "INDEPENDENTLY_VERIFIED"
                               else "STRONGLY_SUPPORTED"),
            "disposition": verification["disposition"],
            "verification": verification,
            "findings": sorted(set(findings)),
            "leads": [], "stages": payload.get("stages", []),
            "invariants": [i.to_dict() for i in graph.invariants],
            "model_kind": graph.model_kind,
            "engine": "hunt",
            "control": control,
            "hunt": payload,
        }

    # ------------------------------------------------------------------ #

    def _pipeline_research(self, root: Path, source_root: str,
                           record: EngagementRecord, tech: TechnologyReport,
                           graph: SemanticGraph, *,
                           contract: str, protocol: bool, time_budget: float,
                           max_depth: int, install_tools: bool,
                           control_source: str = "",
                           pipeline_runner: Optional[Callable[..., Any]]) -> dict:
        from ..pipeline import PipelineConfig, run_source_pipeline

        in_scope = bool(record.authorized_assets)
        config = PipelineConfig(
            source_path=source_root, contract_name=contract, protocol=protocol,
            max_depth=max_depth, time_budget=time_budget,
            install_tools=install_tools, scan_leads=True,
            control_source=control_source,
            # A same-engine replay is a re-run, not an independent verification,
            # so strict mode is on: only a distinct engine (the Foundry PoC)
            # may produce INDEPENDENTLY_VERIFIED. The PoC runs only when a
            # compiler/runner is actually present; without it the honest answer
            # is REPRODUCED, never a claimed independence.
            require_independent_engine=True,
            run_poc=self._foundry_available(),
            findings_root=str(root / "evidence" / "findings"),
            evidence_root=str(root / "evidence" / "store"),
            reports_root=str(root / "reports"),
            write_finding=True, write_report=False,
            in_scope=in_scope,
            authorization_gate_passed=in_scope,
            scope_reference=f"engagement:{record.engagement_id}",
            repository=record.repositories[0] if record.repositories else "",
        )
        runner = pipeline_runner or run_source_pipeline
        try:
            result = runner(config)
        except Exception as exc:  # noqa: BLE001 -- a crash is a named failure
            return {"phase_status": "FAILED", "verify_status": "FAILED",
                    "verdict": "PIPELINE ERROR", "error": f"{type(exc).__name__}: {exc}",
                    "findings": [], "verification": {}}

        raw: Any = result
        payload = raw.to_dict() if hasattr(raw, "to_dict") else dict(raw)
        status = str(getattr(result, "status", "") or payload.get("status", ""))
        verdict = str(getattr(result, "verdict", "") or payload.get("verdict", ""))
        finding_status = str(getattr(result, "finding_status", "")
                             or payload.get("finding_status", ""))
        confirmed = bool(getattr(result, "confirmed", False))
        verification = payload.get("verification", {}) or {}
        disposition = str(verification.get("disposition", ""))
        findings = []
        for key in ("finding_id", "id"):
            value = getattr(result, key, "") or payload.get(key, "")
            if value:
                findings.append(str(value))
        for item in payload.get("findings", []) or []:
            if isinstance(item, dict):
                fid = item.get("id") or item.get("finding_id")
                if fid:
                    findings.append(str(fid))
        for item in getattr(result, "findings", []) or []:
            fid = getattr(item, "id", None) or getattr(item, "finding_id", None)
            if fid:
                findings.append(str(fid))

        upper = status.upper()
        if upper in ("ERROR", "FAILED"):
            phase_status = "FAILED"
        elif "INCOMPLETE" in upper or "BUDGET" in upper:
            phase_status = "INCOMPLETE"
        else:
            phase_status = "COMPLETED"
        verify_status = "COMPLETED" if disposition else "INCOMPLETE"
        return {
            "phase_status": phase_status, "verify_status": verify_status,
            "status": status, "verdict": verdict, "confirmed": confirmed,
            "finding_status": finding_status, "disposition": disposition,
            "verification": verification,
            "findings": sorted(set(findings)),
            # The violated invariant is the finding's *name*; an id alone says
            # nothing about what broke, so it travels beside it.
            "violated": str((payload.get("certificate") or {}).get("invariant_id", "")),
            "leads": (payload.get("leads") or [])[:200],
            "stages": payload.get("stages", []),
            "invariants": [i.to_dict() for i in graph.invariants],
            "model_kind": graph.model_kind,
            "pipeline": payload,
        }

    # ------------------------------------------------------------------ #

    @staticmethod
    def _foundry_available() -> bool:
        try:
            from ..engines.solidity.base import resolve_tool
            return resolve_tool("forge") is not None and resolve_tool("solc") is not None
        except Exception:  # noqa: BLE001 -- absence is the answer
            return False

    @staticmethod
    @staticmethod
    def _witness_actions(research: dict) -> set[str]:
        """The ``Contract.function`` steps the witness actually runs."""
        pipeline = research.get("pipeline") or {}
        certificate = pipeline.get("certificate") or {}
        actions = set()
        for step in certificate.get("minimal_sequence") or ():
            action = str(step.get("action") or "")
            if action:
                actions.add(action.split(":", 1)[-1] if action.startswith(
                    ("ingest", "protocol")) else action)
        for finding in research.get("findings") or ():
            if isinstance(finding, dict):
                for step in finding.get("steps") or ():
                    action = str(step.get("action") or "")
                    if action:
                        actions.add(action)
        return {a.casefold() for a in actions}

    def _excluded_asset(self, research: dict, record: EngagementRecord) -> tuple[str, str]:
        """The asset the policy excludes, and why -- contract or function.

        The pipeline's scope flag is per-engagement; the universal layer is the
        one place that knows an *asset-level* exclusion, so it is the one that
        must refuse a finding on an excluded contract -- and, when the policy
        names one function (``Vault.claim``), only when the witness calls it. An
        exclusion that named a function never removed the contract, and reading it
        as a whole-contract exclusion would hide every other witness there.
        """
        violated = str(research.get("violated") or "")
        contract = violated.split(":", 1)[0].strip()
        if not contract:
            return "", ""
        excluded = {a.casefold(): a for a in record.exclusions}
        for item in record.scope:
            if not item.in_scope:
                excluded.setdefault(item.asset.casefold(), item.asset)
        if contract.casefold() in excluded:
            return excluded[contract.casefold()], (
                f"{excluded[contract.casefold()]} is excluded by the programme's "
                f"own policy")

        actions = self._witness_actions(research)
        for key, original in excluded.items():
            for separator in (".", "::"):
                if separator not in key:
                    continue
                head, _, tail = key.partition(separator)
                if head != contract.casefold():
                    continue
                if f"{head}{separator}{tail}" in actions:
                    return original, (
                        f"the policy excludes {original} and the witness calls it")
        return "", ""

    def _final_status(self, result: UniversalResult) -> str:
        research = result.research
        status = str(research.get("status", "")).upper()
        verification = research.get("verification") or {}
        independent = str(verification.get("disposition", "")).upper() == (
            "INDEPENDENTLY_VERIFIED")
        authorized = bool(result.record.authorized_assets) if result.record else False
        # Independence is not eligibility. A FINDING needs both: the witness
        # verified by a distinct engine, and the asset inside the programme's
        # authorized scope. A verified witness on an asset nobody authorized is
        # a lead, and the blocker says so.
        if result.record and self._excluded_asset(research, result.record)[0]:
            return "LEAD"
        if research.get("confirmed") or (independent and authorized):
            return "FINDING"
        if status in ("REPRODUCED", "STRONGLY_SUPPORTED") or research.get("findings"):
            return "LEAD"
        if "INCOMPLETE" in status or "BUDGET" in status or status == "ERROR":
            return "INCOMPLETE"
        if status in ("NO_VIOLATION", "CLEAN", "NO_FINDINGS"):
            if not result.toolchain or not result.toolchain.executable:
                return "INCOMPLETE"
            return "READY"
        return "INCOMPLETE"

    def _write_report(self, root: Path, result: UniversalResult) -> str:
        path = root / "RUN.md"
        lines = [
            f"# Universal engagement: {result.engagement_id}",
            "",
            f"- status: **{result.status}**",
            f"- program: {result.record.program if result.record else ''}",
            f"- started: {result.started_at}",
            f"- updated: {result.updated_at}",
            "",
            "## phases",
            "",
            "| phase | status | summary |",
            "|---|---|---|",
        ]
        for phase in result.phases:
            lines.append(f"| {phase.phase} | {phase.status} | {phase.summary[:120]} |")
        if result.technology:
            lines += ["", "## technology", "", "```", result.technology.render(), "```"]
        if result.gaps:
            lines += ["", "## capability gaps", "", "```",
                      "\n".join(f"[{g.status}] {g.capability}" for g in result.gaps.gaps),
                      "```"]
        if result.toolchain:
            lines += ["", "## toolchain", "", "```", result.toolchain.render(), "```"]
        if result.semantics:
            lines += ["", "## semantics", "", "```", result.semantics.render(), "```"]
        if result.findings:
            lines += ["", "## findings", ""] + [f"- {f}" for f in result.findings]
        if result.blockers:
            lines += ["", "## blockers", ""] + [f"- {b}" for b in result.blockers]
        lines += ["", "---", "",
                  "Every verdict above is the one the named engine returned. A "
                  "source-only run is never PAYABLE; a bounded negative is never "
                  "clean; a generated adapter is trusted only after its reference "
                  "checks passed."]
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return str(path)


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def re_is_archive(spec: str) -> bool:
    import re
    return bool(re.search(r"\.(zip|tar|tgz|tar\.gz)$", spec))
