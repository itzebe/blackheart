"""The attack-artifact portfolio: many kinds of attack, composed, never fabricated.

A single generator answers one narrow question -- which *first* harness fits, which
*five* PoC forms an invariant has, which *one* venue a contract is. This layer asks
every applicable engine what it can break and emits a *portfolio* of distinct
attack artifacts for one target, each in the most concrete runnable form the engine
supports:

  * ``HARNESS``  -- a property-test harness (Echidna / Forge) that tries to falsify
    an invariant; one per attack template the surface supports (erc4626 profit,
    reentrancy, permit replay, solvency, governance, donation DoS, oracle
    manipulation, token conservation, protected state, owner unchanged, ...).
  * ``PROBE``    -- a filled probe scenario for a matched manipulation primitive
    (the 41-mechanism catalog, "the concrete trick"), rendered as a Foundry fork
    test skeleton with the mechanism, probe and evidence attached.
  * ``SCENARIO`` -- a priced market scenario for the venue class the contract is
    (erc4626 donation, constant-product sandwich, oracle pump, ...), run through
    the market sandbox and priced.
  * ``WITNESS``  -- a bounded-exhaustive certificate violation from the *model*,
    one per broken invariant. This is the universal tier: it is present for every
    modelled language (Solidity/Vyper, Rust/Anchor, JS/TS, Python, ...).
  * ``CONTROL``  -- the guarded twin a witness shows was missing, derived by the
    patch engine (the fix that rejects the same sequence).

It adds **no engine**: every artifact is produced by an existing one and carries
that engine's own verdict. It never fabricates: a probe is a ``PROBE``, a matched
primitive is a ``LEAD``, a model counterexample is a ``CERTIFIED_LEAD`` (a lead
until reproduced on a target), a bounded miss is never "clean", and a tree with no
model is ``BLIND`` -- it says so rather than reporting an empty success.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

#: The verdict words an artifact can carry (plus the engines' own statuses).
RENDERED = "RENDERED"
LEAD = "LEAD"
CERTIFIED_LEAD = "CERTIFIED_LEAD"
DERIVED = "DERIVED"
INCOMPLETE = "INCOMPLETE"
UNMODELLED = "UNMODELLED"

#: Execution verdicts for the ``--execute`` tier (a model witness becomes a run).
REPRODUCED = "REPRODUCED"
NOT_REPRODUCED = "NOT_REPRODUCED"
CONTROL_UNSOUND = "CONTROL_UNSOUND"
NOT_EXECUTED = "NOT_EXECUTED"

#: How a source-pipeline PoC status becomes an execution verdict on an artifact.
_EXECUTION_WORDS = {
    "PASS": REPRODUCED,
    "FAIL": NOT_REPRODUCED,
    "CONTROL_ALSO_VULNERABLE": CONTROL_UNSOUND,
    "BLOCKED": "BLOCKED",
    "INCOMPLETE": INCOMPLETE,
    "COMPILE_FAILED": "COMPILE_FAILED",
    "UNSUPPORTED": "UNEXECUTABLE",
    "SKIPPED": NOT_EXECUTED,
}

#: Artifact kinds.
HARNESS = "HARNESS"
PROBE = "PROBE"
SCENARIO = "SCENARIO"
WITNESS = "WITNESS"
CONTROL = "CONTROL"

#: The one-line honesty every portfolio carries. A generated artifact is a test
#: that *tries* to break the target; a witness is a model counterexample; neither
#: is a finding until it reproduces on the target and a guarded twin rejects it.
HONESTY = (
    "an artifact is a test that tries to break the target, and a WITNESS is a "
    "bounded-exhaustive model counterexample -- neither is a finding until it "
    "reproduces on the target and a guarded twin rejects the same sequence"
)


@dataclass(frozen=True)
class AttackArtifact:
    """One attack artifact, and the engine that produced it."""

    kind: str
    attack_class: str
    form: str
    component: str = ""
    verdict: str = ""
    path: str = ""
    family: str = ""
    probe: str = ""
    evidence: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()
    value: Optional[dict] = None
    #: ``--execute``: the run verdict for this artifact ('' until it is executed).
    execution: str = ""
    execution_detail: str = ""

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "attack_class": self.attack_class,
            "form": self.form,
            "component": self.component,
            "verdict": self.verdict,
            "path": self.path,
            "family": self.family,
            "probe": self.probe,
            "evidence": list(self.evidence),
            "notes": list(self.notes),
            "value": dict(self.value) if self.value else None,
            "execution": self.execution,
            "execution_detail": self.execution_detail,
        }


@dataclass
class PoisonPortfolio:
    """The attack artifacts one target supports, and how wide the variety is."""

    source: str
    language: str = ""
    tier: str = ""
    artifacts: list[AttackArtifact] = field(default_factory=list)
    reason: str = ""
    notes: list[str] = field(default_factory=list)
    #: ``--execute``: what the end-to-end run produced ('' / {} when not asked).
    execution: dict = field(default_factory=dict)

    @property
    def by_kind(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for artifact in self.artifacts:
            counts[artifact.kind] = counts.get(artifact.kind, 0) + 1
        return counts

    @property
    def diversity(self) -> dict:
        """The variety the portfolio achieved -- the point of this layer."""
        classes = sorted({a.attack_class for a in self.artifacts if a.attack_class})
        families = sorted({a.family for a in self.artifacts if a.family})
        forms = sorted({a.form for a in self.artifacts if a.form})
        return {
            "artifacts": len(self.artifacts),
            "distinct_attack_classes": len(classes),
            "attack_classes": classes,
            "families": families,
            "forms": forms,
            "by_kind": self.by_kind,
        }

    @property
    def verdict(self) -> str:
        """The strongest honest statement the portfolio supports.

        An executed reproduction outranks everything (the attack ran against a
        control), then a witness (the model really broke), a rendered harness, a
        matched lead -- and an empty portfolio is ``UNMODELLED``, never "clean".
        """
        if self.execution.get("reproduced"):
            return REPRODUCED
        kinds = set(self.by_kind)
        if WITNESS in kinds:
            return CERTIFIED_LEAD
        if HARNESS in kinds or SCENARIO in kinds:
            return RENDERED
        if PROBE in kinds:
            return LEAD
        return UNMODELLED

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "language": self.language,
            "tier": self.tier,
            "verdict": self.verdict,
            "reason": self.reason,
            "diversity": self.diversity,
            "honesty": HONESTY,
            "execution": dict(self.execution),
            "artifacts": [a.to_dict() for a in self.artifacts],
            "notes": list(self.notes),
        }

    def render(self) -> str:
        lines = [
            f"# Attack-artifact portfolio -- {self.source}",
            "",
            f"- language: {self.language or 'unknown'}",
            f"- tier: {self.tier or 'unknown'}",
            f"- verdict: {self.verdict}",
        ]
        if self.reason:
            lines.append(f"- reason: {self.reason}")
        diversity = self.diversity
        lines += [
            "",
            f"{diversity['artifacts']} artifact(s) across "
            f"{diversity['distinct_attack_classes']} distinct attack class(es) "
            f"in forms {', '.join(diversity['forms']) or '--'}.",
            "by kind: " + ", ".join(f"{k}={v}" for k, v in sorted(self.by_kind.items())),
        ]
        if self.execution:
            lines += [
                "",
                f"- execute: {self.execution.get('status') or 'not run'}"
                f" (reproduced={self.execution.get('reproduced')})"
                + (f", control {self.execution['control']}"
                   if self.execution.get("control") else "")
                + (f", invariant {self.execution['invariant']}"
                   if self.execution.get("invariant") else ""),
            ]
        lines += [
            "",
            "> " + HONESTY,
            "",
            "| kind | attack class | form | component | verdict | executed |",
            "|---|---|---|---|---|---|",
        ]
        for a in self.artifacts:
            lines.append(
                f"| {a.kind} | {a.attack_class} | {a.form} | {a.component or '--'} "
                f"| {a.verdict} | {a.execution or '--'} |")
        for note in self.notes:
            lines.append(f"\n- note: {note}")
        return "\n".join(lines) + "\n"


def _sol_files(source: Path) -> dict[str, str]:
    """The production Solidity surface, keyed by relative path."""
    from ..control import load_source_tree

    if source.is_file():
        if source.suffix == ".sol":
            try:
                return {str(source): source.read_text(encoding="utf-8", errors="replace")}
            except OSError:
                return {}
        return {}
    try:
        return load_source_tree(source)
    except (OSError, ValueError):
        return {}


def _surfaces(files: dict[str, str]):
    from ..ingest.solidity import scan_source

    out: list[Any] = []
    for path, text in files.items():
        try:
            out.extend(scan_source(text, path))
        except Exception:  # noqa: BLE001 -- a file that will not parse is a gap, not a crash
            continue
    return out


def _harness_tier(portfolio: PoisonPortfolio, files: dict[str, str],
                  contract: str, out: Optional[Path], project_root: str) -> None:
    from ..engines.harnessgen import generate_harnesses, write_harness

    try:
        plans = generate_harnesses(files, contract, project_root=project_root)
    except Exception as exc:  # noqa: BLE001
        portfolio.notes.append(f"harness tier: {exc}")
        return
    for plan in plans:
        path = ""
        if out is not None:
            dest = out / "harnesses" / plan.contract / plan.template.replace(":", "_")
            try:
                written = write_harness(plan, dest, project_root=project_root or None)
                path = str(written)
            except Exception as exc:  # noqa: BLE001
                portfolio.notes.append(f"write harness {plan.template}: {exc}")
        portfolio.artifacts.append(AttackArtifact(
            kind=HARNESS, attack_class=plan.template, form="property-test",
            component=plan.contract, verdict=RENDERED, path=path,
            notes=tuple(plan.notes)))


def _probe_tier(portfolio: PoisonPortfolio, surfaces, out: Optional[Path]) -> None:
    from ..manipulation import match_contracts, probe_template, render_probe

    try:
        reports = match_contracts(surfaces)
    except Exception as exc:  # noqa: BLE001
        portfolio.notes.append(f"probe tier: {exc}")
        return
    for report in reports:
        for lead in report.leads:
            primitive = lead.primitive
            path = ""
            try:
                rendered = render_probe(probe_template(primitive.id))
            except Exception:  # noqa: BLE001
                rendered = ""
            if out is not None and rendered:
                dest = out / "probes" / (report.target or "target") / f"{primitive.id}.t.sol"
                try:
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_text(rendered, encoding="utf-8")
                    path = str(dest)
                except OSError as exc:
                    portfolio.notes.append(f"write probe {primitive.id}: {exc}")
            portfolio.artifacts.append(AttackArtifact(
                kind=PROBE, attack_class=primitive.id, form="probe",
                component=report.target, verdict=LEAD, path=path,
                family=primitive.family, probe=primitive.probe,
                evidence=lead.evidence,
                notes=(primitive.mechanism, primitive.impact)))


def _scenario_tier(portfolio: PoisonPortfolio, source: str, contract: str) -> None:
    from ..manipulation import model_source
    from ..manipulation.model import run_target

    try:
        target = model_source(source, contract or None)
    except Exception as exc:  # noqa: BLE001
        portfolio.notes.append(f"scenario tier: {exc}")
        return
    if not target.modelled:
        if target.protocol_class and target.protocol_class != "unknown":
            portfolio.notes.append(
                f"venue {target.protocol_class} not priced: "
                f"{', '.join(target.missing) or 'missing inputs'}")
        return
    try:
        run = run_target(target)
    except Exception as exc:  # noqa: BLE001
        portfolio.notes.append(f"run scenario {target.protocol_class}: {exc}")
        return
    portfolio.artifacts.append(AttackArtifact(
        kind=SCENARIO, attack_class=target.protocol_class, form="priced-scenario",
        component=target.contract, verdict=run.status,
        notes=(run.detail,), value=run.result.to_dict() if run.result else None))


def _witness_tier(portfolio: PoisonPortfolio, source: str, contract: str,
                  out: Optional[Path], depth: int, budget: int,
                  max_failures: int, controls: bool) -> None:
    import json

    from ..assurance.certify import CertifyConfig, certify
    from ..ingest.source_model import ModelNotDerivable, derive_model_target
    from ..patch import synthesise_patch
    from ..toolchain.enforce import self_test_authority

    try:
        model = derive_model_target(source, contract=contract or "")
    except ModelNotDerivable as exc:
        portfolio.notes.append(f"model not derivable: {exc}")
        return
    except Exception as exc:  # noqa: BLE001
        portfolio.notes.append(f"derive model: {exc}")
        return
    try:
        with self_test_authority("poison"):
            cert = certify(model.target, CertifyConfig(
                max_depth=depth, max_sequences=budget,
                max_failures_per_invariant=max_failures, price_findings=True))
    except Exception as exc:  # noqa: BLE001
        portfolio.notes.append(f"certify: {exc}")
        return
    for violation in cert.violations:
        invariant = str(violation.get("invariant_id", ""))
        steps = violation.get("minimal_sequence", []) or []
        value = violation.get("economic")
        path = ""
        if out is not None:
            dest = out / "witnesses" / (model.name or "model") / (
                invariant.replace(":", "_").replace("/", "_") + ".json")
            try:
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(json.dumps({
                    "component": model.name,
                    "invariant_id": invariant,
                    "steps": steps,
                    "value": value,
                }, indent=2, sort_keys=True, default=str), encoding="utf-8")
                path = str(dest)
            except OSError as exc:
                portfolio.notes.append(f"write witness {invariant}: {exc}")
        portfolio.artifacts.append(AttackArtifact(
            kind=WITNESS, attack_class=invariant, form="certificate",
            component=model.name, verdict=CERTIFIED_LEAD, path=path, value=value,
            notes=(f"{len(steps)} model step(s); a model counterexample, not a "
                   "deployed finding",)))
        if not controls:
            continue
        try:
            from ..models import AttackStep

            step_objs = [AttackStep(**step) for step in steps]
            patch = synthesise_patch(model.target, step_objs, invariant)
        except Exception:  # noqa: BLE001
            patch = None
        if patch is not None:
            portfolio.artifacts.append(AttackArtifact(
                kind=CONTROL, attack_class=invariant, form="guard",
                component=model.name, verdict=DERIVED, path="",
                notes=(patch.condition, patch.detail)))


def _invariant_matches(artifact_class: str, pipeline_invariant: str) -> bool:
    """Whether a rendered artifact is the witness the pipeline executed.

    The two carry the same model's invariant id, but the single-contract source
    pipeline can drop the contract prefix (``Contract:kind:...`` -> ``kind:...``),
    so exact and suffix matches both count.
    """
    if not pipeline_invariant:
        return True
    if artifact_class == pipeline_invariant:
        return True
    return (artifact_class.endswith(":" + pipeline_invariant)
            or pipeline_invariant.endswith(":" + artifact_class))


def _execute_portfolio(portfolio: PoisonPortfolio, source: str, contract: str,
                       depth: int, budget: int, compatibility: Any,
                       repository: str, commit: str, poc_runner: Any) -> None:
    """Run the model witness end-to-end through the proven, existing chain.

    This composes the source pipeline -- it does not reimplement it: the pipeline
    proves the witness breaks the target, derives a guarded control from the
    proven patch (or finds the tree's own twin), renders a Foundry PoC and runs
    the target *and* the control (`poc PASS` means the target broke and the
    control rejected the same sequence). We only read its result and attach it to
    the matching ``WITNESS`` artifact, so a model counterexample becomes an
    executed reproduction -- never a re-implementation, never a fabricated one.
    A missing toolchain or gate is reported as ``BLOCKED``/``INCOMPLETE``, never
    a clean result.
    """
    import dataclasses as _dc

    from ..pipeline import PipelineConfig, run_source_pipeline

    config = PipelineConfig(
        source_path=str(source), contract_name=contract or "",
        patch=True, derive_control=True, run_poc=True,
        compatibility=compatibility, repository=repository, commit=commit,
        max_depth=depth, certify_max_sequences=budget,
        # A poison run must not persist a finding or write reports; it only runs
        # the chain to learn whether the witness reproduces.
        write_finding=False, scan_leads=False, poc_runner=poc_runner,
    )
    try:
        result = run_source_pipeline(config)
    except Exception as exc:  # noqa: BLE001 -- a refused/failed run is not a finding
        portfolio.execution = {"status": "BLOCKED",
                               "detail": f"{type(exc).__name__}: {exc}",
                               "reproduced": False}
        portfolio.notes.append(f"execute: {exc}")
        return
    poc = result.poc or {}
    control = result.poc_control or {}
    status = str(poc.get("status", "") or "") or NOT_EXECUTED
    control_status = str(control.get("status", "") or "")
    portfolio.execution = {
        "status": status,
        "detail": str(poc.get("detail", poc.get("reason", "")) or ""),
        "control": control_status,
        "invariant": result.invariant_id,
        "reproduced": status == "PASS",
    }
    word = _EXECUTION_WORDS.get(status, status)
    detail = "poc " + status + (
        f": {portfolio.execution['detail']}" if portfolio.execution["detail"] else "") + (
        f"; control {control_status}" if control_status else "")
    matched = False
    for index, artifact in enumerate(portfolio.artifacts):
        if artifact.kind != WITNESS:
            continue
        if not _invariant_matches(artifact.attack_class, result.invariant_id):
            continue
        portfolio.artifacts[index] = _dc.replace(
            artifact, execution=word, execution_detail=detail)
        matched = True
        if result.invariant_id:
            break
    if not matched and portfolio.artifacts:
        portfolio.notes.append(
            f"execute: the source pipeline ran {result.invariant_id or 'no witness'} "
            f"({status}); it did not match a rendered WITNESS artifact")


def poison(source: str, *, contract: str = "", out: str = "",
           depth: int = 3, budget: int = 200_000, max_failures: int = 1,
           harnesses: bool = True, probes: bool = True, scenarios: bool = True,
           witnesses: bool = True, controls: bool = True,
           execute: bool = False, compatibility: Any = None,
           repository: str = "", commit: str = "",
           poc_runner: Any = None) -> PoisonPortfolio:
    """Compose every applicable engine into a diverse attack-artifact portfolio.

    ``source`` is a source tree (or one Solidity file). The portfolio carries one
    artifact per attack type each engine can produce, honestly labelled; nothing is
    fabricated. ``out`` (a directory) writes the runnable artifacts to disk;
    without it they are only described. This never raises on a target the engines
    cannot model -- it returns a ``BLIND`` portfolio that says why.
    """
    from ..ingest import detect_language

    root = Path(source)
    out_dir = Path(out) if out else None
    portfolio = PoisonPortfolio(source=str(source))
    try:
        portfolio.language = detect_language(str(source))
    except Exception:  # noqa: BLE001
        portfolio.language = ""

    files = _sol_files(root)
    project_root = str(root) if root.is_dir() else str(root.parent)
    if files and harnesses:
        _harness_tier(portfolio, files, contract, out_dir, project_root)
    surfaces = _surfaces(files) if files else []
    if surfaces and probes:
        _probe_tier(portfolio, surfaces, out_dir)
    if files and scenarios:
        _scenario_tier(portfolio, str(source), contract)
    if witnesses:
        _witness_tier(portfolio, str(source), contract, out_dir, depth, budget,
                      max_failures, controls)
    if execute:
        if files:
            _execute_portfolio(portfolio, str(source), contract, depth, budget,
                               compatibility, repository, commit, poc_runner)
        else:
            portfolio.notes.append(
                f"execute: the end-to-end run is the Solidity source pipeline; this "
                f"{portfolio.language or 'non-Solidity'} tree has no source target "
                "to run, so its witnesses stay model-level")

    kinds = set(portfolio.by_kind)
    if WITNESS in kinds or HARNESS in kinds or SCENARIO in kinds:
        portfolio.tier = "EXECUTABLE"
    elif PROBE in kinds:
        portfolio.tier = "LEADS_ONLY"
    else:
        portfolio.tier = "BLIND"
        portfolio.reason = (
            "no engine produced an attack artifact for this target: the model was "
            "not derivable and no Solidity attack surface was recovered; this is a "
            "gap, never a clean result")
    return portfolio


__all__ = [
    "AttackArtifact",
    "CERTIFIED_LEAD",
    "CONTROL",
    "CONTROL_UNSOUND",
    "DERIVED",
    "HARNESS",
    "HONESTY",
    "INCOMPLETE",
    "LEAD",
    "NOT_EXECUTED",
    "NOT_REPRODUCED",
    "PROBE",
    "PoisonPortfolio",
    "RENDERED",
    "REPRODUCED",
    "SCENARIO",
    "UNMODELLED",
    "WITNESS",
    "poison",
]
