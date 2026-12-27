"""The apparatus: measured capability per technology family, never claimed.

Blackheart already holds the engines -- intake, the source model, the bounded
certifier, the search portfolio, the verifier. What it did not hold was a way to
answer, for a *given technology family*, the only question that matters:

    does the whole chain -- ingest, understand, hypothesise, search, reproduce,
    reject the guarded twin -- actually work on this family, on this machine,
    today?

A directory, a class, a parser or a docstring is not an answer. This module runs
each family's published vulnerable/guarded pair through the real engines and
records what happened. The state of a family is *derived* from those runs:

``VERIFIED``      the vulnerable fixture reproduced **and** the guarded twin did
                  not, under the same budget;
``EXPERIMENTAL``  the engine ran and flagged a control it should have rejected --
                  it cannot yet discriminate, so nothing it says is trustworthy;
``PARTIAL``       the engine ran and found nothing on a fixture that is known
                  vulnerable (a bounded miss, named as such);
``UNSUPPORTED``   no model could be derived for the family at all;
``BLOCKED``       the run was refused (authorization/compatibility), so it never
                  executed and proves nothing either way.

Nothing here is a new search engine. Every case is executed by
:func:`blackheart.hunt.hunt` over a model derived by
:func:`blackheart.ingest.source_model.derive_model_target`, so the verdict each
case carries is the engine's own.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Callable, Optional, Sequence

__all__ = [
    "CapabilityState",
    "FamilyCase",
    "FamilySpec",
    "CaseResult",
    "FamilyResult",
    "BenchmarkReport",
    "FAMILIES",
    "run_case",
    "measure_family",
    "benchmark",
    "dumps",
    "render_markdown",
]

REPO_ROOT = Path(__file__).resolve().parents[2]


class CapabilityState(str, Enum):
    """The five states a technology family may hold.

    ``VERIFIED`` is the only state that may be read as "this family works".
    """

    VERIFIED = "VERIFIED"
    PARTIAL = "PARTIAL"
    EXPERIMENTAL = "EXPERIMENTAL"
    UNSUPPORTED = "UNSUPPORTED"
    BLOCKED = "BLOCKED"


@dataclass(frozen=True)
class FamilyCase:
    """One fixture in a family's published pair."""

    name: str
    path: str
    contract: str = ""
    #: ``found`` for a fixture that is known vulnerable, ``clean`` for the
    #: guarded twin that must not be reported.
    expect: str = "found"

    def resolve(self) -> str:
        """The absolute path, so a run from any cwd hits the same fixture."""
        p = Path(self.path)
        return str(p if p.is_absolute() else REPO_ROOT / p)


@dataclass(frozen=True)
class FamilySpec:
    """A technology family and the engine + fixtures that measure it."""

    family: str
    language: str
    engine: str
    cases: tuple[FamilyCase, ...]
    depth: int = 3
    max_sequences: int = 100_000
    note: str = ""
    #: ``model`` runs the state-machine engines; ``rules`` measures the static
    #: rule pack for a language the model does not execute. A tier is a claim
    #: about *which* instrument measured the family, never a claim of depth.
    kind: str = "model"
    #: The rule a ``rules`` family must fire on the vulnerable fixture.
    rule: str = ""
    #: ``poc`` runs a real Foundry test (Solidity), ``repro`` replays the witness
    #: on the real source (JS/TS, Python). Empty means detection only.
    verify: str = ""


def _fx(rel: str) -> str:
    return f"tests/fixtures/{rel}"


#: The families this repository publishes a vulnerable/guarded pair for. A family
#: whose fixtures are missing is reported ``UNSUPPORTED`` at run time, never
#: silently dropped: the denominator has to travel with the verdict.
FAMILIES: tuple[FamilySpec, ...] = (
    FamilySpec(
        family="solidity-bank",
        language="Solidity",
        engine="ingest.synthesize + assurance.certify (via hunt)",
        depth=4,
        cases=(
            FamilyCase("vulnerable", _fx("solvency/Solvency.sol"), "VulnerableBank"),
            FamilyCase("guarded", _fx("solvency/Solvency.sol"), "SafeBank", "clean"),
        ),
        verify="poc",
        note="state-machinery: an unbacked payout vs a bank that debits the claim",
    ),
    FamilySpec(
        family="javascript-ledger",
        language="JavaScript",
        engine="ingest.js_ts_synth (via hunt)",
        depth=2,
        cases=(
            FamilyCase("vulnerable", _fx("aede_js/vulnerable_token.js")),
            FamilyCase("guarded", _fx("aede_js/guarded_token.js"), "", "clean"),
        ),
        verify="repro",
        note="token conservation / unauthenticated mint on a JS ledger model",
    ),
    FamilySpec(
        family="python-ledger",
        language="Python",
        engine="ingest.py_synth (via hunt)",
        depth=2,
        cases=(
            FamilyCase("vulnerable", _fx("aede_python/vulnerable_token.py")),
            FamilyCase("guarded", _fx("aede_python/guarded_token.py"), "", "clean"),
        ),
        verify="repro",
        note="the JS grammar after an indentation normalisation",
    ),
    FamilySpec(
        family="move-ledger",
        language="Move",
        engine="ingest.ledger_synth (via hunt)",
        depth=2,
        cases=(
            FamilyCase("vulnerable", _fx("move_ledger/vulnerable")),
            FamilyCase("guarded", _fx("move_ledger/guarded"), "", "clean"),
        ),
        note="unsigned amounts: a below-zero subtraction aborts instead of wrapping",
    ),
    FamilySpec(
        family="cairo-ledger",
        language="Cairo",
        engine="ingest.ledger_synth (via hunt)",
        depth=2,
        cases=(
            FamilyCase("vulnerable", _fx("cairo_ledger/vulnerable")),
            FamilyCase("guarded", _fx("cairo_ledger/guarded"), "", "clean"),
        ),
        note="starknet storage read/write mapped onto the shared ledger grammar",
    ),
    FamilySpec(
        family="java-rules",
        language="Java",
        engine="scan rule pack (leads only, no executable model)",
        kind="rules",
        rule="java-sql-injection",
        cases=(
            FamilyCase("vulnerable", _fx("rules/java/vulnerable")),
            FamilyCase("guarded", _fx("rules/java/guarded"), "", "clean"),
        ),
        note="a statement built by concatenation vs a prepared statement",
    ),
    FamilySpec(
        family="php-rules",
        language="PHP",
        engine="scan rule pack (leads only, no executable model)",
        kind="rules",
        rule="php-sql-injection",
        cases=(
            FamilyCase("vulnerable", _fx("rules/php/vulnerable")),
            FamilyCase("guarded", _fx("rules/php/guarded"), "", "clean"),
        ),
        note="interpolated query vs a bound parameter",
    ),
    FamilySpec(
        family="csharp-rules",
        language="C#",
        engine="scan rule pack (leads only, no executable model)",
        kind="rules",
        rule="cs-sql-injection",
        cases=(
            FamilyCase("vulnerable", _fx("rules/csharp/vulnerable")),
            FamilyCase("guarded", _fx("rules/csharp/guarded"), "", "clean"),
        ),
        note="concatenated SqlCommand vs a parameterised one",
    ),
)


@dataclass
class ExecutionResult:
    """What a *real execution* of the witness did -- not a model claim."""

    mode: str
    ran: bool
    passed: bool
    verdict: str
    seconds: float

    def to_dict(self) -> dict:
        return {
            "mode": self.mode,
            "ran": self.ran,
            "passed": self.passed,
            "verdict": self.verdict,
            "seconds": round(self.seconds, 3),
        }


@dataclass
class CaseResult:
    """What actually happened when one fixture was run."""

    case: str
    expect: str
    path: str
    ran: bool
    found: bool
    verdict: str
    seconds: float
    reason: str = ""

    def to_dict(self) -> dict:
        return {
            "case": self.case,
            "expect": self.expect,
            "path": self.path,
            "ran": self.ran,
            "found": self.found,
            "verdict": self.verdict,
            "seconds": round(self.seconds, 3),
            "reason": self.reason,
        }


@dataclass
class FamilyResult:
    family: str
    language: str
    engine: str
    state: CapabilityState
    reason: str
    cases: list[CaseResult] = field(default_factory=list)
    kind: str = "model"
    rule: str = ""
    execution: Optional[ExecutionResult] = None

    @property
    def vulnerable(self) -> list[CaseResult]:
        return [c for c in self.cases if c.expect == "found"]

    @property
    def controls(self) -> list[CaseResult]:
        return [c for c in self.cases if c.expect == "clean"]

    def to_dict(self) -> dict:
        return {
            "family": self.family,
            "language": self.language,
            "engine": self.engine,
            "state": self.state.value,
            "reason": self.reason,
            "kind": self.kind,
            "rule": self.rule,
            "execution": self.execution.to_dict() if self.execution else None,
            "cases": [c.to_dict() for c in self.cases],
        }


@dataclass
class BenchmarkReport:
    """The measured capability registry: one row per family, plus the totals."""

    families: list[FamilyResult]
    started: float
    finished: float

    @property
    def seconds(self) -> float:
        return round(self.finished - self.started, 2)

    def by_state(self) -> dict[str, int]:
        counts = {s.value: 0 for s in CapabilityState}
        for f in self.families:
            counts[f.state.value] += 1
        return counts

    def metrics(self) -> dict:
        """Precision, recall and the false-positive count, from the runs alone.

        A denominator of zero is reported as ``None`` (rendered as ``-``), never
        as ``0.0`` -- a family with no control must not look like a perfect
        precision.
        """
        vuln = [c for f in self.families for c in f.vulnerable if c.ran]
        ctrl = [c for f in self.families for c in f.controls if c.ran]
        found = [c for c in vuln if c.found]
        flagged = [c for c in ctrl if c.found]
        return {
            "vulnerable_cases": len(vuln),
            "vulnerable_found": len(found),
            "control_cases": len(ctrl),
            "controls_flagged": len(flagged),
            "recall": (len(found) / len(vuln)) if vuln else None,
            "false_positive_rate": (len(flagged) / len(ctrl)) if ctrl else None,
            "precision": (len(found) / (len(found) + len(flagged)))
            if (len(found) + len(flagged))
            else None,
        }

    def to_dict(self) -> dict:
        return {
            "seconds": self.seconds,
            "states": self.by_state(),
            "metrics": self.metrics(),
            "families": [f.to_dict() for f in self.families],
        }


#: A runner takes one case and returns ``(ran, found, verdict, reason)``.
Runner = Callable[[FamilyCase, FamilySpec], tuple[bool, bool, str, str]]


def _rules_runner(case: FamilyCase, spec: FamilySpec) -> tuple[bool, bool, str, str]:
    """Execute one fixture through the static rule pack for its language.

    The tier is measured, not assumed: the tree's language must be *opened* by a
    pack (``SCANNED``), the named rule must fire on the vulnerable fixture and
    must be silent on the guarded twin. A tree no pack opens is ``BLOCKED`` --
    "the scanner ran and found nothing" over a language it cannot read is the
    clean verdict this repository refuses.
    """
    from ..scan.engine import scan_tree

    report = scan_tree(case.resolve())
    if not any(c.status == "SCANNED" for c in report.coverage):
        return (False, False, "BLOCKED", "no rule pack opened the tree's language")
    flags = [f for f in report.flags if not spec.rule or f.rule == spec.rule]
    verdict = f"{len(flags)} lead(s)" + (f" [{spec.rule}]" if spec.rule else "")
    return (True, bool(flags), verdict, "")




def _default_runner(case: FamilyCase, spec: FamilySpec) -> tuple[bool, bool, str, str]:
    """Execute one fixture through the repository's own engines."""
    from ..hunt import HuntConfig, hunt
    from ..ingest.source_model import ModelNotDerivable, derive_model_target
    from ..toolchain.enforce import CompatibilityError, self_test_authority

    path = case.resolve()
    try:
        with self_test_authority(f"apparatus:{spec.family}"):
            derived = derive_model_target(path, contract=case.contract)
            result = hunt(
                derived.target,
                HuntConfig(
                    certify_depth=spec.depth,
                    certify_max_sequences=spec.max_sequences,
                    corpus_sequences=500,
                    random_runs=200,
                ),
            )
    except ModelNotDerivable as exc:
        return (False, False, "NOT_DERIVABLE", str(exc))
    except CompatibilityError as exc:
        return (False, False, "BLOCKED", str(exc))
    found = bool(result.candidates or result.certified or result.verified or result.reproduced)
    return (True, found, result.verdict_line(), "")


#: The instrument a family's tier names. Declared after both runners so the map
#: can never bind an undefined name.
RUNNERS: dict[str, Runner] = {"model": _default_runner, "rules": _rules_runner}


def _cli(args: Sequence[str], *, timeout: int = 900) -> str:
    """Run one blackheart command and return its combined output."""
    import subprocess
    import sys

    try:
        proc = subprocess.run(
            [sys.executable, "-m", "blackheart", *args],
            capture_output=True, text=True, cwd=str(REPO_ROOT), timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return f"TIMEOUT after {timeout}s"
    return f"{proc.stdout}\n{proc.stderr}"


def run_execution(spec: FamilySpec, *, timeout: int = 900) -> Optional[ExecutionResult]:
    """Execute the witness for real, and record what the execution did.

    ``poc`` needs Foundry: the pipeline renders a Foundry test, runs it on the
    target and on the guarded control, and the family passes only when the
    witness held **and** the control rejected it. ``repro`` replays the certified
    witness against the real source (Node / python3). A missing tool is reported
    as a failed execution, never as a pass.
    """
    if not spec.verify:
        return None
    started = time.monotonic()
    if spec.verify == "poc":
        vuln = next((c for c in spec.cases if c.expect == "found"), None)
        if vuln is None:
            return ExecutionResult("poc", False, False, "no vulnerable fixture", 0.0)
        args = ["pipeline", "--source", vuln.resolve(), "--poc"]
        if vuln.contract:
            args += ["--contract", vuln.contract]
        out = _cli(args, timeout=timeout)
        ran = "TIMEOUT" not in out
        held = "poc       PASS" in out or "poc PASS" in out
        control = "poc-control FAIL" in out
        passed = bool(ran and held and control)
        if not passed and ("command not found" in out or "UNAVAILABLE" in out):
            verdict = "foundry unavailable: the PoC could not run"
        elif passed:
            verdict = "foundry: the witness held and the control rejected it"
        else:
            verdict = "foundry: the PoC did not pass on both sides"
        return ExecutionResult("poc", ran, passed, verdict, time.monotonic() - started)

    vuln_ok = ctrl_ok = False
    ran = True
    for case in spec.cases:
        out = _cli(["hunt", "--source", case.resolve(), "--repro"], timeout=timeout)
        if "TIMEOUT" in out:
            ran = False
        if case.expect == "found":
            vuln_ok = vuln_ok or "REPRODUCED" in out
        else:
            ctrl_ok = ctrl_ok or "NOT FOUND" in out
    passed = bool(ran and vuln_ok and ctrl_ok)
    verdict = ("replay: the real source broke the invariant and the control did not"
               if passed else "replay: the real source did not break the invariant")
    return ExecutionResult("repro", ran, passed, verdict, time.monotonic() - started)


def run_case(case: FamilyCase, spec: FamilySpec, runner: Optional[Runner] = None) -> CaseResult:
    """Run one fixture and time it. Never raises for an engine failure."""
    runner = runner or RUNNERS.get(spec.kind, _default_runner)
    started = time.monotonic()
    try:
        ran, found, verdict, reason = runner(case, spec)
    except Exception as exc:  # a crashed run is a fact about the run, not a finding
        ran, found, verdict, reason = False, False, "ERROR", f"{type(exc).__name__}: {exc}"
    return CaseResult(
        case=case.name,
        expect=case.expect,
        path=case.path,
        ran=ran,
        found=found,
        verdict=verdict,
        seconds=time.monotonic() - started,
        reason=reason,
    )


def measure_family(spec: FamilySpec, runner: Optional[Runner] = None,
                   *, execute: bool = False) -> FamilyResult:
    """Derive one family's state from its runs. No state is assumed."""
    missing = [c.path for c in spec.cases if not Path(c.resolve()).exists()]
    if missing:
        return FamilyResult(
            spec.family,
            spec.language,
            spec.engine,
            CapabilityState.UNSUPPORTED,
            f"fixture missing: {', '.join(missing)}",
            [],
            spec.kind,
            spec.rule,
        )

    results = [run_case(c, spec, runner) for c in spec.cases]
    ran = [c for c in results if c.ran]
    if not ran:
        state = CapabilityState.BLOCKED if any(c.verdict == "BLOCKED" for c in results) else CapabilityState.UNSUPPORTED
        reason = results[0].reason or results[0].verdict
        return FamilyResult(spec.family, spec.language, spec.engine, state, reason,
                            results, spec.kind, spec.rule)

    vuln = [c for c in results if c.expect == "found"]
    ctrl = [c for c in results if c.expect == "clean"]
    if not vuln:
        return FamilyResult(
            spec.family, spec.language, spec.engine,
            CapabilityState.UNSUPPORTED, "no vulnerable fixture declared", results,
            spec.kind, spec.rule,
        )

    missed = [c for c in vuln if not c.found]
    flagged = [c for c in ctrl if c.found]
    if flagged:
        state = CapabilityState.EXPERIMENTAL
        reason = (
            "the engine flagged a control it must reject "
            f"({', '.join(c.case for c in flagged)}); it cannot discriminate yet"
        )
    elif missed:
        state = CapabilityState.PARTIAL
        reason = (
            "no reproduction on a fixture that is known vulnerable "
            f"({', '.join(c.case for c in missed)}); a bounded miss, not a clean pass"
        )
    else:
        state = CapabilityState.VERIFIED
        reason = "vulnerable fixture reproduced and the guarded twin rejected"

    execution = run_execution(spec) if execute else None
    if execution is not None and not execution.passed:
        # An execution the caller asked for is load-bearing: a family whose
        # witness did not execute for real is not verified, whatever the model said.
        state = CapabilityState.PARTIAL if state is CapabilityState.VERIFIED else state
        reason = f"{reason}; real execution did not pass: {execution.verdict}"
    return FamilyResult(spec.family, spec.language, spec.engine, state, reason,
                        results, spec.kind, spec.rule, execution)


def benchmark(
    families: Optional[Sequence[FamilySpec]] = None,
    runner: Optional[Runner] = None,
    *,
    execute: bool = False,
) -> BenchmarkReport:
    """Measure every family. The result is the capability registry."""
    started = time.monotonic()
    specs = tuple(families if families is not None else FAMILIES)
    results = [measure_family(spec, runner, execute=execute) for spec in specs]
    return BenchmarkReport(results, started, time.monotonic())


def dumps(report: BenchmarkReport, *, indent: int = 2) -> str:
    return json.dumps(report.to_dict(), indent=indent, sort_keys=True)


def render_markdown(report: BenchmarkReport) -> str:
    """A table that equals the JSON, so the doc cannot drift from the run."""
    m = report.metrics()

    def pct(v: Optional[float]) -> str:
        return "-" if v is None else f"{v * 100:.0f}%"

    lines = [
        "# Apparatus capability registry (measured)",
        "",
        f"Run: {report.seconds:.1f}s across {len(report.families)} families.",
        "",
        "| family | language | tier | state | execution | case verdicts | reason |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for f in report.families:
        execution = ("-" if f.execution is None else
                     f"{f.execution.mode} {'PASS' if f.execution.passed else 'FAIL'}")
        verdicts = "; ".join(f"{c.case}={c.verdict.split(' — ')[0].split(':')[0]}" for c in f.cases) or "-"
        lines.append(
            f"| {f.family} | {f.language} | {f.kind} | **{f.state.value}** | "
            f"{execution} | {verdicts} | {f.reason} |"
        )
    lines += [
        "",
        "## Measured totals",
        "",
        f"- vulnerable fixtures: {m['vulnerable_found']}/{m['vulnerable_cases']} reproduced "
        f"(recall {pct(m['recall'])})",
        f"- controls flagged: {m['controls_flagged']}/{m['control_cases']} "
        f"(false-positive rate {pct(m['false_positive_rate'])})",
        f"- precision {pct(m['precision'])}",
        "",
        "A family is `VERIFIED` only when its vulnerable fixture reproduced **and** its guarded "
        "twin was rejected in the same run. Every other state names what is missing.",
    ]
    return "\n".join(lines) + "\n"
