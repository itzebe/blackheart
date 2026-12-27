"""Per-engine recall on a labelled corpus: the measurement routing is refined by.

``blackheart benchmark`` measures the *pipeline*; it cannot answer "which engine
found this, which missed it, and what did the miss cost". This module does, over
a labelled corpus of vulnerable cases and their guarded controls, through the
real orchestrator (so clusters, corroboration and duplicates are the production
ones):

* **recall** — of the cases an engine is declared able to find, the fraction it
  actually reported at the labelled class;
* **safe-control accuracy** — a control case where the engine reports the class
  is a false positive, counted per engine;
* **unique discoveries** — clusters only one engine reported, per engine, which is
  the honest measure of "how much does this engine add";
* **duplicate rate** — raw findings minus clusters, over raw findings, so a second
  engine repeating the first is visible as cost, not as corroboration;
* **time to first valid exploit** — wall seconds from a case's start to its first
  labelled hit, per engine and for the case;
* **resource consumption** — the seconds each engine spent, recorded by the
  orchestrator;
* **execution coverage** — engines that completed over engines attempted.

Two honesty rules are load-bearing. A corpus case names the *class* it contains;
which engines are "expected" to find it is a declaration about the engine, and a
miss there is a miss. And an engine that reports nothing on a vulnerable case is
not "safe" — it is a recall failure with a count, never a clean result.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

from ..models import utcnow
from .contract import EngineAdapter
from .orchestrator import EngineBudget, EngineOrchestrator


@dataclass(frozen=True)
class BenchCase:
    """One labelled tree, vulnerable or a guarded control."""

    name: str
    target: str                       # path, relative to the corpus root
    language: str = ""
    classes: tuple[str, ...] = ()      # the ground truth: what this case contains
    engines_expected: tuple[str, ...] = ()   # engines declared able to find it
    control: bool = False             # a guarded twin: reporting `classes` is wrong
    control_of: str = ""
    note: str = ""
    #: A check that is not a source engine: ``evm-fuzz`` (a bytecode-only
    #: differential), ``reverse`` (bytecode-only recovery) or ``market`` (a priced
    #: economic scenario). Empty means "run the orchestrator's engines".
    runner: str = ""
    #: The runner's own inputs, relative to the case directory.
    files: dict = field(default_factory=dict)
    #: Extra calldata (hex) for ``evm-fuzz``.
    calldatas: tuple[str, ...] = ()
    #: The runner's declared expectation, e.g. ``{"functions": 2}``.
    expect: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        out = {"name": self.name, "target": self.target, "language": self.language,
               "classes": list(self.classes),
               "engines_expected": list(self.engines_expected),
               "control": self.control, "control_of": self.control_of,
               "note": self.note}
        if self.runner:
            out.update({"runner": self.runner, "files": dict(self.files),
                        "calldatas": list(self.calldatas),
                        "expect": dict(self.expect)})
        return out


@dataclass
class EngineScore:
    engine: str
    version: str = ""
    cases_expected: int = 0
    hits: int = 0
    misses: int = 0
    false_positives: int = 0
    not_run: int = 0                  # expected on a case, but the engine was not run
    noise: int = 0                    # reported, but not the labelled class
    seconds: float = 0.0
    first_hit_seconds: Optional[float] = None
    classes_reported: set[str] = field(default_factory=set)
    states: dict[str, int] = field(default_factory=dict)

    @property
    def recall(self) -> Optional[float]:
        if not self.cases_expected:
            return None
        return round(self.hits / self.cases_expected, 3)

    def to_dict(self) -> dict:
        return {"engine": self.engine, "version": self.version,
                "cases_expected": self.cases_expected, "hits": self.hits,
                "misses": self.misses, "recall": self.recall,
                "false_positives": self.false_positives, "not_run": self.not_run,
                "noise": self.noise,
                "seconds": round(self.seconds, 2),
                "first_hit_seconds": self.first_hit_seconds,
                "classes_reported": sorted(self.classes_reported),
                "states": dict(self.states)}


@dataclass
class BenchResult:
    corpus: str
    cases: list[BenchCase] = field(default_factory=list)
    scores: list[EngineScore] = field(default_factory=list)
    unique: dict[str, int] = field(default_factory=dict)
    raw_findings: int = 0
    clusters: int = 0
    controls: int = 0
    controls_clean: int = 0
    per_case: list[dict] = field(default_factory=list)
    seconds: float = 0.0
    notes: list[str] = field(default_factory=list)
    generated_at: str = field(default_factory=utcnow)

    @property
    def duplicate_rate(self) -> Optional[float]:
        if not self.raw_findings:
            return None
        return round((self.raw_findings - self.clusters) / self.raw_findings, 3)

    @property
    def safe_control_accuracy(self) -> Optional[float]:
        if not self.controls:
            return None
        return round(self.controls_clean / self.controls, 3)

    def measured_classes(self) -> dict[str, set[str]]:
        """Engine -> classes it reported on a *vulnerable* case (routing evidence)."""
        return {s.engine: set(s.classes_reported) for s in self.scores
                if s.classes_reported}

    def to_dict(self) -> dict:
        return {
            "corpus": self.corpus,
            "generated_at": self.generated_at,
            "cases": [c.to_dict() for c in self.cases],
            "engines": [s.to_dict() for s in self.scores],
            "unique_discoveries": dict(self.unique),
            "raw_findings": self.raw_findings,
            "clusters": self.clusters,
            "duplicate_rate": self.duplicate_rate,
            "controls": self.controls,
            "controls_clean": self.controls_clean,
            "safe_control_accuracy": self.safe_control_accuracy,
            "per_case": list(self.per_case),
            "seconds": round(self.seconds, 2),
            "notes": list(self.notes),
        }

    def render(self) -> str:
        lines = [f"# engine bench — {self.corpus}", "",
                 f"cases {len(self.cases)}  controls {self.controls}  "
                 f"raw findings {self.raw_findings}  clusters {self.clusters}  "
                 f"duplicate rate {self.duplicate_rate}  "
                 f"safe-control accuracy {self.safe_control_accuracy}", "",
                 "| engine | version | expected | hits | recall | false pos | "
                 "not run | noise | unique | seconds |",
                 "|---|---|---|---|---|---|---|---|---|---|"]
        for s in self.scores:
            lines.append(
                f"| {s.engine} | {s.version or '-'} | {s.cases_expected} | {s.hits} | "
                f"{s.recall if s.recall is not None else '-'} | {s.false_positives} | "
                f"{s.not_run} | {s.noise} | {self.unique.get(s.engine, 0)} | "
                f"{round(s.seconds, 2)} |")
        for note in self.notes:
            lines.append("")
            lines.append(note)
        return "\n".join(lines)


def load_corpus(root: str | Path, manifest: str = "manifest.json") -> tuple[str, list[BenchCase]]:
    """Read a corpus manifest, refusing a case that is not labelled."""
    root = Path(root)
    data = json.loads((root / manifest).read_text())
    cases: list[BenchCase] = []
    for raw in data.get("cases", []):
        case = BenchCase(
            name=raw["name"], target=raw.get("target", raw["name"]),
            language=raw.get("language", ""),
            classes=tuple(raw.get("classes", ())),
            engines_expected=tuple(raw.get("engines_expected", ())),
            control=bool(raw.get("control", False)),
            control_of=raw.get("control_of", ""), note=raw.get("note", ""),
            runner=str(raw.get("runner", "")),
            files=dict(raw.get("files", {})),
            calldatas=tuple(raw.get("calldatas", ())),
            expect=dict(raw.get("expect", {})),
        )
        if not case.classes:
            raise ValueError(
                f"case {case.name!r} declares no class: an unlabelled case cannot "
                "measure recall, and guessing what it contains is not a measure")
        cases.append(case)
    return data.get("corpus", root.name), cases


#: A check that reads a case's own inputs instead of a source tree. Each returns
#: ``(engine_name, hit, detail)``; ``hit`` means "the labelled class was
#: observed", so a control case where it is observed is a false positive, exactly
#: as it is for a source engine.
def _run_check(case: BenchCase, root: Path, compatibility: object = None,
               repository: str = "") -> tuple[str, bool, dict]:
    """Run a declared non-orchestrator check. An unknown runner is an error."""
    if case.runner == "evm-fuzz":
        return _run_evm_fuzz(case, root)
    if case.runner == "reverse":
        return _run_reverse(case, root)
    if case.runner == "market":
        return _run_market(case, root)
    raise ValueError(
        f"case {case.name!r} names runner {case.runner!r}, which this bench does "
        "not implement: an unmeasured check is not a measured one")


def _read_hex(path: Path) -> bytes:
    text = path.read_text(encoding="utf-8").strip()
    return bytes.fromhex(text[2:] if text.startswith("0x") else text)


def _run_evm_fuzz(case: BenchCase, root: Path) -> tuple[str, bool, dict]:
    """A bytecode-only differential: no source, no compiler, just runtime code."""
    from ..evm_fuzz import differential_fuzz

    base = root / case.target
    left = _read_hex(base / case.files.get("vulnerable", "vulnerable.hex"))
    right = _read_hex(base / case.files.get("guarded", "guarded.hex"))
    calldatas = [bytes.fromhex(c[2:] if c.startswith("0x") else c)
                 for c in case.calldatas] or [b""]
    diff = differential_fuzz(left, right, calldatas)
    detail = diff.to_dict()
    # The declared class is the divergence itself: the two revisions disagree on
    # the same calldata, so the labelled behaviour was observed.
    return "evm-fuzz", diff.found, detail


def _run_reverse(case: BenchCase, root: Path) -> tuple[str, bool, dict]:
    """A bytecode-only target: recovery of the dispatch surface from code alone."""
    from ..reverse.findings import reverse_report

    code = _read_hex(root / case.target / case.files.get("code", "code.hex"))
    report = reverse_report(code)
    want = int(case.expect.get("functions", 1))
    detail = {"code_size": report.code_size,
              "functions": [f.selector for f in report.functions],
              "proxy": report.proxy, "verdict": report.verdict,
              "incomplete": list(report.incomplete)}
    return "reverse", len(report.functions) >= want, detail


def _run_market(case: BenchCase, root: Path) -> tuple[str, bool, dict]:
    """A priced economic scenario: the attacker's net value decides."""
    from ..manipulation.sandbox import Scenario, run_scenario

    spec = json.loads((root / case.target / case.files.get("scenario",
                                                           "scenario.json")).read_text())
    result = run_scenario(Scenario.from_dict(spec))
    return "market-sandbox", result.verdict == "PROFITABLE", result.to_dict()


def run_bench(cases: Iterable[BenchCase], adapters: list[EngineAdapter], *,
              root: str | Path, corpus: str = "", compatibility: object = None,
              engine_options: Optional[dict] = None,
              budget: Optional[EngineBudget] = None,
              workers: int = 1, repository: str = "", commit: str = "") -> BenchResult:
    """Run every case through the real orchestrator and score each engine.

    One orchestrator run per case means the clusters, corroboration, chains and
    duplicate marks are the production coordination, not a bench-only imitation.
    """
    root = Path(root)
    cases = list(cases)
    attempted = {getattr(a, "name", "") for a in adapters}
    result = BenchResult(corpus=corpus or root.name, cases=cases)
    scores: dict[str, EngineScore] = {}
    unique: dict[str, int] = {}
    started_all = time.monotonic()

    for case in cases:
        target = str(root / case.target)
        if case.runner:
            started = time.monotonic()
            try:
                engine, hit, detail = _run_check(case, root, compatibility=compatibility,
                                                 repository=repository)
            except Exception as exc:  # noqa: BLE001 -- a broken check is a result
                result.notes.append(f"{case.name}: runner {case.runner} raised "
                                    f"{type(exc).__name__}: {exc}")
                result.per_case.append({"case": case.name, "control": case.control,
                                        "runner": case.runner, "error": str(exc)})
                continue
            elapsed = time.monotonic() - started
            score = scores.setdefault(engine, EngineScore(engine=engine))
            score.seconds += elapsed
            score.states["COMPLETED"] = score.states.get("COMPLETED", 0) + 1
            if hit:
                score.classes_reported.add(case.classes[0])
            if case.control:
                result.controls += 1
                if not hit:
                    result.controls_clean += 1
                if hit:
                    score.false_positives += 1
            else:
                score.cases_expected += 1
                if hit:
                    score.hits += 1
                    if score.first_hit_seconds is None:
                        score.first_hit_seconds = round(elapsed, 2)
                else:
                    score.misses += 1
                    result.notes.append(
                        f"MISS: {engine} did not observe {case.classes[0]!r} on case "
                        f"{case.name} (a recall failure, not a clean case)")
                if hit:
                    unique[engine] = unique.get(engine, 0) + 1
            result.per_case.append({
                "case": case.name, "control": case.control, "runner": case.runner,
                "classes": list(case.classes), "seconds": round(elapsed, 2),
                "hit": hit, "detail": detail,
            })
            continue
        orchestrator = EngineOrchestrator(root / ".bench-workspace", adapters=adapters)
        started = time.monotonic()
        if workers > 1:
            run = orchestrator.run_parallel(target, workers=workers,
                                            engine_options=engine_options,
                                            compatibility=compatibility, budget=budget,
                                            repository=repository, commit=commit)
        else:
            run = orchestrator.run(target, engine_options=engine_options,
                                   compatibility=compatibility, budget=budget,
                                   repository=repository, commit=commit)
        elapsed = time.monotonic() - started

        reported: dict[str, list[str]] = {}
        for row in run.engines:
            score = scores.setdefault(row.engine, EngineScore(engine=row.engine))
            score.version = score.version or row.version
            score.seconds += row.seconds
            score.states[row.state] = score.states.get(row.state, 0) + 1
            reported.setdefault(row.engine, [])
        for finding in run.candidates:
            reported.setdefault(finding.source_engine, []).append(finding.category)

        hits_by_engine: dict[str, int] = {}
        for engine, categories in reported.items():
            labelled = [c for c in categories if c in case.classes]
            unexpected = [c for c in categories if c not in case.classes]
            score = scores[engine]
            score.noise += len(unexpected)
            if labelled:
                score.classes_reported.add(labelled[0])
                hits_by_engine[engine] = len(labelled)
                if not case.control and score.first_hit_seconds is None:
                    score.first_hit_seconds = round(elapsed, 2)
            if case.control and labelled:
                score.false_positives += 1

        for engine in case.engines_expected:
            if engine not in attempted:
                # An engine that was not run cannot have missed anything: counting
                # it as a miss would report a recall failure for a measurement
                # that was never attempted.
                score = scores.setdefault(engine, EngineScore(engine=engine))
                if not case.control:
                    score.not_run += 1
                continue
            score = scores.setdefault(engine, EngineScore(engine=engine))
            if case.control:
                continue
            score.cases_expected += 1
            if hits_by_engine.get(engine):
                score.hits += 1
            else:
                score.misses += 1
                result.notes.append(
                    f"MISS: {engine} did not report {case.classes[0]!r} on case "
                    f"{case.name} (a recall failure, not a clean case)")

        if case.control:
            result.controls += 1
            if not any(c in case.classes for cats in reported.values() for c in cats):
                result.controls_clean += 1

        for cluster in run.clusters:
            sources = sorted({s for s in cluster.sources if s})
            if len(sources) == 1 and not case.control:
                unique[sources[0]] = unique.get(sources[0], 0) + 1

        result.raw_findings += len(run.candidates)
        result.clusters += len(run.clusters)
        result.per_case.append({
            "case": case.name, "control": case.control,
            "classes": list(case.classes), "seconds": round(elapsed, 2),
            "engines": [{"engine": row.engine, "state": row.state,
                         "findings": row.findings, "seconds": round(row.seconds, 3)}
                        for row in run.engines],
            "clusters": len(run.clusters),
        })

    result.scores = sorted(scores.values(), key=lambda s: s.engine)
    result.unique = unique
    result.seconds = round(time.monotonic() - started_all, 2)
    return result


def store(result: BenchResult, path: str | Path) -> Path:
    """Persist a bench result so routing can consult the measurement later."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result.to_dict(), indent=2, default=str) + "\n")
    return path


def measured_from(path: str | Path) -> dict[str, set[str]]:
    """The routing evidence a stored bench result carries, or an empty mapping."""
    path = Path(path)
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return {}
    out: dict[str, set[str]] = {}
    for row in data.get("engines", []):
        classes = set(row.get("classes_reported") or ())
        if classes:
            out[row["engine"]] = classes
    return out


__all__ = ["BenchCase", "EngineScore", "BenchResult", "load_corpus", "run_bench",
           "store", "measured_from"]
