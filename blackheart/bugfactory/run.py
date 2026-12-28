"""Create bugs in an ingested tree and measure whether the engine catches them.

The engine's recall is a claim, and a claim needs a denominator. This module
takes a source tree the model can read, creates one bug per catalogue entry by
mutating the source, and asks the *same* certifier that grades a real target
whether the mutation is noticed. It adds no search engine: derive, certify, and
compare are the modules that already exist.

Statuses are the honest set, and they are not interchangeable:

* ``CAUGHT`` -- the mutant broke an invariant the entry predicted;
* ``MISSED`` -- the model changed, the certifier ran, and nothing fired: a
  search-or-oracle gap;
* ``MISSED_UNMODELLED`` -- the derived model is *identical*, so the engine never
  saw the statement at all: a model gap, which is a different repair;
* ``NOT_APPLICABLE`` -- the shape is not in this tree; not a miss;
* ``UNEVALUATED`` -- the run truncated at its bound or ran out of time. A
  truncated clean is not a clean, so it is never counted as caught or missed.

The unmutated tree must be clean first. If the baseline already violates an
invariant, no mutant result can be attributed to the mutation, so the run is
``BLOCKED`` with that reason instead of producing a number.
"""

from __future__ import annotations

import re
import shutil
import tempfile
import time

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from .catalogue import CATALOGUE, SourceMutation

STATUSES = ("CAUGHT", "MISSED", "MISSED_UNMODELLED", "NOT_APPLICABLE", "UNEVALUATED")
VERDICTS = ("ALL_CAUGHT", "SURVIVORS", "INCOMPLETE", "NO_MUTANTS", "BLOCKED")


@dataclass
class MutantResult:
    key: str
    title: str
    category: str
    status: str
    expects: tuple[str, ...] = ()
    violations: tuple[str, ...] = ()
    model_changed: bool = False
    reason: str = ""
    emitted: str = ""
    seconds: float = 0.0

    @property
    def survivor(self) -> bool:
        return self.status in ("MISSED", "MISSED_UNMODELLED")

    def to_dict(self) -> dict:
        return {"key": self.key, "title": self.title, "category": self.category,
                "status": self.status, "expects": list(self.expects),
                "violations": list(self.violations),
                "model_changed": self.model_changed, "reason": self.reason,
                "emitted": self.emitted, "seconds": round(self.seconds, 2)}


@dataclass
class BugFactoryReport:
    target: str
    mutants: list[MutantResult] = field(default_factory=list)
    baseline_invariants: tuple[str, ...] = ()
    reason: str = ""
    contract: str = ""
    depth: int = 2
    max_sequences: int = 20_000

    def _count(self, *statuses: str) -> int:
        return sum(1 for m in self.mutants if m.status in statuses)

    @property
    def caught(self) -> int:
        return self._count("CAUGHT")

    @property
    def survivors(self) -> list[MutantResult]:
        return [m for m in self.mutants if m.survivor]

    @property
    def evaluated(self) -> int:
        return self._count("CAUGHT", "MISSED", "MISSED_UNMODELLED")

    @property
    def detection_rate(self) -> float | None:
        """Caught over evaluated. ``None`` when nothing could be evaluated."""
        if not self.evaluated:
            return None
        return self.caught / self.evaluated

    @property
    def emitted(self) -> list[MutantResult]:
        return [m for m in self.mutants if m.emitted]

    @property
    def complete(self) -> bool:
        return not self._count("UNEVALUATED")

    def verdict(self) -> str:
        if self.reason:
            return "BLOCKED"
        if not self.complete:
            return "INCOMPLETE"
        if not self.evaluated:
            return "NO_MUTANTS"
        if self.survivors:
            return "SURVIVORS"
        return "ALL_CAUGHT"

    def to_dict(self) -> dict:
        return {"target": self.target, "contract": self.contract,
                "verdict": self.verdict(),
                "reason": self.reason, "depth": self.depth,
                "max_sequences": self.max_sequences,
                "baseline_invariants": list(self.baseline_invariants),
                "mutants": [m.to_dict() for m in self.mutants],
                "emitted": [m.emitted for m in self.emitted],
                "caught": self.caught, "evaluated": self.evaluated,
                "detection_rate": self.detection_rate,
                "complete": self.complete,
                "survivors": [m.key for m in self.survivors]}

    def render(self) -> str:
        label = self.contract or self.target
        lines = [f"bug factory: {label}", ""]
        if self.reason:
            lines.append(f"BLOCKED -- {self.reason}")
            return "\n".join(lines)
        lines.append(f"bound: depth {self.depth}, {self.max_sequences} sequences")
        lines.append(f"baseline invariants: {', '.join(self.baseline_invariants) or 'none'}")
        lines.append("")
        for m in self.mutants:
            detail = m.reason or (", ".join(m.violations[:2]) if m.violations else "")
            lines.append(f"  {m.status:<17} {m.key:<22} {m.category:<24} {detail}")
        rate = self.detection_rate
        lines.append("")
        lines.append(f"caught {self.caught}/{self.evaluated}"
                     + (f" ({rate:.0%})" if rate is not None else ""))
        verdict = self.verdict()
        if verdict == "SURVIVORS":
            lines.append("SURVIVORS -- the engine did not catch: "
                         + ", ".join(m.key for m in self.survivors))
        elif verdict == "INCOMPLETE":
            lines.append("INCOMPLETE -- a mutant was not evaluated at this bound; "
                         "a truncated clean is not a clean")
        elif verdict == "NO_MUTANTS":
            lines.append("NO MUTANTS -- no catalogue entry applies to this tree; "
                         "that is not a clean result")
        elif verdict == "ALL_CAUGHT":
            lines.append("ALL CAUGHT -- every applicable mutant was detected at this bound")
        return "\n".join(lines)


def _certify_tree(path: str, contract: str, depth: int, max_sequences: int) -> tuple[
        Any, tuple[str, ...], tuple[str, ...], str]:
    """Derive and certify a tree: ``(target, invariant_ids, violations, truncated)``."""
    from ..assurance.certify import CertifyConfig, certify
    from ..ingest.source_model import derive_model_target

    derived = derive_model_target(path, contract=contract)
    target = derived.target
    invariants = tuple(sorted(i.inv_id for i in target.invariants()))
    cert = certify(target, CertifyConfig(max_depth=depth, max_sequences=max_sequences))
    violations = tuple(sorted({v.get("invariant_id", "") for v in cert.violations
                               if v.get("invariant_id")}))
    return target, invariants, violations, (cert.truncated_reason or "")


def _model_signature(target: Any, invariants: Iterable[str]) -> tuple:
    """What the engine *saw*: every operation with its guard and statement counts.

    A removed ``require`` does not change the operation list, so a signature over
    names alone would read a real mutation as "not modelled". Guards and ordered
    statements are what the executor runs, so they are part of the shape.
    """
    shape: list[tuple] = []
    try:
        for op in target.ops():
            try:
                model = target.op_model(op.name)
            except Exception:
                continue
            # Order matters: a statement reorder is a real model change, and a
            # count-only signature read it as "the statement was never modelled".
            steps = tuple((type(step).__name__,
                           getattr(step, "kind", ""), getattr(step, "target", ""),
                           getattr(step, "op", ""))
                          for step in (getattr(model, "ordered", []) or []))
            shape.append((op.name, bool(getattr(model, "modelled", True)),
                          len(getattr(model, "guards", []) or []), steps))
    except Exception:
        shape = []
    return (tuple(shape), tuple(sorted(invariants)))


def _unmodelled_ops(target: Any) -> tuple[str, ...]:
    """Operations the model could not read, by name."""
    names: list[str] = []
    try:
        for op in target.ops():
            try:
                model = target.op_model(op.name)
            except Exception:
                continue
            if not getattr(model, "modelled", True):
                names.append(op.name)
    except Exception:
        return ()
    return tuple(sorted(names))


def _target_file(source: Path, contract: str) -> Path | None:
    """The file that declares the contract, or the only source file."""
    files = sorted(source.glob("**/*.sol")) if source.is_dir() else [source]
    if contract:
        for path in files:
            text = path.read_text(encoding="utf-8", errors="replace")
            if f"contract {contract}" in text:
                return path
        # A named contract the tree does not declare is a mistake to report, not
        # a licence to mutate whichever file happened to sort first.
        return None
    return files[0] if files else None


def run_bug_factory(source: str, contract: str = "", depth: int = 2,
                    max_sequences: int = 20_000, time_budget: float = 0.0,
                    only: Iterable[str] = (), emit_dir: str = "") -> BugFactoryReport:
    """Create each applicable bug in ``source`` and score the engine on it.

    With ``emit_dir`` the mutated sources are written out, so the run also
    *generates* vulnerable contracts -- the bugs themselves, not only a score.
    """
    root = Path(source)
    if not root.exists():
        raise ValueError(f"no such source: {source}")
    unknown = sorted(set(only) - {m.key for m in CATALOGUE})
    if unknown:
        raise ValueError(f"unknown catalogue entr(y/ies): {unknown}")
    report = BugFactoryReport(target=str(root), contract=contract, depth=depth,
                              max_sequences=max_sequences)

    path = _target_file(root, contract)
    if path is None:
        report.reason = "no Solidity source found"
        return report
    text = path.read_text(encoding="utf-8", errors="replace")

    try:
        base_target, invariants, violations, _ = _certify_tree(
            str(root), contract, depth, max_sequences)
    except Exception as exc:
        report.reason = f"the baseline could not be modelled: {exc}"
        return report
    report.baseline_invariants = invariants
    baseline = _model_signature(base_target, invariants)
    baseline_unmodelled = _unmodelled_ops(base_target)
    if violations:
        report.reason = (f"the unmutated tree already violates {violations[0]}; a mutant "
                         "result could not be attributed to the mutation")
        return report
    if not invariants:
        report.reason = "the tree declares no invariant, so no mutant can be caught"
        return report

    wanted = set(only)
    started = time.monotonic()
    for mutation in CATALOGUE:
        if wanted and mutation.key not in wanted:
            continue
        report.mutants.append(_run_one(mutation, root, path, text, contract,
                                       baseline, baseline_unmodelled, depth,
                                       max_sequences, started, time_budget,
                                       emit_dir))
    return report


def _run_one(mutation: SourceMutation, root: Path, path: Path, text: str,
             contract: str, baseline: tuple, baseline_unmodelled: tuple[str, ...],
             depth: int, max_sequences: int, started: float, time_budget: float,
             emit_dir: str = "") -> MutantResult:
    result = MutantResult(key=mutation.key, title=mutation.title,
                          category=mutation.category, status="NOT_APPLICABLE",
                          expects=mutation.expects)
    if not mutation.applies(text):
        result.reason = "shape not present in this tree"
        return result
    mutated, count = mutation.apply(text, contract=contract)
    if not count:
        result.reason = "pattern did not apply"
        return result
    if time_budget and (time.monotonic() - started) > time_budget:
        result.status = "UNEVALUATED"
        result.reason = "time budget exhausted before this mutant ran"
        return result

    began = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="bugfactory-") as tmp:
        work = Path(tmp) / "tree"
        if root.is_dir():
            shutil.copytree(root, work)
            target_file = work / path.relative_to(root)
        else:
            work.mkdir(parents=True)
            target_file = work / path.name
            shutil.copy2(path, target_file)
        target_file.write_text(mutated, encoding="utf-8")
        try:
            target, after, violations, truncated = _certify_tree(
                str(work), contract, depth, max_sequences)
        except Exception as exc:  # a mutant that cannot be modelled is not a catch
            result.status = "UNEVALUATED"
            result.reason = f"the mutant could not be modelled: {exc}"
            result.seconds = time.monotonic() - began
            return result
    result.seconds = time.monotonic() - began
    if emit_dir:
        # The header carries the status, so a generated file never claims more
        # than the run established: CAUGHT is a proven break, MISSED is the
        # catalogue's claim that no invariant fired.
        out = Path(emit_dir) / f"{path.stem}__{mutation.key}.sol"
        out.parent.mkdir(parents=True, exist_ok=True)
        proof = (f"engine: CAUGHT by {result.violations[0]}" if result.status == "CAUGHT"
                 else f"engine: {result.status}")
        out.write_text(
            f"// GENERATED by blackheart bugfactory: {mutation.key} -- {mutation.title}\n"
            f"// {proof}. This contract is deliberately vulnerable. Do not deploy it.\n"
            + mutated, encoding="utf-8")
        result.emitted = str(out)
    result.model_changed = _model_signature(target, after) != baseline
    result.violations = violations

    if violations:
        result.status = "CAUGHT"
        result.reason = ("caught by " + violations[0]) if any(
            mutation.caught_by(v) for v in violations) else (
            "caught by a different family: " + violations[0])
        return result
    if truncated:
        result.status = "UNEVALUATED"
        result.reason = f"truncated at this bound: {truncated}"
        return result
    new_unmodelled = tuple(n for n in _unmodelled_ops(target)
                           if n not in baseline_unmodelled)
    if new_unmodelled:
        result.status = "MISSED_UNMODELLED"
        result.reason = ("the mutated code is not modelled: "
                         + ", ".join(new_unmodelled))
        return result
    if not result.model_changed:
        result.status = "MISSED_UNMODELLED"
        result.reason = "the derived model is identical: the statement is not modelled"
        return result
    result.status = "MISSED"
    if not mutation.expects:
        result.reason = "no invariant expresses this class"
    else:
        result.reason = "model changed, no invariant fired"
    return result


@dataclass
class SweepReport:
    target: str
    results: list[BugFactoryReport] = field(default_factory=list)
    skipped: tuple[str, ...] = ()

    @property
    def caught(self) -> int:
        return sum(r.caught for r in self.results)

    @property
    def evaluated(self) -> int:
        return sum(r.evaluated for r in self.results)

    @property
    def survivors(self) -> list[tuple[str, str]]:
        return [(r.target, m.key) for r in self.results for m in r.survivors]

    def verdict(self) -> str:
        if not self.results or all(r.verdict() == "BLOCKED" for r in self.results):
            return "BLOCKED"
        if any(r.verdict() == "INCOMPLETE" for r in self.results):
            return "INCOMPLETE"
        if self.survivors:
            return "SURVIVORS"
        if not self.evaluated:
            return "NO_MUTANTS"
        return "ALL_CAUGHT"

    def to_dict(self) -> dict:
        return {"target": self.target, "verdict": self.verdict(),
                "caught": self.caught, "evaluated": self.evaluated,
                "survivors": [f"{t}:{k}" for t, k in self.survivors],
                "skipped": list(self.skipped),
                "contracts": [r.to_dict() for r in self.results]}

    def render(self) -> str:
        lines = [f"bug factory sweep: {self.target}", ""]
        for report in self.results:
            name = report.contract or Path(report.target).name or report.target
            lines.append(f"  {report.verdict():<12} {name:<24} "
                         f"{report.caught}/{report.evaluated} caught")
            for mutant in report.survivors:
                lines.append(f"      survivor: {mutant.key} -- {mutant.reason}")
        if self.skipped:
            lines.append("")
            lines.append("skipped (not a concrete contract): " + ", ".join(self.skipped))
        lines.append("")
        rate = (self.caught / self.evaluated) if self.evaluated else None
        lines.append(f"caught {self.caught}/{self.evaluated}"
                     + (f" ({rate:.0%})" if rate is not None else ""))
        lines.append(self.verdict())
        return "\n".join(lines)


_CONCRETE = re.compile(r"^[ \t]*(?:contract)\s+([A-Za-z_]\w*)", re.MULTILINE)


def discover_contracts(source: str) -> list[str]:
    """Every concrete contract the tree declares, in a stable order.

    Interfaces, libraries and abstract contracts are skipped: they are not
    deployable, so a mutant of one is not a bug in a contract.
    """
    root = Path(source)
    files = sorted(root.rglob("*.sol")) if root.is_dir() else [root]
    names: list[str] = []
    for path in files:
        text = path.read_text(encoding="utf-8", errors="replace")
        for match in _CONCRETE.finditer(text):
            name = match.group(1)
            head = text[max(0, match.start() - 40):match.start()]
            if "abstract" in head.split("\n")[-1]:
                continue
            if name not in names:
                names.append(name)
    return names


def run_sweep(source: str, depth: int = 2, max_sequences: int = 20_000,
              time_budget: float = 0.0, only: Iterable[str] = (),
              emit_dir: str = "") -> SweepReport:
    """Run the factory on every concrete contract in ``source``."""
    sweep = SweepReport(target=str(source))
    contracts = discover_contracts(source)
    if not contracts:
        sweep.skipped = ("no concrete contract",)
        return sweep
    started = time.monotonic()
    for index, contract in enumerate(contracts):
        if time_budget and (time.monotonic() - started) > time_budget:
            sweep.skipped = tuple(contracts[index:])
            break
        sweep.results.append(run_bug_factory(
            source, contract=contract, depth=depth, max_sequences=max_sequences,
            only=only, emit_dir=emit_dir))
    return sweep
