"""Run the benchmark and render the scorecard.

One case is one ordinary source-pipeline run: the same entry point the CLI uses,
the same budgets, no benchmark-only switches. The only thing this module adds is
the classification in :func:`blackheart.benchmark.corpus.classify` and the
arithmetic of counting.
"""

from __future__ import annotations

import json
import pickle
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Iterable, Optional, TextIO

from ..pipeline import PipelineConfig, run_source_pipeline
from .corpus import Case, CaseResult, Outcome, Scorecard, case_invariants, classify
from .fetch import fetch_case


def _missing_expected_function(source: Path | str, case: Case) -> str:
    """Why the pinned source cannot test this case, or ``""``.

    A case names the function the incident was about. If the pin does not define
    it, the run cannot be a recall miss: the vulnerable code is not there. This
    is reported, not silently counted as a failure.
    """
    from ..control import load_source_tree
    from ..ingest.solidity import scan_source

    try:
        files = load_source_tree(str(source))
    except Exception:
        return ""  # a read failure is the pipeline's error to report
    names: set[str] = set()
    for path, text in files.items():
        for contract in scan_source(text, path):
            if contract.name == case.contract:
                names.update(f.name for f in contract.functions)
    if names and case.expect_function not in names:
        return (f"the pinned source has no {case.expect_function}() in "
                f"{case.contract}; the function the incident was about is absent")
    return ""


def apply_control_patch(source: Path, dest: Path, patches: Iterable[dict]) -> list[str]:
    """Copy ``source`` to ``dest`` and apply the declared patched-twin edits.

    A patch that does not find its anchor is an error, never a silent no-op: an
    unpatched control would "stay clean" by being the vulnerable code again.
    """
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(source, dest)
    applied: list[str] = []
    for patch in patches:
        rel = str(patch.get("file", ""))
        find = str(patch.get("find", ""))
        replace = str(patch.get("replace", ""))
        target = dest / rel
        text = target.read_text(encoding="utf-8")
        if find not in text:
            raise ValueError(f"control patch anchor not found in {rel}")
        target.write_text(text.replace(find, replace, 1), encoding="utf-8")
        applied.append(rel)
    return applied


def _checkout_root(source: Path, subdir: str) -> Path:
    """Walk back from the scanned subdirectory to the checkout the patch is relative to."""
    root = source
    for _ in Path(subdir).parts if subdir else ():
        root = root.parent
    return root


def _run_control(case: Case, source: Path, scratch: Path) -> tuple[str, Optional[bool], Optional[bool], str]:
    """Replay the witness against the patched twin and report what it did.

    The control is the same discriminating check the pipeline already runs: the
    selected witness is executed on a fresh model of the patched source. A full
    second search on the patched tree answers a broader question (and an
    unrelated unmodelled function there would report INCOMPLETE, not a clean
    fix); the witness replay answers the one the benchmark asks: does this fix
    stop *this* attack?
    """
    checkout = _checkout_root(source, case.subdir)
    control_root = scratch / "control_source"
    try:
        apply_control_patch(checkout, control_root, case.control_patch)
    except Exception as exc:
        return "ERROR", None, None, f"control patch failed: {type(exc).__name__}: {exc}"
    control_src = control_root / case.subdir if case.subdir else control_root
    config = PipelineConfig(
        source_path=str(source),
        contract_name=case.contract,
        protocol=case.protocol,
        max_depth=case.max_depth,
        certify_max_sequences=case.budget,
        time_budget=_time_budget_for(case),
        seed=dict(case.setup),
        extra_invariants=case_invariants(case),
        control_source=str(control_src),
        control_contract=case.contract,
        # A benchmark case is a local source tree measured offline: no live
        # endpoint is contacted, so the scope gate is satisfied by declaration
        # rather than left unestablished. Leaving it unset capped every hit at
        # REPRODUCED and made the strongest verdict untestable.
        in_scope=True,
        scope_reference=f"benchmark:{case.id}:local-source",
        authorization_gate_passed=True,
        write_finding=False,
        write_report=False,
        findings_root=str(scratch / "control_findings"),
        evidence_root=str(scratch / "control_evidence"),
        reports_root=str(scratch / "control_reports"),
    )
    try:
        result = run_source_pipeline(config)
    except Exception as exc:
        return "ERROR", None, None, f"control run failed: {type(exc).__name__}: {exc}"
    checks = (getattr(result, "verification", None) or {}).get("checks", {}) or {}
    control = checks.get("control_integrity") or {}
    passed = control.get("passed")
    if passed is True:
        return "NO_VIOLATION", False, True, str(
            control.get("detail") or "the patched control holds the invariant")
    if passed is False:
        return "REPRODUCED", True, False, str(
            control.get("detail") or "the patched control also violates")
    detail = str(control.get("detail") or
                 "the control could not be established for this witness")
    return "INCOMPLETE", None, None, detail


#: Every case gets a wall clock, even when the manifest declares none. Measured
#: on the execution machine (2027-01-01): `dvdf-unstoppable` declares a
#: 3,000,000-sequence budget and no time budget, and ran 42 minutes with no
#: verdict before it was stopped by hand -- one unbounded case holds the whole
#: fifteen-case scorecard hostage. The bound is generous enough for a legitimate
#: deep search and it is *reported* when it fires (`BUDGET_EXHAUSTED` with the
#: time reason), so a cut case is a named wall, never a silent miss.
DEFAULT_CASE_TIME_BUDGET = 1800.0


def _time_budget_for(case: Case) -> float:
    """The case's own wall clock, or the corpus default when it declares none."""
    return float(case.time_budget or DEFAULT_CASE_TIME_BUDGET)


def run_case(case: Case, root: str | Path, *, workdir: Optional[Path] = None) -> CaseResult:
    """Run one case through the source pipeline and classify the verdict."""
    started = time.time()
    try:
        source = fetch_case(case, root)
    except Exception as exc:  # a missing checkout is an error, not a clean run
        return CaseResult(case, Outcome.ERROR, reason=f"{type(exc).__name__}: {exc}")

    if case.expect_function:
        invalid = _missing_expected_function(source, case)
        if invalid:
            return CaseResult(case, Outcome.INVALID_SOURCE, reason=invalid)

    scratch = Path(workdir or (Path(root) / "runs" / case.id))
    config = PipelineConfig(
        source_path=str(source),
        contract_name=case.contract,
        protocol=case.protocol,
        max_depth=case.max_depth,
        certify_max_sequences=case.budget,
        time_budget=_time_budget_for(case),
        seed=dict(case.setup),
        extra_invariants=case_invariants(case),
        in_scope=True,
        scope_reference=f"benchmark:{case.id}:local-source",
        authorization_gate_passed=True,
        # A benchmark never writes into the findings repository: the run is a
        # measurement, and a scorecard row is not a submission.
        write_finding=False,
        write_report=False,
        findings_root=str(scratch / "findings"),
        evidence_root=str(scratch / "evidence"),
        reports_root=str(scratch / "reports"),
    )
    try:
        result = run_source_pipeline(config)
    except Exception as exc:
        return CaseResult(case, Outcome.ERROR, reason=f"{type(exc).__name__}: {exc}")

    outcome, reason = classify(result, case)
    control_status = ""
    control_reproduced: Optional[bool] = None
    control_clean: Optional[bool] = None
    if case.control_patch:
        control_status, control_reproduced, control_clean, control_reason = _run_control(
            case, Path(source), scratch)
        if outcome is Outcome.HIT and control_reproduced:
            outcome = Outcome.HIT_ELSEWHERE
            reason = ("the patched control also reproduces the violation, so this "
                      "is not a hit: " + control_reason)
    certificate = getattr(result, "certificate", None) or {}
    return CaseResult(
        case=case,
        outcome=outcome,
        status=str(getattr(result, "status", "") or ""),
        invariant_id=str(getattr(result, "invariant_id", "") or ""),
        steps=_steps(result),
        seconds=time.time() - started,
        reason=reason,
        complete_to_depth=int(certificate.get("complete_to_depth", 0) or 0),
        sequences_tested=int(certificate.get("sequences_tested", 0) or 0),
        truncated_reason=str(certificate.get("truncated_reason", "") or ""),
        model_complete=bool((getattr(result, "model_coverage", None) or {}).get("complete", True)),
        control_status=control_status,
        control_reproduced=control_reproduced,
        control_clean=control_clean,
    )


def _steps(result: object) -> int:
    """The witness length, from whichever shape the certifier emitted."""
    certificate = getattr(result, "certificate", None) or {}
    for key in ("steps", "length", "witness_steps", "minimal_steps"):
        value = certificate.get(key)
        if isinstance(value, int):
            return value
    for key in ("minimal_sequence", "sequence", "path"):
        value = certificate.get(key)
        if isinstance(value, list):
            return len(value)
    witness = certificate.get("witness")
    if isinstance(witness, dict):
        for key in ("steps", "sequence", "path"):
            value = witness.get(key)
            if isinstance(value, list):
                return len(value)
    return 0


#: One case, run in its own process. It writes the result atomically only when
#: it reached one, so a process the host killed leaves no half-written file for
#: the parent to mistake for a verdict.
_WORKER = (
    "import os, pickle, sys\n"
    "from blackheart.benchmark.run import run_case\n"
    "task, out = sys.argv[1], sys.argv[2]\n"
    "with open(task, 'rb') as fh:\n"
    "    case, root, workdir = pickle.load(fh)\n"
    "result = run_case(case, root, workdir=workdir)\n"
    "with open(out + '.tmp', 'wb') as fh:\n"
    "    pickle.dump(result, fh)\n"
    "os.replace(out + '.tmp', out)\n"
)


def _host_killed(case: Case, signal_number: int, stderr: str) -> CaseResult:
    tail = " / ".join(line for line in stderr.strip().splitlines()[-2:] if line)
    return CaseResult(
        case, Outcome.HOST_KILLED,
        reason=(f"the host killed this case with signal {signal_number} before it "
                f"reached a verdict; not a miss, not a clean result"
                + (f" ({tail})" if tail else "")))


def _isolated_run(case: Case, root: str | Path, workdir: Optional[Path], *,
                  program: str = _WORKER) -> CaseResult:
    """Run one case in a child process, so its death cannot take the run with it.

    Measured on the execution machine (2027-01-01): the Cream case reached
    7.8 GB of a 7.9 GB host and was OOM-killed, and the *whole* scorecard died
    with it -- one unbounded case produced no verdict for any of the fifteen.
    A child that is killed is now a `HOST_KILLED` row with the signal named, so
    the other cases still report and the wall is evidence rather than silence.
    """
    with tempfile.TemporaryDirectory(prefix="blackheart-bench-") as tmp:
        task = Path(tmp) / "case.pkl"
        out = Path(tmp) / "result.pkl"
        with task.open("wb") as fh:
            pickle.dump((case, str(root), str(workdir) if workdir else None), fh)
        try:
            proc = subprocess.run(
                [sys.executable, "-c", program, str(task), str(out)],
                capture_output=True, text=True)
        except OSError as exc:  # no interpreter to spawn: report, never guess
            return CaseResult(case, Outcome.ERROR,
                              reason=f"could not start a worker: {type(exc).__name__}: {exc}")
        if out.exists():
            with out.open("rb") as fh:
                return pickle.load(fh)
        if proc.returncode < 0:
            return _host_killed(case, -proc.returncode, proc.stderr)
        tail = " / ".join(line for line in proc.stderr.strip().splitlines()[-2:] if line)
        return CaseResult(
            case, Outcome.ERROR,
            reason=(f"the worker exited {proc.returncode} without a verdict"
                    + (f": {tail}" if tail else "")))


def run_all(cases: Iterable[Case], root: str | Path,
            workdir: Optional[Path] = None, *, progress: bool = False,
            stream: Optional[TextIO] = None, isolate: bool = True) -> Scorecard:
    """Run every case, optionally narrating each one as it starts and ends.

    The start line is load-bearing: a case is modelled and searched on real
    third-party source and the process can be killed by the host (the Compound
    case reached 7.8 GB of a 7.9 GB machine and was OOM-killed), and a run that
    only reports a case *after* it finishes leaves a kill with no evidence of
    what it was doing. ``stream`` lets a machine-readable run narrate itself on
    stderr while stdout stays pure JSON.
    """
    out = stream if stream is not None else sys.stdout
    scorecard = Scorecard()
    for case in cases:
        if progress:
            print(f"{case.id:<28} running", file=out, flush=True)
        case_workdir = (workdir / case.id) if workdir else None
        if isolate:
            result = _isolated_run(case, root, case_workdir)
        else:
            result = run_case(case, root, workdir=case_workdir)
        scorecard.results.append(result)
        if progress:
            print(f"{case.id:<28} {result.outcome.value:<18} {result.reason[:70]}",
                  file=out, flush=True)
    return scorecard


def render_markdown(scorecard: Scorecard, *, title: str = "Historical recall") -> str:
    rows = []
    for r in scorecard.results:
        inv = r.invariant_id or "-"
        reason = r.reason.replace("|", "/")[:120]
        rows.append(
            f"| `{r.case.id}` | {r.case.klass} | {r.case.kind} | **{r.outcome.value}** | "
            f"`{inv}` | {r.steps} | {r.seconds:.0f}s | {reason} |")
    by_outcome = ", ".join(f"{o.value} {scorecard.count(o)}" for o in Outcome
                           if scorecard.count(o))
    by_class = "; ".join(f"{k} {v['hits']}/{v['cases']}"
                         for k, v in sorted(scorecard.by_class().items()))
    by_kind = "; ".join(f"{k} {v['hits']}/{v['vulnerable']}"
                        for k, v in sorted(scorecard.by_kind().items()))
    invalid = (f" ({scorecard.invalid} invalid source pin(s) excluded)"
               if scorecard.invalid else "")
    return "\n".join([
        f"# {title} — {date.today().isoformat()}",
        "",
        f"**{scorecard.hits} of {scorecard.vulnerable_total} vulnerable cases "
        f"reproduced ({scorecard.recall:.0%}); {scorecard.controls_clean} of "
        f"{scorecard.control_total} controls clean; {scorecard.false_positives} "
        f"false positive(s)** ({by_outcome or 'no cases'}).{invalid}",
        "",
        f"By class: {by_class or '-'}.",
        f"By kind: {by_kind or '-'} (a bug found in a training target is not "
        "evidence of generalisation).",
        "",
        "| case | class | kind | outcome | invariant | steps | time | reason |",
        "|---|---|---|---|---|---|---|---|",
        *rows,
        "",
        "A case counts as reproduced only when the violated invariant names the "
        "contract the incident was about. A search that stopped at its budget is "
        "`BUDGET_EXHAUSTED`, never `NO_VIOLATION`. A patched twin that stayed "
        "clean is `CONTROL_CLEAN` -- the control working is not a reproduction -- "
        "and a patched twin that reported a violation is `FALSE_POSITIVE`.",
        "",
    ])


def evidence_payload(scorecard: Scorecard) -> dict:
    """The committed evidence behind a recall claim: one row per case, no timings.

    A scorecard is run output and stays out of version control. The claim it
    supports is not: the one-line answer in ``blackheart capability`` is only
    honest if a reader can check it against rows that are in the repository, so
    this compact form is written beside the scorecard and tracked.
    """
    return {
        "generated": date.today().isoformat(),
        "cases": [
            {
                "id": r.case.id,
                "kind": r.case.kind,
                "expect_safe": r.case.expect_safe,
                "outcome": r.outcome.value,
                "invariant_id": r.invariant_id,
                "model_complete": r.model_complete,
                "reason": r.reason,
            }
            for r in scorecard.results
        ],
    }


def write_scorecard(scorecard: Scorecard, *, json_path: str | Path,
                    md_path: Optional[str | Path] = None,
                    title: str = "Historical recall",
                    evidence_path: Optional[str | Path] = None) -> dict:
    payload = scorecard.to_dict()
    payload["generated"] = date.today().isoformat()
    Path(json_path).parent.mkdir(parents=True, exist_ok=True)
    Path(json_path).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    if evidence_path:
        Path(evidence_path).parent.mkdir(parents=True, exist_ok=True)
        Path(evidence_path).write_text(
            json.dumps(evidence_payload(scorecard), indent=2), encoding="utf-8")
    if md_path:
        Path(md_path).write_text(render_markdown(scorecard, title=title), encoding="utf-8")
    return payload


@dataclass
class Regression:
    """A case whose witness disappeared between two scorecards."""

    case_id: str
    before: str
    after: str
    reason: str

    def to_dict(self) -> dict[str, str]:
        return {"id": self.case_id, "before": self.before, "after": self.after,
                "reason": self.reason}


def compare_scorecards(baseline: dict, current: "Scorecard") -> list[Regression]:
    """Cases that used to report a witness and no longer do.

    Only a lost witness is a regression. A case that was already a miss and is
    still a miss is not; a new case with no baseline is not; and a case that
    improves from a miss to a hit is not. The comparison is deliberately
    one-directional so a regression gate cannot be satisfied by deleting a case.
    """
    before = {row.get("id"): row.get("outcome")
              for row in (baseline.get("results") or baseline.get("cases") or [])}
    regressions: list[Regression] = []
    for row in current.results:
        old = before.get(row.case.id)
        if old is None:
            continue
        now = row.outcome.value
        if old == "HIT" and now != "HIT":
            reason = "the expected-contract witness is no longer reported"
        elif old == "HIT_ELSEWHERE" and now not in ("HIT", "HIT_ELSEWHERE"):
            reason = "the elsewhere witness is gone"
        else:
            continue
        regressions.append(Regression(row.case.id, old, now, reason))
    return regressions
