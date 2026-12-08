"""Run the benchmark and render the scorecard.

One case is one ordinary source-pipeline run: the same entry point the CLI uses,
the same budgets, no benchmark-only switches. The only thing this module adds is
the classification in :func:`blackheart.benchmark.corpus.classify` and the
arithmetic of counting.
"""

from __future__ import annotations

import json
import time
from datetime import date
from pathlib import Path
from typing import Iterable, Optional

from ..pipeline import PipelineConfig, run_source_pipeline
from .corpus import Case, CaseResult, Outcome, Scorecard, classify
from .fetch import fetch_case


def run_case(case: Case, root: str | Path, *, workdir: Optional[Path] = None) -> CaseResult:
    """Run one case through the source pipeline and classify the verdict."""
    started = time.time()
    try:
        source = fetch_case(case, root)
    except Exception as exc:  # a missing checkout is an error, not a clean run
        return CaseResult(case, Outcome.ERROR, reason=f"{type(exc).__name__}: {exc}")

    scratch = Path(workdir or (Path(root) / "runs" / case.id))
    config = PipelineConfig(
        source_path=str(source),
        contract_name=case.contract,
        protocol=case.protocol,
        max_depth=case.max_depth,
        certify_max_sequences=case.budget,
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


def run_all(cases: Iterable[Case], root: str | Path,
            workdir: Optional[Path] = None, *, progress: bool = False) -> Scorecard:
    scorecard = Scorecard()
    for case in cases:
        result = run_case(case, root, workdir=(workdir / case.id) if workdir else None)
        scorecard.results.append(result)
        if progress:
            print(f"{case.id:<28} {result.outcome.value:<18} {result.reason[:70]}")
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
    return "\n".join([
        f"# {title} — {date.today().isoformat()}",
        "",
        f"**{scorecard.hits} of {scorecard.total()} cases reproduced** "
        f"({by_outcome or 'no cases'}).",
        "",
        f"By class: {by_class or '-'}.",
        "",
        "| case | class | kind | outcome | invariant | steps | time | reason |",
        "|---|---|---|---|---|---|---|---|",
        *rows,
        "",
        "A case counts as reproduced only when the violated invariant names the "
        "contract the incident was about. A search that stopped at its budget is "
        "`BUDGET_EXHAUSTED`, never `NO_VIOLATION`.",
        "",
    ])


def write_scorecard(scorecard: Scorecard, *, json_path: str | Path,
                    md_path: Optional[str | Path] = None,
                    title: str = "Historical recall") -> dict:
    payload = scorecard.to_dict()
    payload["generated"] = date.today().isoformat()
    Path(json_path).parent.mkdir(parents=True, exist_ok=True)
    Path(json_path).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    if md_path:
        Path(md_path).write_text(render_markdown(scorecard, title=title), encoding="utf-8")
    return payload
