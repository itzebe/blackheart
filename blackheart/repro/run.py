"""Run a reproduction spec on a fork and its patched control.

The status is honest. ``REPRODUCED`` requires the vulnerable test to pass *and*
the control to be rejected; a missing RPC is ``UNAVAILABLE``, a refused gate or
absent forge is ``BLOCKED``, and a build/output problem is ``INCOMPLETE``. None
of those is ever a pass, and a pass is a reproduction, not a priced finding.
"""

from __future__ import annotations

import shutil
import statistics
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

from ..symbolic.poc_runner import PocRunOutcome, Runner, run_poc_text
from ..toolchain.enforce import CompatibilityRecord
from .render import render_case
from .spec import ReproCase

STATUSES = (
    "REPRODUCED",
    "NOT_REPRODUCED",
    "CONTROL_ALSO_VULNERABLE",
    "BLOCKED",
    "UNAVAILABLE",
    "INCOMPLETE",
)


@dataclass
class ReproOutcome:
    case_id: str
    status: str
    seconds: float = 0.0
    forked: bool = False
    reason: str = ""
    vulnerable: Optional[PocRunOutcome] = None
    control: Optional[PocRunOutcome] = None

    @property
    def reproduced(self) -> bool:
        return self.status == "REPRODUCED"

    def to_dict(self) -> dict:
        return {
            "case_id": self.case_id,
            "status": self.status,
            "seconds": round(self.seconds, 3),
            "forked": self.forked,
            "reason": self.reason,
            "vulnerable": self.vulnerable.as_dict() if self.vulnerable else None,
            "control": self.control.as_dict() if self.control else None,
        }


def run_case(
    case: ReproCase,
    *,
    compatibility: Optional[CompatibilityRecord],
    repository: str = "blackheart",
    commit: str = "",
    rpc_url: str = "",
    block: Optional[int] = None,
    runner: Optional[Runner] = None,
    require_fork: bool = True,
    timeout: int = 600,
    keep_dir: Optional[str] = None,
) -> ReproOutcome:
    """Render, run, and control-check one case. Never upgrades a result."""
    if require_fork and not str(rpc_url or "").strip():
        return ReproOutcome(case.case_id, "UNAVAILABLE", 0.0, False,
                            "no RPC: a fork reproduction needs a reachable endpoint")
    source_path = Path(case.source)
    try:
        source_text = source_path.read_text(encoding="utf-8")
    except OSError as exc:
        return ReproOutcome(case.case_id, "INCOMPLETE", 0.0, False,
                            f"cannot read source {source_path}: {exc}")

    solidity = render_case(case)
    sources = {source_path.name: source_text}
    project = Path(keep_dir) if keep_dir else Path(tempfile.mkdtemp(prefix="blackheart-repro-"))
    started = time.monotonic()
    try:
        common = dict(
            compatibility=compatibility,
            target_component="historical-corpus",
            repository=repository,
            commit=commit,
            sources=sources,
            fork_url=rpc_url,
            fork_block=block,
            runner=runner,
            timeout=timeout,
            keep_dir=str(project),
        )
        vulnerable = run_poc_text(
            solidity, test_name=f"test_{case.test_id}_vulnerable", **common
        )
        control = run_poc_text(
            solidity, test_name=f"test_{case.test_id}_control", **common
        )
    finally:
        if keep_dir is None:
            shutil.rmtree(project, ignore_errors=True)
    seconds = time.monotonic() - started
    forked = bool(str(rpc_url or "").strip())

    for outcome in (vulnerable, control):
        if outcome.status in ("BLOCKED", "INCOMPLETE"):
            return ReproOutcome(case.case_id, outcome.status, seconds, forked,
                                outcome.detail, vulnerable, control)
    if vulnerable.status != "PASS":
        return ReproOutcome(case.case_id, "NOT_REPRODUCED", seconds, forked,
                            vulnerable.detail, vulnerable, control)
    if control.status != "PASS":
        return ReproOutcome(case.case_id, "CONTROL_ALSO_VULNERABLE", seconds, forked,
                            control.detail, vulnerable, control)
    return ReproOutcome(case.case_id, "REPRODUCED", seconds, forked,
                        "the witness held on the target and the patched control rejected it",
                        vulnerable, control)


@dataclass
class ReproMeasurement:
    outcomes: list[ReproOutcome] = field(default_factory=list)

    @property
    def total(self) -> int:
        return len(self.outcomes)

    @property
    def reproduced(self) -> int:
        return sum(1 for outcome in self.outcomes if outcome.reproduced)

    @property
    def percent_reproduced(self) -> float:
        if not self.total:
            return 0.0
        return self.reproduced / self.total * 100.0

    @property
    def median_seconds(self) -> float:
        if not self.outcomes:
            return 0.0
        return statistics.median(outcome.seconds for outcome in self.outcomes)

    def to_dict(self) -> dict:
        return {
            "total": self.total,
            "reproduced": self.reproduced,
            "percent_reproduced": round(self.percent_reproduced, 1),
            "median_seconds": round(self.median_seconds, 3),
            "cases": [outcome.to_dict() for outcome in self.outcomes],
            "note": "a reproduction is a passing fork test, not a priced finding",
        }

    def render_markdown(self) -> str:
        lines = [
            "# Fork reproduction measurement",
            "",
            f"- cases: {self.total}",
            f"- reproduced: {self.reproduced} ({self.percent_reproduced:.1f}%)",
            f"- median time-to-PoC: {self.median_seconds:.2f}s",
            "",
            "| case | status | seconds | forked |",
            "|---|---|---|---|",
        ]
        for outcome in self.outcomes:
            lines.append(
                f"| {outcome.case_id} | {outcome.status} | {outcome.seconds:.2f} | "
                f"{'yes' if outcome.forked else 'no'} |"
            )
        lines += ["", "A reproduction is a passing fork test, not a priced finding."]
        return "\n".join(lines) + "\n"


def measure(cases: Iterable[ReproCase], **kwargs) -> ReproMeasurement:
    """Run every case and aggregate the measurement."""
    return ReproMeasurement([run_case(case, **kwargs) for case in cases])
