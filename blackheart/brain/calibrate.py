"""Measure the priors instead of declaring them.

A prior that nobody measured is an opinion with a decimal point. This module runs
every option over the repository's **own** registered vulnerable/guarded pairs --
the same corpus the differential and the metamorphic sweep use -- and computes,
per option, the hit rate on the vulnerable models and the false-positive rate on
their twins. The shipped prior is the difference, floored and capped, so an engine
that flags everything scores zero rather than one.

What this measures, and what it does not: it is a calibration of the *chooser*
over the repository's own models. It is not a claim about real targets, and the
provenance records the corpus, the size, the bounds and the date so a reader can
tell the two apart.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any, Optional

from .belief import Belief
from .options import OPTIONS, Context, Option
from .priors import render

#: The floor and ceiling a measured prior is clamped to: no engine is hopeless,
#: and none is certain.
FLOOR = 0.05
CEILING = 0.95


@dataclass(frozen=True)
class OptionMeasurement:
    option: str
    vulnerable_runs: int = 0
    vulnerable_hits: int = 0
    guarded_runs: int = 0
    guarded_flags: int = 0
    refused: int = 0
    scanned: int = 0
    errors: int = 0
    seconds: float = 0.0
    #: ``None`` when the corpus offered no target this option could act on. A
    #: floor prior from zero evidence is the guess this module exists to replace.
    prior: Optional[float] = None
    notes: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "option": self.option,
            "vulnerable": {"runs": self.vulnerable_runs, "hits": self.vulnerable_hits},
            "guarded": {"runs": self.guarded_runs, "flags": self.guarded_flags},
            "refused": self.refused, "scanned": self.scanned,
            "errors": self.errors, "seconds": round(self.seconds, 2),
            "prior": None if self.prior is None else round(self.prior, 3),
            "notes": list(self.notes),
        }


@dataclass
class CalibrationReport:
    pairs: int
    depth: int
    max_sequences: int
    attempts_cap: int
    measurements: list[OptionMeasurement] = field(default_factory=list)
    corpus: str = "invariants.registry differential pairs (vulnerable + guarded)"
    written: str = ""

    @property
    def measured(self) -> dict[str, float]:
        return {m.option: round(m.prior, 3) for m in self.measurements
                if m.prior is not None}

    @property
    def unmeasured(self) -> dict[str, str]:
        return {m.option: "no target in the corpus this option could act on"
                for m in self.measurements if m.prior is None}

    def provenance(self) -> dict[str, Any]:
        return {"corpus": self.corpus, "pairs": self.pairs, "depth": self.depth,
                "max_sequences": self.max_sequences,
                "attempts_cap": self.attempts_cap, "date": date.today().isoformat(),
                "note": ("a calibration of the chooser over the repository's own "
                         "models -- not a measurement of real targets")}

    def to_dict(self) -> dict:
        return {"pairs": self.pairs, "depth": self.depth,
                "max_sequences": self.max_sequences,
                "attempts_cap": self.attempts_cap,
                "measurements": [m.to_dict() for m in self.measurements],
                "measured": self.measured, "provenance": self.provenance(),
                "written": self.written}

    def render(self) -> str:
        lines = [f"brain calibrate: {self.pairs} pair(s), depth {self.depth}, "
                 f"bound {self.max_sequences}",
                 f"  corpus: {self.corpus}",
                 f"  {'option':<12} {'prior':>6} {'vuln hits':>10} "
                 f"{'guarded flags':>14} {'refused':>8} {'errors':>7} {'s':>7}"]
        for m in self.measurements:
            prior_text = "     -" if m.prior is None else f"{m.prior:>6.2f}"
            lines.append(
                f"  {m.option:<12} {prior_text} "
                f"{m.vulnerable_hits}/{m.vulnerable_runs:<8} "
                f"{m.guarded_flags}/{m.guarded_runs:<12} "
                f"{m.refused:>8} {m.errors:>7} {m.seconds:>7.1f}")
        notes = [n for m in self.measurements for n in m.notes]
        for note in notes[:6]:
            lines.append(f"  note: {note}")
        for option, reason in self.unmeasured.items():
            lines.append(f"  unmeasured: {option} -- {reason} (its declared prior "
                         "stands, and `prior_source` says so)")
        lines.append("  a prior is a ranking weight, never a verdict; the corpus is "
                     "the repository's own models")
        if self.written:
            lines.append(f"  wrote {self.written}")
        return "\n".join(lines)


def _option_run(option: Option, target: Any, belief: Belief, *,
                depth: int, max_sequences: int,
                attempts_cap: int) -> tuple[Optional[Any], str]:
    ctx = Context(target=target, belief=belief, depth=depth,
                  max_sequences=max_sequences, attempts_cap=attempts_cap)
    try:
        return option.run(ctx), ""
    except Exception as exc:  # noqa: BLE001 -- an engine that raises is data, not a stop
        return None, f"{option.key}: {type(exc).__name__}: {exc}"


def calibrate(*, pairs: int = 8, depth: int = 2, max_sequences: int = 20_000,
              attempts_cap: int = 5_000,
              option_keys: Optional[tuple[str, ...]] = None,
              write: bool = False) -> CalibrationReport:
    """Run every option over ``pairs`` registered pairs and measure its prior.

    The runs happen under the repository's own self-test authority: the corpus is
    the repository's own models, so it is the same record the fixture commands
    use -- never a grant for a third-party target.
    """
    from ..invariants.registry import differential_pairs, make_target
    from ..toolchain.enforce import self_test_authority

    chosen = [o for o in OPTIONS if not option_keys or o.key in option_keys]
    # Spread the sample across the corpus instead of taking the first family: the
    # registry is ordered by module, so a prefix would measure one kind of target.
    available = differential_pairs()
    stride = max(1, len(available) // max(1, pairs))
    selected = available[::stride]
    report = CalibrationReport(pairs=len(selected), depth=depth,
                               max_sequences=max_sequences,
                               attempts_cap=attempts_cap)
    stats: dict[str, dict[str, Any]] = {
        o.key: {"vh": 0, "vr": 0, "gf": 0, "gr": 0, "refused": 0, "scanned": 0,
                "errors": 0, "seconds": 0.0, "notes": []}
        for o in chosen
    }
    with self_test_authority("brain calibration"):
        for vulnerable_name, guarded_name in selected:
            vulnerable = make_target(vulnerable_name)
            guarded = make_target(guarded_name)
            v_belief = Belief.from_model(vulnerable, language="model")
            g_belief = Belief.from_model(guarded, language="model")
            for option in chosen:
                bucket = stats[option.key]
                # A prior answers "when this engine can act, how often does it
                # find something", so stop scanning an option once it has been run
                # on enough targets it can act on -- but never invent one from none.
                if bucket["vr"] >= pairs:
                    continue
                bucket["scanned"] += 1
                if option.needs(v_belief):
                    bucket["refused"] += 1
                    continue
                started = time.monotonic()
                observation, error = _option_run(
                    option, vulnerable, v_belief, depth=depth,
                    max_sequences=max_sequences, attempts_cap=attempts_cap)
                bucket["seconds"] += time.monotonic() - started
                if error:
                    bucket["errors"] += 1
                    bucket["notes"].append(error[:200])
                    continue
                bucket["vr"] += 1
                bucket["vh"] += int(bool(observation and observation.found))
                if option.needs(g_belief):
                    continue
                started = time.monotonic()
                control, error = _option_run(
                    option, guarded, g_belief, depth=depth,
                    max_sequences=max_sequences, attempts_cap=attempts_cap)
                bucket["seconds"] += time.monotonic() - started
                if error:
                    bucket["errors"] += 1
                    bucket["notes"].append(error[:200])
                    continue
                bucket["gr"] += 1
                bucket["gf"] += int(bool(control and control.found))
    for option in chosen:
        bucket = stats[option.key]
        prior: Optional[float] = None
        if bucket["vr"]:
            hit = (1 + bucket["vh"]) / (2 + bucket["vr"])
            false_positive = (1 + bucket["gf"]) / (2 + bucket["gr"])
            prior = max(FLOOR, min(CEILING, hit - false_positive))
        report.measurements.append(OptionMeasurement(
            option=option.key, vulnerable_runs=bucket["vr"],
            vulnerable_hits=bucket["vh"], guarded_runs=bucket["gr"],
            guarded_flags=bucket["gf"], refused=bucket["refused"],
            scanned=bucket["scanned"], errors=bucket["errors"],
            seconds=bucket["seconds"], prior=prior,
            notes=tuple(bucket["notes"])))
    if write:
        target_path = Path(__file__).with_name("priors_data.py")
        target_path.write_text(
            render(report.measured, report.provenance(), report.unmeasured),
            encoding="utf-8")
        report.written = str(target_path)
    return report


__all__ = ["CalibrationReport", "OptionMeasurement", "calibrate"]
