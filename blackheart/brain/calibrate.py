"""Measure the priors instead of declaring them.

A prior that nobody measured is an opinion with a decimal point. This module runs
every option over vulnerable/guarded pairs and computes, per option, the hit rate
on the vulnerable models and the false-positive rate on their twins. The shipped
prior is the difference, floored and capped, so an engine that flags everything
scores zero rather than one.

There are two legs, because one is not enough:

* the **registry** leg uses ``invariants.registry.differential_pairs()`` -- the
  hand-declared vulnerable/guarded models the differential and the metamorphic
  sweep share. They name their invariants (``no-material-attacker-profit``), so an
  engine that needs a *family* (``bmc``) can never act on one;
* the **source** leg derives a model from a real fixture tree with
  ``ingest.source_model.derive_model_target``, for a **named contract** and its
  guarded twin. Those ids are namespaced (``VulnerableConfig:authorization:...``),
  so the family engines are measurable, and every option runs through the same
  derivation a real target would.

Without the source leg `bmc` had no measurement and every prior was calibrated on
declarative models only. A declared source pair that no longer derives (a moved
fixture, a twin that declares no invariant) is **skipped with its reason**, never
silently counted as a miss.

What this measures, and what it does not: it calibrates the *chooser* on the
repository's own models and fixtures. It is not a claim about real targets, and
the provenance records both corpora, the sizes, the bounds and the date so a
reader can tell the two apart.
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


#: A declared vulnerable/guarded pair in the repository's own fixtures: two
#: contracts in one tree, where the first is the known-unsecured twin. ``family``
#: is what the pair is *about*, and the calibration refuses a pair whose two
#: targets do not both declare it -- a twin that is not the same interface is not
#: a control.
@dataclass(frozen=True)
class SourcePair:
    name: str
    tree: str
    vulnerable: str
    guarded: str
    family: str

    def path(self) -> Path:
        root = Path(__file__).resolve().parents[2]
        return root / "tests" / "fixtures" / self.tree


SOURCE_PAIRS: tuple[SourcePair, ...] = (
    SourcePair("privileged-config", "privileged_config", "VulnerableConfig",
               "GuardedConfig", "authorization"),
    SourcePair("role-vault", "roles", "RoleVault", "RoleVaultGuarded",
               "role-authorization"),
    SourcePair("vulnerable-roles", "role_guard", "VulnerableRoles",
               "GuardedRoles", "role-authorization"),
    SourcePair("identity-registry", "registry", "IdentityRegistry",
               "IdentityRegistryGuarded", "unique-binding"),
)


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
    corpus: str = ("invariants.registry differential pairs (vulnerable + guarded) + "
                   "derived source pairs (vulnerable contract + guarded twin)")
    written: str = ""
    #: Pairs the source leg could not use, each with its reason.
    skipped_pairs: list[str] = field(default_factory=list)
    #: How many source pairs the measurement actually ran.
    source_pairs: int = 0

    @property
    def measured(self) -> dict[str, float]:
        return {m.option: round(m.prior, 3) for m in self.measurements
                if m.prior is not None}

    @property
    def unmeasured(self) -> dict[str, str]:
        return {m.option: "no target in the corpus this option could act on"
                for m in self.measurements if m.prior is None}

    def provenance(self) -> dict[str, Any]:
        return {"corpus": self.corpus, "pairs": self.pairs,
                "source_pairs": self.source_pairs, "depth": self.depth,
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
        lines = [f"brain calibrate: {self.pairs} registry pair(s), "
                 f"{self.source_pairs} source pair(s), depth {self.depth}, "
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
        for skipped in self.skipped_pairs:
            lines.append(f"  skipped pair: {skipped}")
        for option, reason in self.unmeasured.items():
            lines.append(f"  unmeasured: {option} -- {reason} (its declared prior "
                         "stands, and `prior_source` says so)")
        lines.append("  a prior is a ranking weight, never a verdict; the corpus is "
                     "the repository's own models")
        if self.written:
            lines.append(f"  wrote {self.written}")
        return "\n".join(lines)


def _option_run(option: Option, target: Any, belief: Belief, *,
                depth: int, max_sequences: int, attempts_cap: int,
                bmc_seconds: float = 20.0) -> tuple[Optional[Any], str]:
    ctx = Context(target=target, belief=belief, depth=depth,
                  max_sequences=max_sequences, attempts_cap=attempts_cap,
                  bmc_seconds=bmc_seconds)
    try:
        return option.run(ctx), ""
    except Exception as exc:  # noqa: BLE001 -- an engine that raises is data, not a stop
        return None, f"{option.key}: {type(exc).__name__}: {exc}"


def _account(bucket: dict[str, Any], option: Option, target: Any,
             belief: Belief, *, depth: int, max_sequences: int,
             attempts_cap: int, bmc_seconds: float, kind: str,
             pairs: int) -> bool:
    """Run one option on one target and charge the outcome to its bucket.

    ``kind`` is ``"vulnerable"`` or ``"guarded"``: a hit on the first is the
    engine finding a real break, a hit on the second is a false positive, and the
    prior is the difference between the two rates.
    """
    if kind == "vulnerable" and pairs and bucket["vr"] >= pairs:
        return False
    bucket["scanned"] += 1
    if option.needs(belief):
        bucket["refused"] += 1
        return False
    started = time.monotonic()
    observation, error = _option_run(option, target, belief, depth=depth,
                                     max_sequences=max_sequences,
                                     attempts_cap=attempts_cap,
                                     bmc_seconds=bmc_seconds)
    bucket["seconds"] += time.monotonic() - started
    if error:
        bucket["errors"] += 1
        bucket["notes"].append(error[:200])
        return False
    found = int(bool(observation and observation.found))
    if kind == "vulnerable":
        bucket["vr"] += 1
        bucket["vh"] += found
    else:
        bucket["gr"] += 1
        bucket["gf"] += found
    return True


def _source_targets(pair: SourcePair) -> tuple[Any, Belief, Any, Belief] | str:
    """Derive the pair's two targets, or return the reason it cannot be used."""
    from ..ingest.source_model import derive_model_target

    try:
        vulnerable = derive_model_target(str(pair.path()), contract=pair.vulnerable)
        guarded = derive_model_target(str(pair.path()), contract=pair.guarded)
    except Exception as exc:  # noqa: BLE001 - a moved fixture is skipped, not a crash
        return f"{pair.name}: not derivable ({type(exc).__name__}: {exc})"
    v_belief = Belief.from_model(vulnerable.target, language=vulnerable.language)
    g_belief = Belief.from_model(guarded.target, language=guarded.language)
    for label, belief in (("vulnerable", v_belief), ("guarded", g_belief)):
        if pair.family not in belief.families:
            return (f"{pair.name}: the {label} target does not declare "
                    f"{pair.family!r} (families {belief.families}), so it is not "
                    f"a control for that class")
    return vulnerable.target, v_belief, guarded.target, g_belief


def calibrate(*, pairs: int = 8, depth: int = 2, max_sequences: int = 20_000,
              attempts_cap: int = 5_000,
              bmc_seconds: float = 20.0,
              option_keys: Optional[tuple[str, ...]] = None,
              corpus: str = "all", write: bool = False) -> CalibrationReport:
    """Run every option over the registry and source pairs and measure its prior.

    ``corpus`` is ``registry``, ``source`` or ``all`` (default). The runs happen
    under the repository's own self-test authority: the corpus is the repository's
    own models and fixtures, so it is the same record the fixture commands use --
    never a grant for a third-party target.
    """
    from ..invariants.registry import differential_pairs, make_target
    from ..toolchain.enforce import self_test_authority

    if corpus not in ("registry", "source", "all"):
        raise ValueError(f"corpus must be registry, source or all, not {corpus!r}")
    chosen = [o for o in OPTIONS if not option_keys or o.key in option_keys]
    # Spread the sample across the corpus instead of taking the first family: the
    # registry is ordered by module, so a prefix would measure one kind of target.
    selected: list[tuple[str, str]] = []
    if corpus in ("registry", "all"):
        available = differential_pairs()
        stride = max(1, len(available) // max(1, pairs))
        selected = available[::stride]
    source = list(SOURCE_PAIRS) if corpus in ("source", "all") else []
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
                if _account(bucket, option, vulnerable, v_belief, depth=depth,
                            max_sequences=max_sequences,
                            attempts_cap=attempts_cap, bmc_seconds=bmc_seconds,
                            kind="vulnerable", pairs=pairs):
                    _account(bucket, option, guarded, g_belief, depth=depth,
                             max_sequences=max_sequences,
                             attempts_cap=attempts_cap, bmc_seconds=bmc_seconds,
                             kind="guarded", pairs=pairs)
        for pair in source:
            built = _source_targets(pair)
            if isinstance(built, str):
                report.skipped_pairs.append(built)
                continue
            vulnerable_t, v_belief, guarded_t, g_belief = built
            report.source_pairs += 1
            for option in chosen:
                bucket = stats[option.key]
                if _account(bucket, option, vulnerable_t, v_belief, depth=depth,
                            max_sequences=max_sequences,
                            attempts_cap=attempts_cap, bmc_seconds=bmc_seconds,
                            kind="vulnerable", pairs=pairs):
                    _account(bucket, option, guarded_t, g_belief, depth=depth,
                             max_sequences=max_sequences,
                             attempts_cap=attempts_cap, bmc_seconds=bmc_seconds,
                             kind="guarded", pairs=pairs)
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


__all__ = ["CalibrationReport", "OptionMeasurement", "SOURCE_PAIRS",
           "SourcePair", "calibrate"]
