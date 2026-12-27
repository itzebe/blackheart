"""Value-function mathematics: derive ``f(input)`` and falsify its arithmetic.

A state machine reasons about *sequences*. Some defects are properties of the
**value response**: how much a deposit of size ``x`` actually issues, as a
function of ``x``. A tiered curve that doubles shares past a threshold, a vault
that mints zero shares for a small deposit, a payout that is discontinuous -- none
is a state relation, and none is a rounding direction; each is a property of the
map ``x -> f(x)``.

This samples that map on a bounded grid by running one operation from a fresh
state per input, then checks the properties a *fair* map should satisfy:

  * ``monotone``     -- ``x1 < x2`` implies ``f(x1) <= f(x2)`` (never fewer for more);
  * ``positive``     -- a positive input issues a positive output (no zero-share);
  * ``homogeneous``  -- ``f(2x) == 2 f(x)`` (a linear exchange, no hidden tier);
  * ``subadditive``  -- ``f(x+y) <= f(x) + f(y)`` (no volume bonus).

A property that breaks on the target but holds on a **control** twin is
``VALIDATED``: the arithmetic of this target is the defect. A ``HOLDS`` is "not
violated on the sampled grid" -- a bounded statement, never a proof. A map that
cannot be sampled is ``UNEVALUABLE``, never clean.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

#: The grid a map is sampled on. Small, deterministic and dense enough that a
#: ``2x`` and an adjacent value are both present (so homogeneity and monotonicity
#: have data points). A caller can widen it; the boundary is never silent.
DEFAULT_GRID: tuple[int, ...] = (1, 2, 3, 4, 5, 10, 20, 50, 100, 200, 1000)

PROPERTIES = ("monotone", "positive", "homogeneous", "subadditive")
STATUSES = ("HOLDS", "VIOLATED", "UNEVALUABLE")
#: Verdicts for a target/control pair, strongest first.
VERDICTS = ("VALIDATED", "CONTROL_ALSO_VIOLATES", "UNCHALLENGED", "UNVALIDATED",
            "UNEVALUABLE")


def _walk(node: Any, parts: list[str]) -> Optional[int]:
    current = node
    for index, part in enumerate(parts):
        if isinstance(current, dict):
            if part in current:
                current = current[part]
            elif index == len(parts) - 1:
                # A balance mapping that does not carry an actor holds zero for
                # it -- an absent entry is a zero balance, not "unknown". Only a
                # missing *container* (an earlier part) is unevaluable.
                return 0
            else:
                return None
        else:
            return None
    return current if isinstance(current, int) and not isinstance(current, bool) else None


def _resolve(snapshot: Any, path: str) -> Optional[int]:
    """Read an integer leaf by dotted path, autodescending a single wrapper.

    A composed target nests its sub-snapshot under the contract name
    (``{"Vault": {"shares": {...}}}``) while a flat target does not, so a path
    like ``shares.attacker`` is tried against the snapshot directly and, when the
    snapshot is a single-key wrapper, one level down. An absent per-actor leaf is a
    zero balance; a missing container is ``None`` (unevaluable), never zero.
    """
    value = _walk(snapshot, path.split("."))
    if value is None and isinstance(snapshot, dict) and len(snapshot) == 1:
        (only,) = snapshot.values()
        if isinstance(only, dict):
            value = _walk(only, path.split("."))
    return value


def _resolve_op(target: Any, op: str) -> str:
    """Map a bare operation name to the target's own op name.

    A composed target names its operations ``Contract.deposit``; a caller who wrote
    ``deposit`` must not silently no-op. If exactly one declared op matches by a
    trailing ``.op`` segment, that is used; otherwise the name is returned as given
    (a flat target, or an op the target does not enumerate).
    """
    try:
        names = [o.name for o in target.ops()]
    except Exception:  # noqa: BLE001
        return op
    if op in names:
        return op
    matches = [n for n in names if n == op or n.endswith("." + op)]
    return matches[0] if len(matches) == 1 else op


def sample(target: Any, *, op: str, param: str, output: str,
           actor: str = "attacker",
           grid: tuple[int, ...] = DEFAULT_GRID) -> dict[int, Optional[int]]:
    """Run ``op(param=x)`` from a fresh state for each ``x`` and read ``output``."""
    op_name = _resolve_op(target, op)
    samples: dict[int, Optional[int]] = {}
    for x in grid:
        state = target.reset()
        try:
            target.step(state, op_name, actor, {param: x})
        except Exception:  # noqa: BLE001 -- an input the op refuses is unevaluable
            samples[x] = None
            continue
        samples[x] = _resolve(target.snapshot(state), output)
    return samples


@dataclass
class Property:
    """One arithmetic property of the sampled map, with its smallest witness."""

    name: str
    status: str
    witness: tuple = ()

    @property
    def violated(self) -> bool:
        return self.status == "VIOLATED"

    def to_dict(self) -> dict:
        return {"property": self.name, "status": self.status,
                "witness": list(self.witness)}


def properties(samples: dict[int, Optional[int]]) -> list[Property]:
    """Check every property on the sampled map. Deterministic; bounded by ``samples``."""
    vals: dict[int, int] = {x: v for x, v in samples.items() if v is not None}
    xs = sorted(vals)
    out: list[Property] = []

    viol = next(((a, vals[a], b, vals[b])
                 for a, b in zip(xs, xs[1:]) if vals[b] < vals[a]), None)
    out.append(Property("monotone",
                        "VIOLATED" if viol else ("HOLDS" if len(xs) >= 2 else "UNEVALUABLE"),
                        viol or ()))

    viol2 = next(((x, vals[x]) for x in xs if x > 0 and vals[x] <= 0), None)
    out.append(Property("positive",
                        "VIOLATED" if viol2 else ("HOLDS" if xs else "UNEVALUABLE"),
                        viol2 or ()))

    has_double = any(2 * x in vals for x in xs)
    viol3 = next(((x, vals[x], 2 * x, vals[2 * x]) for x in xs
                  if 2 * x in vals and vals[2 * x] != 2 * vals[x]), None)
    out.append(Property("homogeneous",
                        "VIOLATED" if viol3 else ("HOLDS" if has_double else "UNEVALUABLE"),
                        viol3 or ()))

    tested = False
    viol4: Optional[tuple] = None
    present = set(xs)
    for x in xs:
        for y in xs:
            if x + y in present:
                tested = True
                if vals[x + y] > vals[x] + vals[y]:
                    viol4 = (x, vals[x], y, vals[y], x + y, vals[x + y])
                    break
        if viol4:
            break
    out.append(Property("subadditive",
                        "VIOLATED" if viol4 else ("HOLDS" if tested else "UNEVALUABLE"),
                        viol4 or ()))
    return out


@dataclass
class PropertyVerdict:
    property: str
    target_status: str
    verdict: str
    target_witness: tuple = ()
    control_status: str = ""
    note: str = ""

    def to_dict(self) -> dict:
        return {"property": self.property, "target_status": self.target_status,
                "verdict": self.verdict, "target_witness": list(self.target_witness),
                "control_status": self.control_status, "note": self.note}


@dataclass
class ValueReport:
    target: str
    op: str
    control: str = ""
    samples: dict = field(default_factory=dict)
    rows: list[PropertyVerdict] = field(default_factory=list)
    grid: tuple = DEFAULT_GRID

    @property
    def validated(self) -> list[PropertyVerdict]:
        return [r for r in self.rows if r.verdict == "VALIDATED"]

    def to_dict(self) -> dict:
        return {"target": self.target, "op": self.op, "control": self.control,
                "grid": list(self.grid),
                "samples": {str(k): v for k, v in sorted(self.samples.items())},
                "rows": [r.to_dict() for r in self.rows],
                "validated": [r.property for r in self.validated]}


def screen(target: Any, *, op: str, param: str, output: str,
           control: Any = None, actor: str = "attacker",
           grid: tuple[int, ...] = DEFAULT_GRID) -> ValueReport:
    """Falsify the value-map properties, judging a break against a control twin.

    ``VALIDATED`` only when the target violates a property and the control (a
    twin whose arithmetic is fair) does not. ``CONTROL_ALSO_VIOLATES`` means the
    property is not this target's defect. ``UNCHALLENGED`` is a property that held
    (never a proof); ``UNEVALUABLE`` is a map that could not be sampled.
    """
    tsamples = sample(target, op=op, param=param, output=output, actor=actor, grid=grid)
    tprops = {p.name: p for p in properties(tsamples)}
    report = ValueReport(target=getattr(target, "name", "target"), op=op,
                         control=getattr(control, "name", "") if control else "",
                         samples=tsamples, grid=grid)
    cprops: dict[str, Property] = {}
    if control is not None:
        csamples = sample(control, op=op, param=param, output=output, actor=actor, grid=grid)
        cprops = {p.name: p for p in properties(csamples)}

    for name in PROPERTIES:
        tp = tprops[name]
        if tp.status == "UNEVALUABLE":
            verdict, note = "UNEVALUABLE", "the map could not be sampled for this property"
        elif not tp.violated:
            verdict, note = "UNCHALLENGED", "held on the sampled grid (not a proof)"
        elif control is None:
            verdict, note = "UNVALIDATED", "violated; supply a control twin to confirm"
        else:
            cp = cprops.get(name)
            if cp is not None and cp.violated:
                verdict = "CONTROL_ALSO_VIOLATES"
                note = "the control violates it too, so it is not this target's defect"
            else:
                verdict = "VALIDATED"
                note = "the target violates it and the control does not"
        control_status = cp.status if (cp := cprops.get(name)) is not None else ""
        report.rows.append(PropertyVerdict(
            property=name, target_status=tp.status, verdict=verdict,
            target_witness=tp.witness, control_status=control_status, note=note))
    return report


def render(report: ValueReport) -> str:
    lines = [f"value-function screen: {report.target}.{report.op}"
             + (f"  (control: {report.control})" if report.control else "")
             + f"  grid={list(report.grid)}",
             "  samples: " + ", ".join(f"f({k})={v}" for k, v in sorted(report.samples.items()))]
    for row in report.rows:
        lines.append(f"  [{row.verdict}] {row.property} (target {row.target_status}"
                     + (f", control {row.control_status}" if row.control_status else "")
                     + ")")
        if row.target_witness:
            lines.append(f"      witness: {row.target_witness}")
        lines.append(f"      {row.note}")
    return "\n".join(lines)


__all__ = [
    "DEFAULT_GRID",
    "PROPERTIES",
    "Property",
    "PropertyVerdict",
    "STATUSES",
    "ValueReport",
    "VERDICTS",
    "properties",
    "render",
    "sample",
    "screen",
]
