"""Cross-engine corroboration: the edge a single tool cannot have.

A lead is promoted only when at least ``min_engines`` distinct engines agree and
at least one of them is dynamic (a fuzz run, a fork execution, a reproduction).
A replay by the same engine is one engine, not two. A refutation from an
independent engine is surfaced as ``CONFLICT`` and never silently dropped.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json

STATIC = "STATIC"
DYNAMIC = "DYNAMIC"
SYMBOLIC = "SYMBOLIC"
QUERY = "QUERY"
FUZZ = "FUZZ"
KINDS = frozenset({STATIC, DYNAMIC, SYMBOLIC, QUERY, FUZZ})
DYNAMIC_KINDS = frozenset({DYNAMIC, FUZZ})

CORROBORATED = "CORROBORATED"
SINGLE_SOURCE = "SINGLE_SOURCE"
INSUFFICIENT_KIND = "INSUFFICIENT_KIND"
CONFLICT = "CONFLICT"
REFUTED = "REFUTED"
UNRESOLVED = "UNRESOLVED"


@dataclass(frozen=True)
class Signal:
    engine: str
    kind: str
    component: str
    location: str
    category: str
    finding_id: str = ""
    refutes: bool = False

    @classmethod
    def from_dict(cls, payload: dict) -> "Signal":
        try:
            return cls(
                engine=str(payload["engine"]),
                kind=str(payload["kind"]).upper(),
                component=str(payload["component"]),
                location=str(payload["location"]),
                category=str(payload["category"]),
                finding_id=str(payload.get("finding_id", "")),
                refutes=bool(payload.get("refutes", False)),
            )
        except KeyError as exc:
            raise ValueError(f"signal is missing {exc.args[0]!r}") from exc


@dataclass
class Corroboration:
    component: str
    location: str
    category: str
    engines: tuple[str, ...]
    kinds: tuple[str, ...]
    supports: int
    refutations: int
    same_engine_replays: int
    verdict: str
    reason: str
    signals: tuple[Signal, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict:
        payload = asdict(self)
        payload["signals"] = [asdict(signal) for signal in self.signals]
        return payload


def corroborate(signals: list[Signal], *, min_engines: int = 2,
                require_dynamic: bool = True) -> list[Corroboration]:
    """Group signals by (component, location, category) and judge each group."""
    if min_engines < 1:
        raise ValueError("min_engines must be at least 1")
    groups: dict[tuple[str, str, str], list[Signal]] = {}
    for signal in signals:
        if signal.kind not in KINDS:
            raise ValueError(f"unknown signal kind {signal.kind!r}")
        if not signal.engine or not signal.component or not signal.location:
            raise ValueError("a signal needs engine, component and location")
        groups.setdefault(
            (signal.component, signal.location, signal.category), []).append(signal)

    out: list[Corroboration] = []
    for (component, location, category), group in sorted(groups.items()):
        supports = [s for s in group if not s.refutes]
        refutations = [s for s in group if s.refutes]
        engines = tuple(sorted({s.engine for s in group}))
        support_engines = {s.engine for s in supports}
        kinds = tuple(sorted({s.kind for s in group}))
        replays = max(0, len(supports) - len(support_engines))

        if not supports:
            verdict, reason = REFUTED, "every recorded signal refutes the lead"
        elif refutations and any(s.engine not in support_engines for s in refutations):
            verdict, reason = CONFLICT, (
                "an independent engine refutes the lead; resolve before promoting")
        elif refutations:
            verdict, reason = CONFLICT, (
                "the same engine both supports and refutes the lead")
        elif len(engines) < min_engines:
            verdict, reason = SINGLE_SOURCE, (
                f"{len(engines)} independent engine(s); {min_engines} required")
        elif require_dynamic and not (set(kinds) & DYNAMIC_KINDS):
            verdict, reason = INSUFFICIENT_KIND, (
                "independent engines agree but none is dynamic; a static "
                "consensus is not a reproduction")
        else:
            verdict, reason = CORROBORATED, (
                f"{len(engines)} independent engines agree, including a dynamic engine")

        out.append(Corroboration(
            component=component, location=location, category=category,
            engines=engines, kinds=kinds, supports=len(supports),
            refutations=len(refutations), same_engine_replays=replays,
            verdict=verdict, reason=reason, signals=tuple(group),
        ))
    return out


def dumps(results: list[Corroboration]) -> str:
    return json.dumps([result.to_dict() for result in results], indent=2)
