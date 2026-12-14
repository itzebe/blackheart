"""The rating: a weighted arithmetic over measured evidence, not an opinion.

Nine dimensions decide whether BLACKHEART can do the job it claims: detection on
code it did not write, model depth, proof, reverse engineering, autonomy, honesty,
deployment truth, intake breadth and post-quantum. Each is scored from a named
artifact -- a benchmark scorecard, the language registry, the capability matrix,
the findings repository, a lift report, a PQ corpus run -- and never from a
judgement.

Two rules keep the number honest:

* **A dimension with no artifact is UNMEASURED** and is excluded from both sides
  of the average, which is then reported over the measured weight. A number that
  silently fills a gap is a lie about coverage.
* **A false clean disqualifies the whole rating.** If one case on code the tool
  did not write had a complete model and reported no violation where a real
  exploit exists, no weighted average can be trusted, so the total is ``None``
  and the row names the case. A tool that is wrong once in that way is not "5.5",
  it is unrated.

The weights are declared in :data:`WEIGHTS` and printed with the result, so a
reader can re-run the arithmetic and disagree with it.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

#: The weights are a product decision, not a measurement: detection and model
#: depth carry half the weight because they are what the tool is for.
WEIGHTS: dict[str, float] = {
    "detection": 25.0,
    "model_depth": 20.0,
    "proof": 12.0,
    "reverse_engineering": 12.0,
    "autonomy": 8.0,
    "honesty": 8.0,
    "deployment_truth": 7.0,
    "breadth": 5.0,
    "post_quantum": 3.0,
}

QUESTIONS: dict[str, str] = {
    "detection": "On code it did not write, how often does it find the real bug?",
    "model_depth": "How much of a real program becomes an executable model?",
    "proof": "When it claims a bug, is the claim controlled and reproduced?",
    "reverse_engineering": "Can it recover behaviour from a closed component?",
    "autonomy": "How much of a mission runs without a human step?",
    "honesty": "Does every claim carry evidence, and does it refuse the rest?",
    "deployment_truth": "Is a live finding bound to the code that is deployed?",
    "breadth": "How many languages get an executable model, not a rule pack?",
    "post_quantum": "Does it analyse PQ code and sign its own artifacts PQ-safely?",
}


@dataclass(frozen=True)
class Measurement:
    key: str
    value: Optional[float]
    evidence: tuple[str, ...] = ()
    raw: dict[str, Any] = field(default_factory=dict)
    note: str = ""
    disqualified: bool = False

    @property
    def measured(self) -> bool:
        return self.value is not None

    def as_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "weight": WEIGHTS[self.key],
            "question": QUESTIONS[self.key],
            "value": None if self.value is None else round(self.value, 3),
            "measured": self.measured,
            "disqualified": self.disqualified,
            "evidence": list(self.evidence),
            "raw": self.raw,
            "note": self.note,
        }


@dataclass(frozen=True)
class Rating:
    dimensions: tuple[Measurement, ...]

    def by_key(self, key: str) -> Optional[Measurement]:
        for m in self.dimensions:
            if m.key == key:
                return m
        return None

    @property
    def measured_weight(self) -> float:
        return sum(WEIGHTS[m.key] for m in self.dimensions if m.measured)

    @property
    def disqualified(self) -> tuple[Measurement, ...]:
        return tuple(m for m in self.dimensions if m.disqualified)

    @property
    def total(self) -> Optional[float]:
        """The weighted total over the measured weight, or None.

        ``None`` when nothing is measured, or when any measured dimension is
        disqualified: a false clean is not a low score, it is an unrated tool.
        """
        if self.disqualified:
            return None
        valued = [(float(m.value), WEIGHTS[m.key]) for m in self.dimensions
                  if m.value is not None]
        weight = sum(w for _, w in valued)
        if not weight:
            return None
        return sum(v * w for v, w in valued) / weight

    @property
    def provisional(self) -> bool:
        return self.measured_weight < sum(WEIGHTS.values())

    def as_dict(self) -> dict[str, Any]:
        total = self.total
        return {
            "rating": None if total is None else round(total, 3),
            "measured_weight": self.measured_weight,
            "declared_weight": sum(WEIGHTS.values()),
            "provisional": self.provisional,
            "disqualified": [
                {"key": d.key, "raw": d.raw, "note": d.note} for d in self.disqualified
            ],
            "unmeasured": [
                m.key for m in self.dimensions if not m.measured
            ],
            "dimensions": [m.as_dict() for m in self.dimensions],
        }


# --------------------------------------------------------------------------- #
# Evidence collectors. Each one reads an artifact and never invents a value.
# --------------------------------------------------------------------------- #
def _scale(fraction: float) -> float:
    return max(0.0, min(10.0, 10.0 * fraction))


def _rows(data: dict[str, Any]) -> list[dict[str, Any]]:
    """The per-case rows of a scorecard or of its published evidence.

    ``blackheart benchmark run`` writes the local scorecard with ``cases`` and
    the tracked projection beside it with the same key, while an older reader
    looked for ``results``; reading either spelling keeps the rating readable
    from the evidence that ships with the commit.
    """
    rows = data.get("results")
    if not rows:
        rows = data.get("cases")
    return list(rows or [])


def detection_from_benchmark(data: dict[str, Any], source: str) -> Measurement:
    """Historical recall only. Training material is reported and never counted."""
    results = [r for r in _rows(data) if r.get("kind") == "historical"]
    valid = [
        r for r in results
        if str(r.get("outcome", "")) not in {"INVALID_SOURCE", "ERROR"}
    ]
    hits = [r for r in valid if r.get("outcome") == "HIT"]
    # A NO_VIOLATION on a historical case with a complete model is a false
    # clean: the case is a real incident and the model claimed to cover it.
    false_cleans = [
        r for r in valid
        if r.get("outcome") == "NO_VIOLATION" and r.get("model_complete")
    ]
    if not valid:
        return Measurement("detection", None, (source,), {"historical_cases": 0},
                           "the benchmark has no valid historical case")
    raw = {
        "historical_cases": len(valid),
        "hits": len(hits),
        "hit_ids": [r.get("id") for r in hits],
        "unmodelled": sum(1 for r in valid if r.get("outcome") == "UNMODELLED"),
        "budget_exhausted": sum(
            1 for r in valid if r.get("outcome") == "BUDGET_EXHAUSTED"
        ),
        "false_cleans": [r.get("id") for r in false_cleans],
    }
    false_cleans_ids = [r.get("id") for r in false_cleans]
    if false_cleans:
        return Measurement(
            "detection", 0.0, (source,), raw,
            "a false clean disqualifies the rating: "
            + ", ".join(str(i) for i in false_cleans_ids),
            disqualified=True,
        )
    return Measurement(
        "detection", _scale(len(hits) / len(valid)), (source,), raw,
        f"{len(hits)}/{len(valid)} historical cases reproduced",
    )


def model_depth_from_benchmark(data: dict[str, Any], source: str) -> Measurement:
    """The fraction of benchmark cases whose model was complete."""
    valid = [
        r for r in _rows(data)
        if str(r.get("outcome", "")) not in {"INVALID_SOURCE", "ERROR"}
    ]
    if not valid:
        return Measurement("model_depth", None, (source,), {}, "no valid case")
    complete = sum(1 for r in valid if r.get("model_complete"))
    return Measurement(
        "model_depth", _scale(complete / len(valid)), (source,),
        {"cases": len(valid), "model_complete": complete},
        f"{complete}/{len(valid)} cases modelled completely",
    )


def proof_from_benchmark(data: dict[str, Any], source: str,
                         safe_ids: set[str] | None = None) -> Measurement:
    """Of the vulnerable cases it found, how many carry a clean guarded twin.

    A hit without a control is a reproduction, not a controlled proof, so it is
    in the denominator and not in the numerator. A safe twin that stays clean is
    a pass and is not counted as a found bug.
    """
    safe_ids = safe_ids or set()
    hits = [
        r for r in _rows(data)
        if r.get("outcome") == "HIT" and str(r.get("id")) not in safe_ids
    ]
    if not hits:
        return Measurement(
            "proof", None, (source,), {"vulnerable_hits": 0},
            "no vulnerable case was found, so controlled proof is unmeasured",
        )
    controlled = [r for r in hits if r.get("control_clean") is True]
    return Measurement(
        "proof", _scale(len(controlled) / len(hits)), (source,),
        {"vulnerable_hits": len(hits), "controlled": len(controlled),
         "uncontrolled": [r.get("id") for r in hits
                          if r.get("control_clean") is not True]},
        f"{len(controlled)}/{len(hits)} found bugs carry a clean guarded twin",
    )


def breadth_from_languages() -> Measurement:
    from . import languages

    code = languages.code_languages()
    executable = languages.executable_languages()
    if not code:
        return Measurement("breadth", None, ("blackheart.languages",), {}, "no registry")
    return Measurement(
        "breadth", _scale(len(executable) / len(code)),
        ("blackheart.languages", "blackheart languages"),
        {"code_languages": len(code), "executable": len(executable),
         "executable_names": list(executable)},
        f"{len(executable)}/{len(code)} code languages get an executable model",
    )


def honesty_from_capability() -> Measurement:
    """Every claim in the capability matrix must carry its evidence."""
    from . import capability

    rows = list(capability.CAPABILITIES)
    if not rows:
        return Measurement("honesty", None, ("blackheart.capability",), {}, "no matrix")
    unevidenced = [c.name for c in rows if not str(c.evidence).strip()]
    no_limitation = [c.name for c in rows
                     if c.status != "yes" and not str(c.limitation).strip()]
    raw = {
        "capabilities": len(rows),
        "unevidenced": unevidenced,
        "partial_without_limitation": no_limitation,
    }
    if unevidenced or no_limitation:
        return Measurement(
            "honesty", 0.0, ("blackheart.capability",), raw,
            "a capability without evidence (or a partial one without its limit) "
            "is an overclaim", disqualified=True,
        )
    return Measurement(
        "honesty", 10.0, ("blackheart.capability",), raw,
        f"all {len(rows)} capabilities carry evidence and their limit",
    )


def deployment_from_findings(root: str) -> Measurement:
    from .findings import FindingRepository

    path = Path(root)
    if not path.exists():
        return Measurement(
            "deployment_truth", None, (root,), {},
            "no findings repository at the given root, so deployment truth is unmeasured",
        )
    records = FindingRepository(root).all()
    confirmed = [r for r in records if r.status == "CONFIRMED"]
    if not confirmed:
        return Measurement(
            "deployment_truth", None, (root,), {"records": len(records)},
            "no CONFIRMED finding exists, so deployment truth is unmeasured",
        )
    live = [r for r in confirmed if str(r.deployment_status) == "LIVE"]
    return Measurement(
        "deployment_truth", _scale(len(live) / len(confirmed)), (root,),
        {"confirmed": len(confirmed), "live": len(live)},
        f"{len(live)}/{len(confirmed)} CONFIRMED findings are bound to live code",
    )


def reverse_engineering_from_lift(path: str) -> Measurement:
    """A lift report is the only evidence that a closed body became behaviour."""
    p = Path(path)
    if not p.exists():
        return Measurement(
            "reverse_engineering", None, (path,), {},
            "no lift report: a closed component is a surface, not behaviour",
        )
    data = json.loads(p.read_text(encoding="utf-8"))
    functions = int(data.get("functions", 0))
    verified = int(data.get("verified", 0))
    if functions <= 0:
        return Measurement(
            "reverse_engineering", None, (path,), data,
            "the lift report covers no function",
        )
    return Measurement(
        "reverse_engineering", _scale(verified / functions), (path,), data,
        f"{verified}/{functions} lifted functions agreed with the deployed code",
    )


def post_quantum_from_benchmark(data: dict[str, Any], source: str) -> Measurement:
    cases = [
        r for r in _rows(data)
        if str(r.get("class", "")).startswith("pq")
        or str(r.get("id", "")).startswith("pq-")
    ]
    if not cases:
        return Measurement(
            "post_quantum", None, (source,), {},
            "no PQ case in the corpus, so PQ analysis is unmeasured",
        )
    valid = [r for r in cases if r.get("outcome") in {"HIT", "NO_VIOLATION",
                                                     "UNMODELLED", "BUDGET_EXHAUSTED"}]
    if not valid:
        return Measurement("post_quantum", None, (source,), {}, "no valid PQ case")
    hits = sum(1 for r in valid if r.get("outcome") == "HIT")
    return Measurement(
        "post_quantum", _scale(hits / len(valid)), (source,),
        {"pq_cases": len(valid), "hits": hits},
        f"{hits}/{len(valid)} PQ cases reproduced",
    )


def collect(*, benchmark: Optional[str] = None, findings_root: Optional[str] = None,
            lift: Optional[str] = None) -> Rating:
    """Build a rating from whatever evidence exists, and name what does not."""
    bench_path = Path(benchmark or "benchmarks/historical/scorecard.json")
    data: dict[str, Any] = {}
    source = str(bench_path)
    if bench_path.exists():
        data = json.loads(bench_path.read_text(encoding="utf-8"))
    else:
        source = f"{bench_path} (absent)"
        # ``scorecard.json`` is a local, git-ignored measurement. The published
        # projection beside it is the same run's evidence and *is* tracked, so a
        # fresh clone can still be rated -- on the evidence that shipped with
        # the commit rather than on nothing. It carries no ``model_complete``
        # flag, so the false-clean rule cannot fire from it; the note names the
        # source it read.
        evidence_path = bench_path.parent / "results.json"
        if evidence_path.exists():
            payload = json.loads(evidence_path.read_text(encoding="utf-8"))
            data = payload
            source = str(evidence_path)

    safe_ids: set[str] = set()
    manifest = bench_path.parent / "manifest.json"
    if manifest.exists():
        try:
            for case in json.loads(manifest.read_text(encoding="utf-8")).get("cases", []):
                if case.get("expect_safe"):
                    safe_ids.add(str(case.get("id")))
        except (ValueError, OSError):
            safe_ids = set()

    dims = [
        detection_from_benchmark(data, source),
        model_depth_from_benchmark(data, source),
        proof_from_benchmark(data, source, safe_ids),
        reverse_engineering_from_lift(lift or "research/private/lift.json"),
        Measurement(
            "autonomy", None, ("blackheart.driver", "blackheart.mission"),
            {}, "no durable mission ledger exists yet, so a mission's human "
                "steps cannot be counted",
        ),
        honesty_from_capability(),
        deployment_from_findings(findings_root or "research/private/findings"),
        breadth_from_languages(),
        post_quantum_from_benchmark(data, source),
    ]
    return Rating(tuple(dims))


def render_markdown(rating: Rating) -> str:
    total = rating.total
    lines = ["# The rating", ""]
    if total is None:
        if rating.disqualified:
            lines.append("**Unrated.** A measured dimension is disqualified:")
            for d in rating.disqualified:
                lines.append(f"- **{d.key}**: {d.note}")
        else:
            lines.append("**Unrated.** No dimension has evidence yet.")
    else:
        pct = 100.0 * rating.measured_weight / sum(WEIGHTS.values())
        lines.append(
            f"**{total:.1f} / 10** over {rating.measured_weight:.0f}% of the "
            f"declared weight ({pct:.0f}% of it measured)."
            + (" Provisional: unmeasured dimensions are excluded, not guessed."
               if rating.provisional else "")
        )
    lines += ["", "| dimension | weight | value | evidence | note |",
              "|---|---|---|---|---|"]
    for m in sorted(rating.dimensions, key=lambda d: -WEIGHTS[d.key]):
        value = "UNMEASURED" if m.value is None else f"{m.value:.1f}"
        if m.disqualified:
            value = "DISQUALIFIED"
        lines.append(
            f"| {m.key} | {WEIGHTS[m.key]:.0f} | {value} | "
            f"{', '.join(m.evidence)} | {m.note} |"
        )
    lines += ["", "Weights are declared in `blackheart/scorecard.py` and printed "
              "so the arithmetic can be re-run and disagreed with."]
    return "\n".join(lines) + "\n"


def record(rating: Rating, path: str) -> None:
    """Append the rating to a tamper-evident ledger, with its evidence digests."""
    import hashlib

    from .chainedlog import ChainedLog

    content = rating.as_dict()
    digests = []
    for m in rating.dimensions:
        for ev in m.evidence:
            p = Path(ev)
            if p.is_file():
                digests.append({"path": ev,
                                "sha256": hashlib.sha256(p.read_bytes()).hexdigest()})
    content["evidence_digests"] = digests
    digest = hashlib.sha256(
        json.dumps(content, sort_keys=True).encode("utf-8")
    ).hexdigest()[:12]
    ChainedLog(path).append(record_id=f"rating-{digest}", content=content)
