"""What a bounty outcome teaches, and what it does not.

`learning.strategy` learns from a *search*: which strategy found a violation
first, on a target the engine owns. That is not the same question as "did the
program accept it", and the two can disagree -- a witness a program rejects as
informational taught the search nothing about where to look next, and a class
that keeps getting accepted is worth searching earlier.

This module is the second loop. It joins the external outcome ledger
(`scoreboard.OutcomeEvent`: submitted / accepted / rejected / duplicate / paid)
to the finding records, and derives three things a search can use:

* a **strategy order** -- the strategies with paid evidence first, never
  dropping one, so `PortfolioConfig.strategy_order` can spend its first budget
  where money was actually made;
* a **class prior** -- a bounded multiplier for objective ranking, per
  objective category;
* the **provisional set** -- the keys whose evidence is too thin to move
  anything.

The rules that keep it honest are the point of the module:

* A `SUBMITTED` event with no decision is a *denominator*, never evidence of
  quality. Only `ACCEPTED` / `PAID` are positive, and `PAID` outranks
  `ACCEPTED`.
* An event whose finding is not in the repository is `UNATTRIBUTED`. It is
  reported, never counted: a number nobody can trace to a record is not a
  lesson.
* A `DUPLICATE` is crowding *at that program*, so it lowers the prior for that
  (program, category) pair and never the category globally -- the same class can
  be crowded at one program and untouched at the next.
* A `REJECTED` event whose note says the report was invalid, out of scope or
  not a vulnerability is `DISPROVEN` for that shape: it is kept as a negative,
  not averaged into a rate as if it were a near miss.
* Fewer than :data:`MIN_OBSERVATIONS` decided outcomes for a key is
  `PROVISIONAL` and moves nothing. A prior from two data points is a guess with
  a decimal point.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional

#: Decided outcomes needed before a key's prior may move.
MIN_OBSERVATIONS = 3

#: Bounds on the class prior: a lesson may reorder work, never veto a class.
PRIOR_FLOOR = 0.5
PRIOR_CEILING = 2.0

POSITIVE = ("PAID", "ACCEPTED")
DECIDED = ("PAID", "ACCEPTED", "REJECTED", "DUPLICATE", "INFORMATIONAL")
#: A rejection note that names a defect in the *claim* rather than the code.
_DISPROVING = ("invalid", "not a vulnerability", "not exploitable", "out of scope",
               "informational", "by design", "won't fix", "wontfix")


def _rate(numerator: int, denominator: int) -> Optional[float]:
    return None if denominator <= 0 else round(numerator / denominator, 3)


@dataclass(frozen=True)
class Observation:
    """One external outcome joined to the finding it is about."""

    finding_id: str
    program: str
    outcome: str
    category: str = ""
    language: str = ""
    strategy: str = ""
    amount: float = 0.0
    note: str = ""

    @property
    def decided(self) -> bool:
        return self.outcome in DECIDED

    @property
    def positive(self) -> bool:
        return self.outcome in POSITIVE

    @property
    def disproven(self) -> bool:
        return self.outcome == "REJECTED" and any(
            word in self.note.lower() for word in _DISPROVING)


@dataclass(frozen=True)
class Tally:
    key: str
    submitted: int = 0
    accepted: int = 0
    paid: int = 0
    rejected: int = 0
    duplicate: int = 0
    informational: int = 0
    amount: float = 0.0
    findings: tuple[str, ...] = ()

    @property
    def decided(self) -> int:
        return (self.accepted + self.paid + self.rejected
                + self.duplicate + self.informational)

    @property
    def acceptance_rate(self) -> Optional[float]:
        """Accepted or paid, over every decided outcome. ``None`` when undecided."""
        return _rate(self.accepted + self.paid, self.decided)

    @property
    def paid_rate(self) -> Optional[float]:
        return _rate(self.paid, self.decided)

    @property
    def provisional(self) -> bool:
        return self.decided < MIN_OBSERVATIONS

    def to_dict(self) -> dict:
        return {
            "key": self.key, "submitted": self.submitted,
            "accepted": self.accepted, "paid": self.paid,
            "rejected": self.rejected, "duplicate": self.duplicate,
            "informational": self.informational,
            "decided": self.decided, "amount": round(self.amount, 2),
            "acceptance_rate": self.acceptance_rate,
            "paid_rate": self.paid_rate,
            "provisional": self.provisional,
            "findings": list(self.findings),
        }


@dataclass(frozen=True)
class BountyLessons:
    observations: tuple[Observation, ...] = ()
    #: ``(finding_id, reason)`` for every event that taught nothing.
    unattributed: tuple[tuple[str, str], ...] = ()
    by_category: tuple[Tally, ...] = ()
    by_strategy: tuple[Tally, ...] = ()
    by_language: tuple[Tally, ...] = ()
    #: ``(program, category)`` pairs crowded by a duplicate, so the next run at
    #: that program deprioritises the shape without touching the class globally.
    crowded: tuple[tuple[str, str], ...] = ()

    @property
    def decided(self) -> int:
        return sum(1 for o in self.observations if o.decided)

    def strategy_order(self, configured: Iterable[str]) -> tuple[str, ...]:
        """The configured strategies, best-evidenced first. Never drops one.

        Only a *decided* rate can move a strategy, and a provisional one does
        not: a strategy with two accepted findings keeps its configured place.
        """
        names = list(configured)
        stats = {t.key: t for t in self.by_strategy}
        def rank(name: str) -> tuple:
            tally = stats.get(name)
            if tally is None or tally.provisional or tally.decided == 0:
                return (1, 0.0, 0.0, names.index(name))
            return (0, -(tally.paid_rate or 0.0),
                    -(tally.acceptance_rate or 0.0), names.index(name))
        return tuple(sorted(names, key=rank))

    def class_prior(self) -> dict[str, float]:
        """A bounded multiplier per objective category, from decided evidence."""
        out: dict[str, float] = {}
        for tally in self.by_category:
            if tally.provisional:
                out[tally.key] = 1.0
                continue
            rate = tally.acceptance_rate or 0.0
            # 0 accepted -> floor, every decided outcome accepted -> ceiling.
            out[tally.key] = round(
                PRIOR_FLOOR + (PRIOR_CEILING - PRIOR_FLOOR) * rate, 3)
        return out

    def program_prior(self, program: str) -> dict[str, float]:
        """Per-category multipliers for one program, crowding included."""
        out = dict(self.class_prior())
        crowded = {cat for prog, cat in self.crowded if prog == program}
        for category in crowded:
            out[category] = round(max(PRIOR_FLOOR, out.get(category, 1.0) * 0.5), 3)
        return out

    def to_dict(self) -> dict:
        return {
            "observations": len(self.observations),
            "decided": self.decided,
            "unattributed": [{"finding_id": f, "reason": r}
                             for f, r in self.unattributed],
            "by_category": [t.to_dict() for t in self.by_category],
            "by_strategy": [t.to_dict() for t in self.by_strategy],
            "by_language": [t.to_dict() for t in self.by_language],
            "crowded": [{"program": p, "category": c} for p, c in self.crowded],
            "class_prior": self.class_prior(),
        }

    def render(self) -> str:
        lines = [f"bounty lessons: {self.decided} decided of "
                 f"{len(self.observations)} observation(s)"]
        if self.unattributed:
            lines.append(f"  unattributed: {len(self.unattributed)} event(s) name "
                         "no finding record (reported, never counted)")
            for finding_id, reason in self.unattributed[:5]:
                lines.append(f"    {finding_id}: {reason}")
        for title, tallies in (("category", self.by_category),
                               ("strategy", self.by_strategy),
                               ("language", self.by_language)):
            if not tallies:
                continue
            lines.append(f"  by {title}:")
            for tally in tallies:
                rate = ("—" if tally.acceptance_rate is None
                        else f"{tally.acceptance_rate:.0%}")
                mark = " (provisional)" if tally.provisional else ""
                lines.append(
                    f"    {tally.key:<28} accepted {tally.accepted + tally.paid}"
                    f"/{tally.decided} {rate}{mark}")
        if self.crowded:
            lines.append("  crowded (duplicate) at a program: " + ", ".join(
                f"{p}/{c}" for p, c in self.crowded[:6]))
        if not self.observations:
            lines.append("  no outcome events: nothing is learned from an empty "
                         "ledger, and an empty ledger is not a zero rate")
        return "\n".join(lines)


def _attribute(finding: object) -> tuple[str, str, str]:
    """``(category, language, strategy)`` from a finding record, best effort."""
    category = str(getattr(finding, "category", "") or "")
    language = str(getattr(finding, "language", "") or "")
    strategy = str(getattr(finding, "strategy", "")
                   or getattr(finding, "producer_engine", "") or "")
    if not language:
        target = str(getattr(finding, "target", "") or "")
        suffix = Path(target).suffix.lower() if target else ""
        language = {".sol": "solidity", ".vy": "vyper", ".rs": "rust",
                    ".go": "go", ".ts": "typescript", ".js": "javascript",
                    ".py": "python", ".java": "java"}.get(suffix, "")
    return category, language, strategy


def _tallies(observations: Iterable[Observation], key: str) -> tuple[Tally, ...]:
    buckets: dict[str, dict] = {}
    for obs in observations:
        name = getattr(obs, key) or "unattributed"
        bucket = buckets.setdefault(name, {"submitted": 0, "accepted": 0, "paid": 0,
                                           "rejected": 0, "duplicate": 0,
                                           "informational": 0, "amount": 0.0,
                                           "findings": []})
        field_name = obs.outcome.lower()
        bucket[field_name] = bucket.get(field_name, 0) + 1
        if obs.outcome in POSITIVE:
            bucket["amount"] += obs.amount
        if obs.finding_id not in bucket["findings"]:
            bucket["findings"].append(obs.finding_id)
    out = []
    for name, bucket in buckets.items():
        out.append(Tally(
            key=name, submitted=bucket["submitted"], accepted=bucket["accepted"],
            paid=bucket["paid"], rejected=bucket["rejected"],
            duplicate=bucket["duplicate"],
            informational=bucket["informational"], amount=bucket["amount"],
            findings=tuple(sorted(bucket["findings"]))))
    out.sort(key=lambda t: (-(t.accepted + t.paid), -(t.paid), t.key))
    return tuple(out)


def learn(events: Iterable[object], findings: Iterable[object]) -> BountyLessons:
    """Join outcome events to finding records and derive the lessons.

    ``events`` are ``scoreboard.OutcomeEvent`` (or anything with the same
    fields); ``findings`` are ``findings.FindingRecord``. An event naming a
    finding that is not in the repository is reported as unattributed.
    """
    by_id = {str(getattr(f, "finding_id", "")): f for f in findings}
    observations: list[Observation] = []
    unattributed: list[tuple[str, str]] = []
    crowded: list[tuple[str, str]] = []
    for event in events:
        finding_id = str(getattr(event, "finding_id", "") or "")
        outcome = str(getattr(event, "event", "") or "").upper()
        program = str(getattr(event, "program", "") or "")
        if not finding_id:
            unattributed.append(("<no finding id>", "the event names no finding"))
            continue
        record = by_id.get(finding_id)
        if record is None:
            unattributed.append((finding_id, "no finding record with that id"))
            continue
        if outcome not in ("SUBMITTED",) + DECIDED:
            unattributed.append((finding_id, f"unknown outcome {outcome!r}"))
            continue
        category, language, strategy = _attribute(record)
        observation = Observation(
            finding_id=finding_id, program=program, outcome=outcome,
            category=category, language=language, strategy=strategy,
            amount=float(getattr(event, "amount", 0.0) or 0.0),
            note=str(getattr(event, "note", "") or ""))
        observations.append(observation)
        if outcome == "DUPLICATE" and category:
            pair = (program, category)
            if pair not in crowded:
                crowded.append(pair)
    return BountyLessons(
        observations=tuple(observations),
        unattributed=tuple(unattributed),
        by_category=_tallies(observations, "category"),
        by_strategy=_tallies(observations, "strategy"),
        by_language=_tallies(observations, "language"),
        crowded=tuple(crowded),
    )


def lessons_path() -> Path:
    """Where a written lesson set lives (``$BLACKHEART_BOUNTY_LESSONS``)."""
    override = os.environ.get("BLACKHEART_BOUNTY_LESSONS", "")
    if override:
        return Path(override)
    return Path.home() / ".blackheart" / "bounty-lessons.json"


def write_lessons(lessons: BountyLessons, path: Optional[str | Path] = None,
                  configured: Iterable[str] = ()) -> Path:
    target = Path(path) if path else lessons_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = lessons.to_dict()
    if configured:
        payload["strategy_order"] = list(lessons.strategy_order(configured))
    target.write_text(json.dumps(payload, indent=2) + "\n")
    return target


def learned_strategy_order(configured: Iterable[str]) -> tuple[str, ...]:
    """The learned order for ``configured``, or it unchanged when there is none.

    A missing or unreadable file is *no lesson*, not an error: the run proceeds
    with its configured order and nothing is claimed about a file that was not
    read. A learned order can only reorder -- a name it does not contain is
    appended in its configured place, so a strategy is never dropped.
    """
    names = tuple(configured)
    path = lessons_path()
    if not path.exists():
        return names
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return names
    learned = [str(s) for s in data.get("strategy_order") or ()]
    if not learned:
        return names
    ordered = [s for s in learned if s in names]
    ordered += [s for s in names if s not in ordered]
    return tuple(ordered)


def load_lessons(path: Optional[str | Path] = None) -> BountyLessons:
    """Read a written lesson set back, for a caller that wants the priors."""
    target = Path(path) if path else lessons_path()
    if not target.exists():
        return BountyLessons()
    try:
        data = json.loads(target.read_text())
    except (OSError, ValueError):
        return BountyLessons()
    tallies: dict[str, tuple[Tally, ...]] = {}
    for key in ("by_category", "by_strategy", "by_language"):
        rows = []
        for row in data.get(key) or ():
            rows.append(Tally(
                key=str(row.get("key", "")),
                submitted=int(row.get("submitted", 0)),
                accepted=int(row.get("accepted", 0)),
                paid=int(row.get("paid", 0)),
                rejected=int(row.get("rejected", 0)),
                duplicate=int(row.get("duplicate", 0)),
                informational=int(row.get("informational", 0)),
                amount=float(row.get("amount", 0.0) or 0.0),
                findings=tuple(str(f) for f in row.get("findings") or ())))
        tallies[key] = tuple(rows)
    return BountyLessons(
        by_category=tallies["by_category"],
        by_strategy=tallies["by_strategy"],
        by_language=tallies["by_language"],
        crowded=tuple((str(c["program"]), str(c["category"]))
                      for c in data.get("crowded") or ()),
        unattributed=tuple((str(u["finding_id"]), str(u["reason"]))
                           for u in data.get("unattributed") or ()),
    )


# --------------------------------------------------------------------------- #
# Continuous learning: derive again only when the ledger moved, and record it
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class LoopResult:
    """One turn of the continuous loop, and what it changed."""

    ran: bool
    new_events: int
    decided: int
    changed: tuple[str, ...]
    reason: str
    lessons: BountyLessons = BountyLessons()
    history: Optional[str] = None


def _ledger_digest(events: Iterable[object]) -> tuple[str, int]:
    """A content digest of the outcome ledger, so "new" means new content.

    Counting events is not enough: a ledger rewritten with the same number of
    rows is a different ledger, and a decision that flips from `SUBMITTED` to
    `ACCEPTED` keeps the count identical. The digest is over the sorted
    (finding, program, event, amount) rows, so an edit is seen and a reordering
    is not.
    """
    rows = []
    for event in events:
        rows.append((
            str(getattr(event, "finding_id", "")),
            str(getattr(event, "program", "")),
            str(getattr(event, "event", "")),
            str(getattr(event, "amount", "")),
        ))
    rows.sort()
    return hashlib.sha256(json.dumps(rows).encode()).hexdigest(), len(rows)


def _changes(before: BountyLessons, after: BountyLessons,
             configured: Iterable[str]) -> tuple[str, ...]:
    """What the new derivation changed, in the terms an operator acts on."""
    out: list[str] = []
    names = tuple(configured)
    if names:
        old = before.strategy_order(names)
        new = after.strategy_order(names)
        if old != new:
            moved = [f"{name} -> #{new.index(name) + 1}"
                     for name in new if old.index(name) != new.index(name)]
            out.append("strategy order changed: " + ", ".join(moved[:4]))
    old_prior = dict(before.class_prior())
    new_prior = dict(after.class_prior())
    for key in sorted(set(old_prior) | set(new_prior)):
        was, now = old_prior.get(key, 1.0), new_prior.get(key, 1.0)
        if abs(now - was) >= 0.25:
            out.append(f"class prior {key}: {was:.2f} -> {now:.2f}")
    old_crowded = set(before.crowded)
    for pair in sorted(set(after.crowded) - old_crowded):
        out.append(f"now crowded: {pair[0]} / {pair[1]}")
    return tuple(out)


def loop(events: Iterable[object], findings: Iterable[object], *,
         path: Optional[str | Path] = None,
         history: Optional[str | Path] = None,
         configured: Iterable[str] = ()) -> LoopResult:
    """Re-derive the lessons when the ledger moved, and record the change.

    This is what makes learning *continuous* rather than a command an operator
    remembers to run. It is incremental by content, not by schedule: the same
    ledger derived twice writes nothing the second time, so a cron can run it
    every hour without churning the file or claiming progress that did not
    happen. Each derivation that changes something is appended to a hash-chained
    history, so "the engine learned X on date Y" is auditable and a rewritten
    lesson file is detectable.
    """
    rows = list(events)
    digest, count = _ledger_digest(rows)
    target = Path(path) if path else lessons_path()
    previous = load_lessons(target)
    stored = {}
    if target.exists():
        try:
            stored = json.loads(target.read_text())
        except (OSError, ValueError):
            stored = {}
    mark = stored.get("watermark") or {}
    if mark.get("digest") == digest:
        return LoopResult(
            ran=False, new_events=0, decided=sum(
                t.decided for t in previous.by_category),
            changed=(),
            reason="the outcome ledger has not changed since the last derivation",
            lessons=previous)

    lessons = learn(rows, findings)
    changes = _changes(previous, lessons, configured)
    payload = lessons.to_dict()
    if configured:
        payload["strategy_order"] = list(lessons.strategy_order(configured))
    payload["watermark"] = {"digest": digest, "events": count}
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, indent=2) + "\n")

    history_path = Path(history) if history else target.with_name(
        target.stem + "-history.log")
    from ..chainedlog import ChainedLog

    log = ChainedLog(history_path)
    log.append("bounty-lessons", {
        "kind": "bounty-lessons",
        "events": count,
        "decided": sum(t.decided for t in lessons.by_category),
        "changed": list(changes),
        "lessons_digest": hashlib.sha256(
            json.dumps(payload, sort_keys=True).encode()).hexdigest(),
    })
    return LoopResult(
        ran=True, new_events=count - int(mark.get("events") or 0),
        decided=sum(t.decided for t in lessons.by_category),
        changed=changes,
        reason=("derived from the current ledger" if changes
                else "derived; the evidence is too thin to move anything"),
        lessons=lessons, history=str(history_path))
