"""A narrative may not outrun the record it renders.

The claim gate (:mod:`blackheart.grounding.audit`) checks that an artifact a
sentence *cites* exists and agrees with it. It cannot catch the other
hallucination: a report that uses an outcome word the run never decided --
``MISSION.md`` saying ``CONFIRMED`` over a record that holds ``STRONGLY_SUPPORTED``,
or ``PAYABLE`` over ``POTENTIALLY PAYABLE``. That sentence cites nothing, so there
is nothing to resolve, and it is exactly the sentence a submission reviewer reads
first.

This gate is the second half: the *decision vocabulary* in a rendered narrative
must be a subset of the decision the record carries. Three rules, all mechanical:

* a verdict word in the text must appear in the record's own serialized values
  (a word the record does not carry is ``UNSUPPORTED_VERDICT``);
* a verdict word must not be *stronger* than the record's decision -- the text
  may not say ``CONFIRMED`` when the record decided ``STRONGLY_SUPPORTED``
  (``CONTRADICTED_VERDICT``);
* every artifact claim in the text (``file:line``, a test id, a symbol, a quoted
  snippet, a command, an evidence id) is resolved through the claim gate, so a
  cited test that does not exist is caught here too.

``GROUNDED`` is the only pass. An empty text, an unreadable record and an absent
claim are never a pass, and this gate never upgrades a verdict -- it can only
refuse a sentence.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional

from .audit import GROUNDED, audit_text, dumps

#: The outcome vocabulary the engine decides with. Ordered by strength inside a
#: family, so a text that names a stronger outcome than the record decided can be
#: told apart from one that names an unrelated outcome.
VERDICT_FAMILIES: dict[str, tuple[str, ...]] = {
    "confirmation": ("CONFIRMED", "STRONGLY_SUPPORTED", "UNCONFIRMED",
                     "DISPROVEN"),
    "verification": ("INDEPENDENTLY_VERIFIED", "VERIFIED", "REPRODUCED",
                     "UNVERIFIED"),
    "payment": ("A_SUBMISSION_READY", "PAYABLE", "POTENTIALLY_PAYABLE",
                "NOT_PAYABLE", "UNRESOLVED", "BLOCKED"),
    "search": ("CERTIFIED", "NO_VIOLATION", "NO_FINDINGS", "INCOMPLETE",
               "LEADS_ONLY", "NOT_FOUND", "UNMODELLED", "TRUNCATED"),
}

VERDICT_WORDS: tuple[str, ...] = tuple(
    word for family in VERDICT_FAMILIES.values() for word in family)

#: The fields of a record that carry its *decision* (as opposed to its evidence).
DECISION_KEYS = ("status", "verdict", "disposition", "determination", "state",
                 "outcome", "payable", "gate", "confirmed", "decision")

UNSUPPORTED_VERDICT = "UNSUPPORTED_VERDICT"
CONTRADICTED_VERDICT = "CONTRADICTED_VERDICT"
UNRESOLVED_CLAIM = "UNRESOLVED_CLAIM"

#: Multi-word outcomes are one claim, not two: ``POTENTIALLY PAYABLE`` must not be
#: read as a bare ``PAYABLE`` (which would be a stronger claim).
VERDICT_PHRASES: tuple[str, ...] = ("POTENTIALLY PAYABLE", "NOT PAYABLE")

_WORD_RE = re.compile(r"\b(" + "|".join(
    re.escape(word) for word in sorted(VERDICT_WORDS, key=len, reverse=True)
) + r")\b")

_PHRASE_RE = re.compile(r"\b(" + "|".join(
    re.escape(phrase) for phrase in sorted(VERDICT_PHRASES, key=len, reverse=True)
) + r")\b")


@dataclass
class NarrativeFinding:
    kind: str
    word: str
    detail: str

    def to_dict(self) -> dict:
        return {"kind": self.kind, "word": self.word, "detail": self.detail}


@dataclass
class NarrativeReport:
    findings: list[NarrativeFinding] = field(default_factory=list)
    words: tuple[str, ...] = ()
    decision: tuple[str, ...] = ()
    claims: Any = None

    @property
    def ok(self) -> bool:
        return not self.findings

    @property
    def exit_code(self) -> int:
        return 0 if self.ok else 2

    def to_dict(self) -> dict:
        return {
            "ok": self.ok,
            "words": list(self.words),
            "decision": list(self.decision),
            "findings": [f.to_dict() for f in self.findings],
            "claims": self.claims.to_dict() if self.claims is not None else None,
        }

    def render(self) -> str:
        if self.ok:
            return (f"narrative GROUNDED: {len(self.words)} verdict word(s) all "
                    f"carried by the record's decision {list(self.decision)}")
        lines = ["narrative NOT GROUNDED:"]
        for finding in self.findings:
            lines.append(f"  {finding.kind}: {finding.word} -- {finding.detail}")
        return "\n".join(lines)


def _serialize(value: Any) -> str:
    try:
        return json.dumps(value, default=str, sort_keys=True)
    except (TypeError, ValueError):
        return str(value)


def _decision_values(record: Any) -> list[str]:
    """Every value under a decision-shaped key, anywhere in the record."""
    found: list[str] = []

    def walk(node: Any, key: str) -> None:
        if isinstance(node, dict):
            for name, value in node.items():
                walk(value, str(name))
        elif isinstance(node, (list, tuple)):
            for item in node:
                walk(item, key)
        elif key.lower() in DECISION_KEYS or any(
                k in key.lower() for k in DECISION_KEYS):
            if isinstance(node, bool):
                found.append("true" if node else "false")
            elif node is not None and str(node).strip():
                found.append(str(node))

    walk(record, "")
    return found


def ground_narrative(text: str, record: Any, *, root: str | Path = ".",
                     document: Optional[str] = None) -> NarrativeReport:
    """Check that every verdict word in ``text`` is one the ``record`` decided."""
    report = NarrativeReport()
    serialized = _serialize(record).upper()
    decision = _decision_values(record)
    decision_upper = [value.upper() for value in decision]
    report.decision = tuple(sorted(set(decision)))

    def negated(position: int) -> bool:
        """``NOT CONFIRMED`` is the absence of a claim, not the claim itself."""
        prefix = (text or "")[max(0, position - 12):position]
        return bool(re.search(r"\b(?:NOT|NEVER|NO)\s+$", prefix, re.I))

    words: list[str] = []
    phrase_spans = [m.span() for m in _PHRASE_RE.finditer(text or "")]
    for match in _PHRASE_RE.finditer(text or ""):
        if negated(match.start()):
            continue
        if match.group(1) not in words:
            words.append(match.group(1))
    for match in _WORD_RE.finditer(text or ""):
        # A word inside a matched phrase is part of that phrase, not its own claim.
        if any(start <= match.start() < end for start, end in phrase_spans):
            continue
        if negated(match.start()):
            continue
        word = match.group(1)
        if word not in words:
            words.append(word)
    report.words = tuple(words)

    # A decision value is a *phrase*: ``POTENTIALLY PAYABLE`` is one outcome, and
    # a narrative that reports ``PAYABLE`` over it has strengthened the claim, not
    # restated it. Only an exact phrase carries a word.
    phrases: set[str] = set()
    for value in decision_upper:
        for part in re.split(r"[,;|]", value):
            part = part.strip()
            if part:
                phrases.add(part)
    phrase_tokens = {token for phrase in phrases for token in re.findall(r"[A-Z_]+", phrase)}

    for word in words:
        if word in phrases:
            continue
        if word not in serialized:
            report.findings.append(NarrativeFinding(
                UNSUPPORTED_VERDICT, word,
                "the record carries no such outcome; the narrative states a "
                "result the run did not produce"))
            continue
        if word in phrase_tokens:
            stronger = sorted(p for p in phrases if word in re.findall(r"[A-Z_]+", p))
            report.findings.append(NarrativeFinding(
                CONTRADICTED_VERDICT, word,
                f"the record decided {stronger}; the narrative reports "
                f"{word}, which is a different outcome"))
            continue
        report.findings.append(NarrativeFinding(
            CONTRADICTED_VERDICT, word,
            f"the record's decision is {sorted(phrases)}; the narrative "
            f"reports {word}, which the run did not decide"))

    claims = audit_text(text or "", root=str(root), document=document)
    report.claims = claims
    for result in getattr(claims, "results", []):
        if result.status == GROUNDED:
            continue
        report.findings.append(NarrativeFinding(
            UNRESOLVED_CLAIM, getattr(result.claim, "kind", "claim"),
            f"{result.status}: {result.detail}"))
    return report


def ground_report_file(report_path: str | Path, record_path: str | Path, *,
                       root: str | Path = ".") -> NarrativeReport:
    """Audit a rendered artifact against the record it claims to render."""
    text = Path(report_path).read_text(encoding="utf-8", errors="replace")
    try:
        record = json.loads(Path(record_path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        report = NarrativeReport()
        report.findings.append(NarrativeFinding(
            UNRESOLVED_CLAIM, "record",
            f"the record {str(record_path)!r} cannot be read ({exc}); nothing "
            "is grounded against a missing record"))
        return report
    return ground_narrative(text, record, root=root,
                            document=str(report_path))


def render_section(report: NarrativeReport) -> str:
    """The section a rendered artifact carries when its own text fails."""
    if report.ok:
        return ""
    lines = ["", "## Narrative grounding", "",
             "The text above could not be grounded against the record it renders.",
             ""]
    for finding in report.findings:
        lines.append(f"- **{finding.kind}** `{finding.word}`: {finding.detail}")
    return "\n".join(lines) + "\n"
