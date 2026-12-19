"""The program's own known issues, turned into a pre-work exclusion list.

Every program publishes the list of things it will not pay for twice: once as an
out-of-scope asset list, and once as a prose list of *known issues* -- "we know
about the missing rate limit on /login", "self-XSS is out of scope", "reported by
X in 2024, fixed". Working on one of those is the most common way a researcher
wastes a week and submits something a triager closes in a minute.

This module turns that prose into a corpus that can be consulted **before** work
starts and **again** at the gate:

  * :func:`extract_known_issues` -- conservative extraction from any policy text
    (markdown, plain text, HTML already reduced to text). Only lines under a
    heading that announces known/already-reported/excluded material are taken, so
    an ordinary scope bullet is never mistaken for a known issue.
  * :class:`KnownIssueCorpus` -- the issues plus the provenance of every document
    they came from, persisted as JSON so the exclusion survives the session.
  * :meth:`KnownIssueCorpus.match` -- deterministic token matching that answers
    ``KNOWN`` / ``POSSIBLY_KNOWN`` / ``NOVEL`` / ``UNVERIFIED``. ``UNVERIFIED`` is
    the answer for an empty corpus: "the program published nothing" and "we never
    read the program's documents" are different facts, and neither is "novel".

Nothing here invents an issue, and nothing here decides a payout -- it decides
whether the work should start at all. The bounty gate remains the authority on
payability; :mod:`blackheart.bounty.known_gate` feeds this corpus into it.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from enum import Enum
from functools import lru_cache
from pathlib import Path
from typing import Iterable, Optional

from ..models import utcnow

__all__ = [
    "Verdict",
    "KnownIssue",
    "KnownMatch",
    "KnownIssueCorpus",
    "RootCauseSignature",
    "root_cause_signature",
    "invariant_family",
    "extract_known_issues",
    "tokens",
    "phrase_in",
    "KNOWN_THRESHOLD",
    "POSSIBLY_THRESHOLD",
]

#: Score at or above which a candidate is treated as the documented issue.
KNOWN_THRESHOLD = 0.72
#: Score at or above which a candidate is a possible duplicate and must be
#: reviewed before any work is spent on it.
POSSIBLY_THRESHOLD = 0.45

_STOPWORDS = frozenset("""
a an and are as at be been being but by can could did do does for from had has have
how i if in into is it its may might must no not of on or our shall should so some
such than that the their them then there these they this those to under up upon us
was we were what when where which while who will with would you your
""".split())

_TOKEN = re.compile(r"[a-z0-9][a-z0-9+#._-]*")
_BULLET = re.compile(r"^\s*(?:[-*+\u2022\u00b7]|\d+[.)])\s+(.*\S)\s*$")
_HEADING = re.compile(r"^\s{0,3}(#{1,6})\s+(.*\S)\s*$")

#: Heading cues that open a section whose lines are known issues / exclusions.
#: Matched case-insensitively against the whole heading.
_KNOWN_CUES = (
    "known issue", "known issues", "known bug", "known bugs", "already known",
    "previously reported", "previously disclosed", "prior report", "prior reports",
    "past reports", "duplicate", "duplicates", "do not report", "don't report",
    "not accepted", "won't be accepted", "will not be accepted", "not eligible",
    "acknowledged", "accepted risk", "accepted risks", "won't fix", "wont fix",
    "non-issues", "non issues", "out of scope", "out-of-scope", "excluded",
    "exclusions", "audit findings", "disclosed reports", "known limitations",
    "known limitation",
)

#: A short class lexicon, used only to tag an issue so a candidate's class can
#: boost an otherwise borderline match. It never creates an issue by itself.
_CLASS_LEXICON = {
    "self-xss": ("self-xss", "self xss"),
    "xss": ("xss", "cross-site scripting", "cross site scripting"),
    "csrf": ("csrf", "cross-site request forgery", "cross site request forgery"),
    "ssrf": ("ssrf", "server-side request forgery", "server side request forgery"),
    "sqli": ("sql injection", "sqli"),
    "open-redirect": ("open redirect", "open-redirect"),
    "clickjacking": ("clickjacking", "click-jacking"),
    "reentrancy": ("reentrancy", "re-entrancy", "reentrant"),
    "dos": ("denial of service", "denial-of-service", " dos ", "dos attack"),
    "rate-limit": ("rate limit", "rate-limit", "ratelimit", "brute force",
                   "brute-force"),
    "info-disclosure": ("information disclosure", "info disclosure", "information leak",
                        "verbose error", "stack trace"),
    "open-redirect-generic": ("redirect",),
    "cors": ("cors", "cross-origin"),
    "subdomain-takeover": ("subdomain takeover", "subdomain-takeover"),
    "email-spoofing": ("spoofing", "spf", "dkim", "dmarc"),
    "tls": ("tls", "ssl", "certificate"),
    "dependency": ("dependency", "outdated component", "cve-"),
    "gas": ("gas", "gasless", "gas optimisation", "gas optimization"),
    "admin-key": ("admin key", "owner key", "privileged role", "centralisation",
                  "centralization", "trusted role"),
}

#: Classes a program excludes wholesale. When both sides name one of these, the
#: class is the finding -- a different page or endpoint does not make it new.
_NARROW_CLASSES = frozenset({
    "self-xss", "clickjacking", "open-redirect", "cors", "email-spoofing",
    "tls", "gas", "subdomain-takeover", "dependency", "admin-key",
})

#: Provenance words that describe an issue's *state*, not its substance. Stripped
#: before matching so "fixed in v2.3" cannot decide a duplicate.
_STATUS_PHRASES = re.compile(
    r"\b(fixed|resolved|patched|closed|remediated|acknowledged|by design|"
    r"won't fix|wont fix|accepted|known limitation|reported(?: in| on)? \d{4}|"
    r"in v?\d+(?:\.\d+)*)\b",
    re.IGNORECASE,
)

_STATUS_CUES = (
    ("fixed", ("fixed", "resolved", "patched", "closed", "remediated")),
    ("acknowledged", ("acknowledged", "won't fix", "wont fix", "by design",
                      "accepted", "known limitation", "out of scope")),
)


def tokens(text: str) -> tuple[str, ...]:
    """Whole-word tokens, lowercased, stopwords dropped, light singularisation.

    A crude trailing-``s`` strip is deliberate: "issues"/"issue" and
    "transfers"/"transfer" must match, and a stemmer would pull in a dependency
    for no gain here.
    """
    return _tokens_cached(text)


@lru_cache(maxsize=4096)
def _tokens_cached(text: str) -> tuple[str, ...]:
    out: list[str] = []
    for raw in _TOKEN.findall(text.lower()):
        word = raw.strip("._-")
        if not word or word in _STOPWORDS:
            continue
        if len(word) > 3 and word.endswith("s") and not word.endswith("ss"):
            word = word[:-1]
        out.append(word)
    return tuple(out)


def phrase_in(needle: Iterable[str], hay: Iterable[str]) -> bool:
    """True if ``needle`` occurs as a contiguous run inside ``hay``."""
    n = list(needle)
    h = list(hay)
    if not n or len(n) > len(h):
        return False
    return any(h[i:i + len(n)] == n for i in range(len(h) - len(n) + 1))


def _lcs(a: tuple[str, ...], b: tuple[str, ...]) -> int:
    """Length of the longest common *contiguous* run of tokens."""
    if not a or not b:
        return 0
    best = 0
    previous = [0] * (len(b) + 1)
    for token in a:
        current = [0] * (len(b) + 1)
        for j, other in enumerate(b, 1):
            if token == other:
                current[j] = previous[j - 1] + 1
                if current[j] > best:
                    best = current[j]
        previous = current
    return best


@lru_cache(maxsize=4096)
def _match_tokens(text: str) -> tuple[str, ...]:
    stripped = re.sub(r"\([^)]*\)|\[[^\]]*\]", " ", text)
    stripped = _STATUS_PHRASES.sub(" ", stripped)
    return tokens(stripped)


def issue_category_hint(hay: tuple[str, ...]) -> str:
    """The class the candidate's own tokens name, if any."""
    return _classify(" ".join(hay))


def _classify(text: str) -> str:
    low = f" {text.lower()} "
    for key, cues in _CLASS_LEXICON.items():
        if any(cue in low for cue in cues):
            return key
    return ""


def _status(text: str) -> str:
    low = text.lower()
    for status, cues in _STATUS_CUES:
        if any(cue in low for cue in cues):
            return status
    return "open"


@dataclass(frozen=True)
class KnownIssue:
    """One documented issue the program will not pay for (or already has).

    ``text`` is the program's own wording, kept verbatim so a reviewer can check
    the match. ``issue_id`` is content-addressed, so the same issue read from two
    documents (a policy page and an audit report) collapses into one record.
    """

    text: str
    issue_id: str = ""
    category: str = ""
    status: str = ""
    section: str = "known"
    source_url: str = ""
    source_sha256: str = ""
    assets: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        text = " ".join(self.text.split())
        object.__setattr__(self, "text", text)
        if not self.issue_id:
            digest = hashlib.sha256(_normalise_for_id(text).encode()).hexdigest()
            object.__setattr__(self, "issue_id", f"K-{digest[:10]}")
        if not self.category:
            object.__setattr__(self, "category", _classify(text))
        if not self.status:
            object.__setattr__(self, "status", _status(text))

    @property
    def key(self) -> str:
        return _normalise_for_id(self.text)

    @property
    def match_tokens(self) -> tuple[str, ...]:
        """Tokens used for matching: no parentheticals, no state words."""
        return _match_tokens(self.text)

    def to_dict(self) -> dict:
        return {
            "issue_id": self.issue_id,
            "text": self.text,
            "category": self.category,
            "status": self.status,
            "section": self.section,
            "source_url": self.source_url,
            "source_sha256": self.source_sha256,
            "assets": list(self.assets),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "KnownIssue":
        return cls(
            text=str(data.get("text", "")),
            issue_id=str(data.get("issue_id", "")),
            category=str(data.get("category", "")),
            status=str(data.get("status", "")),
            section=str(data.get("section", "known")),
            source_url=str(data.get("source_url", "")),
            source_sha256=str(data.get("source_sha256", "")),
            assets=tuple(str(a) for a in data.get("assets", ())),
        )


def _normalise_for_id(text: str) -> str:
    return " ".join(tokens(text))


class Verdict(str, Enum):
    """What the corpus says about a piece of work."""

    KNOWN = "KNOWN"                  # documented: do not work on it, do not submit it
    POSSIBLY_KNOWN = "POSSIBLY_KNOWN"  # close enough to require a human read first
    NOVEL = "NOVEL"                  # no documented issue matches
    UNVERIFIED = "UNVERIFIED"        # no corpus: nobody read the program's documents


@dataclass(frozen=True)
class KnownMatch:
    """The result of checking one candidate against the corpus."""

    verdict: Verdict
    score: float = 0.0
    reason: str = ""
    issue: Optional[KnownIssue] = None

    @property
    def excluded(self) -> bool:
        return self.verdict is Verdict.KNOWN

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict.value,
            "score": round(self.score, 4),
            "reason": self.reason,
            "issue": self.issue.to_dict() if self.issue else None,
        }


#: Invariant families a root cause can be keyed by. Derived from an invariant id
#: (``Vault:solvency:balanceOf-Token``) or from a root-cause sentence.
_INVARIANT_FAMILIES = frozenset({"conservation", "solvency", "authorization", "bounded"})


def invariant_family(text: str) -> str:
    """The invariant family named in ``text``, if any."""
    for part in re.split(r"[^a-z]+", str(text or "").lower()):
        if part in _INVARIANT_FAMILIES:
            return part
    return ""


def _normalise_component(value: str) -> str:
    text = str(value or "").strip().lower()
    text = text.rsplit(":", 1)[-1].rsplit("/", 1)[-1]
    text = re.sub(r"\.(sol|vy|rs|go|ts|js)$", "", text)
    return text[2:] if text.startswith("0x") else text


@dataclass(frozen=True)
class RootCauseSignature:
    """A structured key for *what* a candidate is, not how it is worded.

    ``category`` is the vulnerability class, ``component`` the contract /
    function / asset, and ``invariant`` the property it breaks. Two findings with
    the same words but different components are different root causes; two with
    different words but the same component and invariant are the same one.
    """

    category: str = ""
    component: str = ""
    invariant: str = ""

    @property
    def empty(self) -> bool:
        return not (self.category or self.component or self.invariant)

    def to_dict(self) -> dict:
        return {"category": self.category, "component": self.component,
                "invariant": self.invariant}


def root_cause_signature(text: str = "", *, category: str = "",
                         component: str = "", invariant: str = "") -> RootCauseSignature:
    """Derive a root-cause signature from structured fields or free text."""
    if category:
        raw = category.strip().lower()
        resolved = _classify(raw) or raw
    else:
        resolved = _classify(text)
    return RootCauseSignature(
        category=resolved,
        component=_normalise_component(component),
        invariant=invariant_family(invariant or text),
    )


_VERDICT_RANK = {
    Verdict.UNVERIFIED: 0,
    Verdict.NOVEL: 1,
    Verdict.POSSIBLY_KNOWN: 2,
    Verdict.KNOWN: 3,
}


def extract_known_issues(
    text: str,
    *,
    source_url: str = "",
    source_sha256: str = "",
    kind: str = "policy",
) -> list[KnownIssue]:
    """Pull the documented known issues out of one policy/document text.

    Conservative by construction: a line is only taken while a heading that
    announces known/already-reported/excluded material is open. A bullet under
    "In scope" is never a known issue, however much it looks like one.
    """
    issues: list[KnownIssue] = []
    seen: set[str] = set()
    section_open = False
    section_name = ""
    # The level of the heading that opened the section. A deeper heading is a
    # subsection of it; a heading at the same or a higher level ends it. Using
    # the previous heading's level instead closed the section at its second
    # subsection, so every known issue after the first was silently dropped.
    section_level = 0

    def add(raw: str, section: str) -> None:
        line = " ".join(raw.split())
        if len(line) < 4:
            return
        low = line.lower().strip(" .:-")
        if low in {"none", "n/a", "na", "nothing", "no known issues", "tbd", "-"}:
            return
        issue = KnownIssue(
            text=line,
            section=section,
            source_url=source_url,
            source_sha256=source_sha256,
        )
        if not issue.key or issue.key in seen:
            return
        seen.add(issue.key)
        issues.append(issue)

    for raw in text.splitlines():
        heading = _HEADING.match(raw)
        if heading:
            level = len(heading.group(1))
            title = heading.group(2).strip().lower()
            if section_open and level <= section_level:
                section_open = False
                section_name = ""
            if any(cue in title for cue in _KNOWN_CUES):
                section_open = True
                section_name = "known" if kind == "policy" else kind
                section_level = level
                inline = re.sub(r"^(known issues?|known bugs?)\s*[:\-]\s*", "", title)
                if inline and inline != title:
                    for part in re.split(r"[;]", inline):
                        add(part, section_name)
                continue
            continue

        stripped = raw.strip()
        if not stripped:
            continue

        # A plain-text heading, e.g. "Known issues:" on its own line. A bullet is
        # never a heading, however short it is.
        bullet_match = _BULLET.match(raw)
        plain = stripped.rstrip(":").strip().lower()
        if (not bullet_match and len(plain.split()) <= 6
                and any(cue == plain or cue in plain for cue in _KNOWN_CUES)):
            section_open = True
            section_name = "known" if kind == "policy" else kind
            # A plain line carries no level: any structured heading ends it.
            section_level = 6
            continue

        if not section_open:
            continue

        body = bullet_match.group(1) if bullet_match else stripped
        # Sub-headings inside the section ("Out of scope:") close it again.
        if not bullet_match and len(body.split()) <= 4 and body.endswith(":"):
            section_open = False
            continue
        add(body, section_name)

    return issues


@dataclass
class KnownIssueCorpus:
    """A program's known issues, with the provenance of every document read."""

    program: str
    issues: list[KnownIssue] = field(default_factory=list)
    sources: list[dict] = field(default_factory=list)
    built_at: str = ""
    version: int = 1

    # -- construction ---------------------------------------------------- #

    def add_issue(self, issue: KnownIssue) -> bool:
        """Add one issue. Returns False when an identical issue is present."""
        if not issue.key:
            return False
        if any(existing.key == issue.key for existing in self.issues):
            return False
        self.issues.append(issue)
        return True

    def add_text(
        self,
        text: str,
        *,
        source_url: str = "",
        source_sha256: str = "",
        kind: str = "policy",
    ) -> int:
        """Extract and add every known issue in ``text``; return how many were new."""
        if source_url and not any(
            s.get("source") == source_url and s.get("sha256") == source_sha256
            for s in self.sources
        ):
            self.sources.append({
                "source": source_url,
                "kind": kind,
                "sha256": source_sha256,
                "chars": len(text),
                "retrieved_at": utcnow(),
            })
        added = 0
        for issue in extract_known_issues(
            text, source_url=source_url, source_sha256=source_sha256, kind=kind
        ):
            added += int(self.add_issue(issue))
        return added

    # -- matching -------------------------------------------------------- #

    def match(self, text: str, *, category: str = "", asset: str = "") -> KnownMatch:
        """Score one candidate (hypothesis, finding, endpoint) against the corpus."""
        if not self.issues:
            return KnownMatch(
                verdict=Verdict.UNVERIFIED,
                reason=("the corpus is empty: the program published no known issues, "
                        "or its documents were never read"),
            )
        hay = tokens(f"{text} {category} {asset}")
        if not hay:
            return KnownMatch(
                verdict=Verdict.UNVERIFIED,
                reason="the candidate text has no comparable tokens",
            )
        best_issue: Optional[KnownIssue] = None
        best_score = 0.0
        for issue in self.issues:
            score = self._score(issue, hay, category, asset)
            if score > best_score:
                best_score, best_issue = score, issue
        if best_issue is None or best_score <= 0:
            return KnownMatch(
                verdict=Verdict.NOVEL,
                reason=f"no documented issue shares a term with this candidate "
                       f"({len(self.issues)} issue(s) checked)",
            )
        if best_score >= KNOWN_THRESHOLD:
            return KnownMatch(
                verdict=Verdict.KNOWN,
                score=best_score,
                reason=(f"matches documented issue {best_issue.issue_id}: "
                        f"{best_issue.text[:140]}"),
                issue=best_issue,
            )
        if best_score >= POSSIBLY_THRESHOLD:
            return KnownMatch(
                verdict=Verdict.POSSIBLY_KNOWN,
                score=best_score,
                reason=(f"close to documented issue {best_issue.issue_id}: "
                        f"{best_issue.text[:140]}"),
                issue=best_issue,
            )
        return KnownMatch(
            verdict=Verdict.NOVEL,
            score=best_score,
            reason=(f"best match {best_issue.issue_id} scored {best_score:.2f}, "
                    f"below the {POSSIBLY_THRESHOLD:.2f} review threshold"),
            issue=best_issue,
        )

    def match_root_cause(self, signature: RootCauseSignature) -> KnownMatch:
        """Screen a candidate by structured root cause, not shared wording.

        Conservative by design: ``KNOWN`` needs the same class plus the same
        component or invariant (or the same component and invariant); a shared
        class alone is ``POSSIBLY_KNOWN``; no overlap is ``NOVEL``. An empty
        corpus or an empty signature is ``UNVERIFIED`` -- never ``NOVEL``.
        """
        if not self.issues:
            return KnownMatch(
                verdict=Verdict.UNVERIFIED,
                reason=("the corpus is empty: the program published no known issues, "
                        "or its documents were never read"),
            )
        if signature.empty:
            return KnownMatch(
                verdict=Verdict.UNVERIFIED,
                reason="the candidate has no category, component or invariant to compare",
            )
        best_issue: Optional[KnownIssue] = None
        best_verdict = Verdict.NOVEL
        best_reason = ""
        for issue in self.issues:
            issue_category = issue.category or _classify(issue.text)
            category_ok = bool(signature.category and issue_category
                               and signature.category == issue_category)
            component_ok = bool(signature.component
                                and self._names_component(issue, signature.component))
            invariant_ok = bool(signature.invariant
                                and invariant_family(issue.text) == signature.invariant)
            if category_ok and (component_ok or invariant_ok):
                verdict, why = Verdict.KNOWN, (
                    "same class and " + ("component" if component_ok else "invariant"))
            elif component_ok and invariant_ok:
                verdict, why = Verdict.KNOWN, "same component and invariant"
            elif category_ok and signature.category in _NARROW_CLASSES:
                verdict, why = Verdict.KNOWN, "class is excluded wholesale"
            elif category_ok or component_ok:
                verdict, why = Verdict.POSSIBLY_KNOWN, (
                    "same class" if category_ok else "same component")
            else:
                continue
            if _VERDICT_RANK[verdict] > _VERDICT_RANK[best_verdict]:
                best_issue, best_verdict, best_reason = issue, verdict, why
        if best_issue is None:
            return KnownMatch(
                verdict=Verdict.NOVEL,
                reason=(f"no documented issue shares this root cause "
                        f"({len(self.issues)} issue(s) checked)"),
            )
        return KnownMatch(
            verdict=best_verdict,
            score=1.0 if best_verdict is Verdict.KNOWN else 0.5,
            reason=(f"root cause matches documented issue {best_issue.issue_id} "
                    f"({best_reason}): {best_issue.text[:140]}"),
            issue=best_issue,
        )

    @staticmethod
    def _names_component(issue: KnownIssue, component: str) -> bool:
        if any(_normalise_component(asset) == component for asset in issue.assets):
            return True
        if component in set(tokens(issue.text)):
            return True
        return bool(re.search(rf"(?<![a-z0-9]){re.escape(component)}(?![a-z0-9])",
                              issue.text.lower()))

    def _score(self, issue: KnownIssue, hay: tuple[str, ...], category: str,
               asset: str) -> float:
        needle = issue.match_tokens
        if not needle:
            return 0.0
        nset, hset = set(needle), set(hay)
        if not (nset & hset):
            return 0.0
        if phrase_in(needle, hay):
            score = 1.0
        else:
            # How much of the documented issue the candidate restates. The
            # longest common *run* catches a reworded tail; the shared-term
            # count catches reordering. No Jaccard term: a candidate is
            # normally longer than the issue, and penalising its extra words
            # would hide exactly the match we are looking for.
            shared = max(float(_lcs(needle, hay)), 0.8 * len(nset & hset))
            score = shared / len(needle)
        candidate_class = _classify(f"{category} {issue_category_hint(hay)}")
        if category and issue.category and _classify(category) == issue.category:
            candidate_class = issue.category
        if issue.category and candidate_class == issue.category:
            if issue.category in _NARROW_CLASSES:
                score = max(score, 0.80)
            else:
                score = max(score, 0.50)
        if asset and asset.lower() in issue.text.lower():
            score = min(1.0, score + 0.10)
        return score

    def screen(self, items: Iterable[str]) -> list[tuple[str, KnownMatch]]:
        """Check a batch of hypotheses before any of them is worked on."""
        return [(item, self.match(item)) for item in items]

    def exclusions(self, items: Iterable[str]) -> list[tuple[str, KnownMatch]]:
        """Only the items the corpus documents as already known."""
        return [(item, m) for item, m in self.screen(items) if m.excluded]

    # -- persistence ------------------------------------------------------ #

    def to_dict(self) -> dict:
        return {
            "program": self.program,
            "version": self.version,
            "built_at": self.built_at or utcnow(),
            "sources": list(self.sources),
            "issues": [issue.to_dict() for issue in self.issues],
        }

    @classmethod
    def from_dict(cls, data: dict) -> "KnownIssueCorpus":
        return cls(
            program=str(data.get("program", "")),
            issues=[KnownIssue.from_dict(i) for i in data.get("issues", ())],
            sources=[dict(s) for s in data.get("sources", ())],
            built_at=str(data.get("built_at", "")),
            version=int(data.get("version", 1) or 1),
        )

    def save(self, path: str | Path) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        if not self.built_at:
            self.built_at = utcnow()
        target.write_text(json.dumps(self.to_dict(), indent=2) + "\n", encoding="utf-8")
        return target

    @classmethod
    def load(cls, path: str | Path) -> "KnownIssueCorpus":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError(f"{path}: not a known-issue corpus")
        return cls.from_dict(data)

    # -- reporting -------------------------------------------------------- #

    def summary(self) -> dict:
        by_status: dict[str, int] = {}
        by_category: dict[str, int] = {}
        for issue in self.issues:
            by_status[issue.status] = by_status.get(issue.status, 0) + 1
            key = issue.category or "uncategorised"
            by_category[key] = by_category.get(key, 0) + 1
        return {
            "program": self.program,
            "issues": len(self.issues),
            "documents": len(self.sources),
            "by_status": by_status,
            "by_category": by_category,
            "built_at": self.built_at,
        }

    def __len__(self) -> int:
        return len(self.issues)
