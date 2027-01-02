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
import math
import re
from dataclasses import dataclass, field
from enum import Enum
from functools import cached_property, lru_cache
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
_BULLET = re.compile(
    r"^\s*(?:[-*+\u2022\u00b7\u2013\u2014]|\d+[.)])\s*(.*\S)\s*$"
)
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
    # A program that publishes its register of accepted findings calls it a
    # "known risks" page. Without these the register itself was never opened and
    # every entry on it read as novel work.
    "known risk", "known risks", "known-risk", "known risks and",
)

#: Heading words that name a *process* rather than a list of issues. "Duplicate
#: reports" is how a program splits a reward, and "What formal verification
#: covers" lists proofs; neither is a known issue, and treating them as one put a
#: reward formula and a theorem list into the exclusion corpus.
_PROCESS_WORDS = (
    "report", "submission", "reward", "payment", "compensation", "eligibility",
    "fee", "process", "how we", "safe harbor", "formal verification",
)
#: Words that mark a heading as a history of issues even when it also names a
#: process ("Previously reported", "Known risks", "Already disclosed").
_HISTORY_WORDS = ("known", "previously", "prior", "past", "already", "disclosed")

#: A documented-issue register numbers its entries (``V4-18``, ``SA-21``,
#: ``TOB-7``, ``ND-SQD1-M1``). Every segment after the first must end in a digit,
#: which keeps a version string, a date and a word that merely contains a hyphen
#: out.
_ENTRY_ID = r"[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)*-[A-Z0-9-]*\d"
#: An id and its title are often glued by the HTML->text reduction
#: (``V4-18Spending-limit members...``), so an entry starts at the id boundary
#: rather than at whitespace. The glued form needs two characters of prefix: one
#: is ambiguous with the last letter of the word before it (``consensus`` +
#: ``SA-01`` reads as ``...s`` + ``A-01``).
_ENTRY_GLUED = re.compile(
    r"[A-Z][A-Z0-9]{1,7}(?:-[A-Z0-9]+)*-[A-Z0-9-]*\d(?=[A-Z])"
)
_ENTRY_HEAD = re.compile(rf"^({_ENTRY_ID})(?=[A-Z]|\s|$|[,;])")
#: An audit register prints the vendor before the id (``Certora H-01``), or an
#: id with no hyphen at all (``Neodyme MPL2``).
_ENTRY_TAIL = re.compile(rf"^\S+\s+(?P<id>{_ENTRY_ID}|[A-Z]{{2,4}}\d+)$")
#: Where one inline cell ends and the next begins.
_CELL_BOUNDARY = re.compile(r"(?<=[a-z])(?=[A-Z])|(?<=[.!?])(?=[A-Z])")
#: A page that lists its known risks as quoted titles glues them into one
#: paragraph ("...the threshold change"V4-09 / SA-10 ->"The config authority...").
_QUOTED_ITEM = re.compile(
    r"(?<=[\u201d\u2019\"'])(?=[\u201c\u2018\"'])|(?<=\u2192)(?=[\u201c\u2018\"'])"
)


def _split_entries(body: str) -> list[str]:
    """Split a run-on register line at each entry id.

    The id is glued to the end of the previous entry's text and to the start of
    its own title, so the boundary is found on the id itself. A match moves left
    over an uppercase run while the longer id is still valid, or ``TOB-7`` is
    read as ``OB-7``.
    """
    starts: list[int] = []
    for match in _ENTRY_GLUED.finditer(body):
        start = match.start()
        while (start > 0 and body[start - 1].isupper()
               and _ENTRY_GLUED.match(body, start - 1)):
            start -= 1
        if not starts or start > starts[-1]:
            starts.append(start)
    if not starts:
        return [body]
    bounds = starts + [len(body)]
    return [part for part in
            (body[a:b] for a, b in zip([0] + starts, bounds)) if part.strip()]


#: The severity / status / category cells printed beside an entry. They say what
#: state an entry is in, not what it is about, so a line that is *only* one of
#: them is not part of the entry's wording.
_ENTRY_METADATA = frozenset({
    "critical", "high", "medium", "low", "info", "informational", "medium/high",
    "not rated", "not a defect", "recommendation", "undetermined", "open",
    "accepted", "by design", "fixed", "partly fixed", "open / partly fixed",
    "misconfiguration", "documented behavior", "documented behaviour",
    "requires member consensus", "social engineering", "finding", "severity", "fix",
})


#: An audit publishes its findings under a plain-text heading ("4 Findings",
#: "03 | Vulnerabilities", "Detailed Findings"); the PDF->text reduction leaves
#: it without markdown markers, so the markdown heading matcher never saw it and
#: every audit corpus came back empty. Only an *audit* document is read this
#: way: in a policy, "Findings" is not a register of known issues.
_AUDIT_HEADING = re.compile(
    # The section number a vendor prints before the heading ("03 Findings",
    # "03 | Vulnerabilities", "03 — Findings"). The separator is an em or en
    # dash as often as a pipe, and requiring a pipe lost the whole OtterSec
    # register.
    r"^\s*(?:\d{1,2}\s*(?:[|.]|[\u2013\u2014-])?\s*)?"
    r"(?P<title>(?:(?:detailed|general|main|security|audit)\s+)?"
    # "Findings in Detail" (Sec3) qualifies after the noun, not before it.
    r"(?:(?:findings|vulnerabilities)(?:\s+summary)?(?:\s+in\s+detail)?"
    r"|issues\s+(?:discovered|found)"
    # A three-column "Issue | Impact | Status" table is a register too.
    r"|issues?\s+impact\s+status))"
    # An audit summary qualifies the heading ("Findings and their status"); the
    # line still names a register and the qualification is not a rejection cue.
    r"(?:\s+(?:and|&)\s+(?:their|its)\s+status)?"
    # A table-of-contents entry glues its page number to the heading
    # ("Findings 5"); it is still the register's name.
    r"(?:\s+\d{1,3})?"
    r"\s*$",
    re.I,
)
#: A heading that names a taxonomy, an appendix or a process is not a list of
#: issues: "A. Vulnerability Categories" describes classes, "Fix Review Results"
#: reports on fixes, and "Scope" bounds the engagement.
#: A section number a vendor prints before a heading ("4. Findings"). It is
#: also what a numbered list item looks like, so it is only consulted where the
#: heading text itself already reads as an audit's findings section.
_SECTION_NUMBER = re.compile(r"^\s*\d{1,2}(?:\.\d{1,2})*\.?\s+\S")

_AUDIT_HEADING_REJECT = (
    "categor", "appendix", "methodolog", "taxonomy", "rating", "classification",
    "criteria", "fix review", "recommendation", "timeline", "scope", "about",
)
#: The cell labels a register prints after an entry's title.
_TITLE_END_LABEL = re.compile(
    r"\b(?:Severity|Impact|Affected Component|Status|Description)\b")
#: A lettered heading ends an audit's findings list ("A. Vulnerability
#: Categories", "C | About the auditors"). A *numbered* line does not: an audit
#: numbers its exploit-scenario steps the same way it numbers a finding, and
#: closing on those truncated the register after the first finding that had a
#: scenario.
_AUDIT_SECTION_HEADING = re.compile(r"^\s*[A-Z]\.\s+\S")
#: A numbered heading inside an audit's findings section starts one entry
#: ("4. Functions invariant and invalidate_prior_transactions called in wrong
#: order"). Trail of Bits numbers its findings and prints the id in the body.
_AUDIT_ENTRY_HEADING = re.compile(r"^\s*\d{1,2}(?:\.\d{1,2})*\.?\s+(?P<title>[A-Z][^\n]{4,140})$")
#: Sec3 brackets the audit id ("[M-01] Title") and prints the severity and the
#: status inline, after the title. The bracketed id is itself the identity, so
#: no severity line is required: the "Findings in Detail" section prints none.
_AUDIT_BRACKET_ENTRY = re.compile(
    r"^\s*\[(?P<id>[CHMLI]-\d+)\]\s*(?P<title>[^\n]{3,160})$")
#: OtterSec prints the id alone on its line and the severity directly under it.
_AUDIT_ID_LINE = re.compile(r"^\s*(?P<id>[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)*-\d+)\s*$")
#: A vendor that writes the id at the head of its title with no hyphen
#: ("H01: Misinterpreted total_aum_diff sign in reserves check will allow ...").
#: The title wraps, and the severity is a labelled rating block below it rather
#: than a word under the heading, so the id is the only reliable marker.
_AUDIT_ENTRY_ID_PREFIX = re.compile(
    r"^\s*(?P<id>[CHMLIE]\d{1,3}):\s*(?P<title>\S.+)$")
#: A line that opens with a severity word is the evidence that the line above it
#: is a finding rather than an exploit-scenario step.
_AUDIT_SEVERITY_WORD = re.compile(
    r"^(?:critical|high|medium|low|info(?:rmational)?)\b", re.I)
#: The severity and status a summary table prints at the end of the title line.
_AUDIT_INLINE_TAIL = re.compile(
    r"\s+(?:critical|high|medium|low|info(?:rmational)?)"
    r"\s+(?:resolved|acknowledged|fixed|mitigated|unresolved|open)\s*$", re.I)
#: The severity half of that tail. It is dropped from the title because every
#: Medium finding would otherwise share the token "medium"; the *status* is kept
#: because the corpus reports it and the matcher already ignores state words.
_AUDIT_INLINE_SEVERITY = re.compile(
    r"(?:^|\s)(?:critical|high|medium|low|info(?:rmational)?)"
    r"(?=\s+(?:resolved|acknowledged|fixed|mitigated|unresolved|open)\s*$)", re.I)
#: A PDF leaves the severity and status cells glued and doubled
#: ("CRITICALCRITICAL RESOLVEDRESOLVED"). That is metadata, not wording, but it
#: carries the entry's status, so it is normalised rather than discarded.
_AUDIT_SEVERITY_LINE = re.compile(
    r"^(?:(?:critical|high|medium|low|info(?:rmational)?)\s*)+"
    r"(?:(?:resolved|acknowledged|fixed|mitigated|unresolved|open)\s*)+$", re.I)
#: The doubling itself: one token printed twice by the text reduction.
_DOUBLED_CELL_WORD = re.compile(
    r"\b(critical|high|medium|low|informational|info|resolved|acknowledged|fixed"
    r"|mitigated|unresolved|open)\1\b", re.I)


def _undouble(text: str) -> str:
    """Collapse a cell the PDF reduction printed twice ("HIGHHIGH")."""
    return _DOUBLED_CELL_WORD.sub(lambda match: match.group(1), text)


#: A table-of-contents line prints the id, a title and the page number
#: ("OS-EXF-ADV-00 | Lack of SY Program Verification 8"). It names the same
#: finding the body prints in full, so reading it as well duplicated every
#: entry and glued the page number into the wording.
_AUDIT_TOC_ROW = re.compile(rf"^\s*{_ENTRY_ID}\s*[|:]\s*\S.*\s+\d{{1,3}}\s*$")
#: The page furniture a reduction repeats in the middle of a register: a
#: copyright line and a "5 / 38" folio.
_AUDIT_PAGE_NOISE = re.compile(
    r"\s*\u00a9\s*\d{4}.*$"          # "© 2026 Otter Audits LLC. All Rights ..."
    r"|\s*\d{1,3}\s*/\s*\d{1,3}\s*$"  # "5 / 38"
)



#: An audit that numbers each finding in several parts ("2.1.1 Potential DoS in
#: function batch_withdraw()"). The single-part form above does not match it, and
#: BlockSec writes every report this way.
_AUDIT_ENTRY_MULTI = re.compile(
    r"^\s*(?P<id>\d{1,2}(?:\.\d{1,2})+)\s+(?P<title>[A-Z][^\n]{3,160})$")
#: The label an audit prints on the line immediately under a finding's title.
_AUDIT_ENTRY_METADATA = re.compile(
    r"^\s*(?:Severity|Status|Introduced by|Impact)\b", re.I)
#: A PDF code listing labels its ranges ("L21C5-L37C6"); that is a source
#: range, not a finding id, and taking it made a code excerpt a known issue.
_CODE_RANGE_ID = re.compile(r"^L\d+C\d+-L\d+C\d+$")
#: The finding id printed inside an entry ("Finding ID: TOB-SQUADS-4").
_FINDING_ID_LABEL = re.compile(
    r"^\s*finding\s*id\s*[:#]?\s*(?P<id>" + _ENTRY_ID + r")\s*$", re.I
)


def _opens_audit_findings(title: str) -> bool:
    """Whether a plain-text heading opens an audit's list of findings."""
    if not _AUDIT_HEADING.match(title):
        return False
    return not any(word in title for word in _AUDIT_HEADING_REJECT)


def _structured_audit_entries(text: str) -> list[str]:
    """Findings numbered by their own heading and labelled on the line below it.

    A PDF-reduced audit prints one finding per section ("2.1.1 Potential DoS in
    function batch_withdraw()") with its ``Severity``/``Status`` on the next line,
    and the register heading ("4 Findings") does not always survive the reduction,
    so the section never opened and the whole report read as having no findings.

    The label on the *immediately* following line is what separates a finding from
    its two lookalikes: the table of contents repeats the identical numbered title
    (followed by dots and a page number), and a parent section ("2.1 DeFi
    Security") is followed by its own first child rather than by metadata.
    """
    lines = text.splitlines()
    titles: list[str] = []
    seen: set[str] = set()
    for index, line in enumerate(lines):
        match = _AUDIT_ENTRY_MULTI.match(line)
        if match is None:
            continue
        following = next(
            (row.strip() for row in lines[index + 1:index + 4] if row.strip()), "")
        if not _AUDIT_ENTRY_METADATA.match(following):
            continue
        title = " ".join(match.group("title").split())
        if title and title not in seen:
            seen.add(title)
            titles.append(title)
    return titles


def _opens_known_section(title: str) -> bool:
    """Whether a heading opens a list of documented issues.

    A cue alone is not enough: a heading that also names a process is only a list
    when it names the history too ("Previously reported" yes, "Duplicate reports"
    no).
    """
    if not any(cue in title for cue in _KNOWN_CUES):
        return False
    if any(word in title for word in _PROCESS_WORDS) and not any(
        word in title for word in _HISTORY_WORDS
    ):
        return False
    return True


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
    r"in v?\d+(?:\.\d+)*|misconfiguration|documented behaviou?r|"
    r"requires member consensus|social engineering|not a defect|not rated|"
    r"recommendation|undetermined|partly fixed|medium/high)\b",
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

    def normalise(raw: str) -> str:
        word = raw.strip("._-")
        if not word or word in _STOPWORDS:
            return ""
        if len(word) > 3 and word.endswith("s") and not word.endswith("ss"):
            word = word[:-1]
        return word

    for raw in _TOKEN.findall(text.lower()):
        # "spending-limit" and "spending limit" are one term: a program writes
        # it both ways on one page. The parts replace the compound, because
        # keeping both leaves a needle term no spaced candidate can match.
        # De-duplication is per token, so a word the text repeats stays
        # repeated -- the contiguous run is what tells a restatement apart.
        parts = [p for p in re.split(r"[._-]+", raw) if len(p) > 1]
        seen: list[str] = []
        for candidate in (parts or [raw]):
            word = normalise(candidate)
            if word and word not in seen:
                seen.append(word)
        out.extend(seen)
    return tuple(out)


def phrase_in(needle: Iterable[str], hay: Iterable[str]) -> bool:
    """True if ``needle`` occurs as a contiguous run inside ``hay``."""
    n = list(needle)
    h = list(hay)
    if not n or len(n) > len(h):
        return False
    return any(h[i:i + len(n)] == n for i in range(len(h) - len(n) + 1))


def _lcs_run(a: tuple[str, ...], b: tuple[str, ...]) -> tuple[str, ...]:
    """The longest common *contiguous* run of tokens, as the run itself."""
    if not a or not b:
        return ()
    best_end, best_len = 0, 0
    previous = [0] * (len(b) + 1)
    for token in a:
        current = [0] * (len(b) + 1)
        for j, other in enumerate(b, 1):
            if token == other:
                current[j] = previous[j - 1] + 1
                if current[j] > best_len:
                    best_end, best_len = j, current[j]
        previous = current
    if not best_len:
        return ()
    return tuple(b[best_end - best_len:best_end])


#: Separates a register entry's headline from the explanation beside it.
_HEADLINE_SEP = " \u2014 "


#: A register id in the text. Case-sensitive, so ``Token-2022`` (a token
#: standard) is not an id and stays a term; an id is matched by citation
#: instead, and left in the tokens it would dominate every score (``V4-18``
#: appears in one entry and nowhere in any candidate).
_ID_TOKEN = re.compile(rf"(?<![A-Za-z0-9])(?:{_ENTRY_ID})(?![A-Za-z0-9])")


@lru_cache(maxsize=4096)
def _match_tokens(text: str) -> tuple[str, ...]:
    # An issue is identified by its headline. The explanation printed beside a
    # register entry is context: a candidate that restates the title exactly was
    # scoring 0.42 because it did not also restate the explanation.
    text = text.split(_HEADLINE_SEP, 1)[0]
    stripped = _ID_TOKEN.sub(" ", text)
    stripped = re.sub(r"\([^)]*\)|\[[^\]]*\]", " ", stripped)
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


#: A markdown table row. A GitBook audit summary publishes its register as a
#: table (``| N9 | Purchased token … | Critical | Fixed |``) rather than as the
#: prose or bullet register the splitter reads, so the whole register was
#: invisible and the corpus reported zero issues for a page listing twenty-three.
_TABLE_ROW = re.compile(r"^\|(?P<cells>.+)\|\s*$")
#: A table's alignment row (``| --- | :--: |``): layout, not an entry.
_TABLE_RULE = re.compile(r"^\|[\s:|-]+\|\s*$")
#: A header cell that names the column carrying an entry's identity. Only a table
#: that declares one is a register: without an id column the first cell is prose,
#: and fencing that off as an identity excludes a candidate that merely shares
#: its words -- the opposite failure, and the harder one to notice.
_TABLE_ID_HEADERS = frozenset({
    "no", "#", "id", "ref", "number", "finding id", "issue id", "finding no",
    "issue no",
})
#: A header cell that describes an entry's state rather than its wording, so it
#: is not the title column.
_TABLE_METADATA_HEADERS = frozenset({
    "severity", "status", "impact", "difficulty", "type", "cvss", "risk",
    "category", "date", "likelihood", "fixed", "state",
})
#: A heading that is only a line of text ("Disclosure Process", "Eligibility").
#: A section opened by such a line has no level, so a following plain heading was
#: read as more content: Onyx's "Out of Scope" section swept in Disclosure
#: Process, Eligibility and Rules of Engagement, and every following paragraph
#: became a "known issue" -- an over-capture that suppresses real work.
_PLAIN_HEADING = re.compile(
    r"^(?:[A-Z][\w'’/()-]*)(?:\s+(?:[A-Z][\w'’/()-]*|of|and|the|for|to|in|on|or|"
    r"a|an|&|with|without)){0,7}$"
)


def _is_plain_heading(line: str) -> bool:
    """Whether an unmarked line looks like a heading rather than prose."""
    line = line.rstrip(":").strip()
    if line.endswith((".", ";", ",", "?", "!")):
        return False
    if " " not in line:
        return line[:1].isupper() and line.isalpha()
    return bool(_PLAIN_HEADING.match(line))


def _table_cells(line: str) -> list[str] | None:
    """The cells of a markdown table row, or ``None`` when the line is not one."""
    match = _TABLE_ROW.match(line.strip())
    if match is None:
        return None
    return [cell.strip() for cell in match.group("cells").split("|")]


def _table_columns(cells: list[str]) -> tuple[int, int] | None:
    """``(id_index, title_index)`` when this header row names an identity column.

    ``None`` means the table is not a register: its first column is prose.
    """
    labels = [cell.lower().rstrip(".:").strip() for cell in cells]
    id_index = next((i for i, label in enumerate(labels)
                     if label in _TABLE_ID_HEADERS), None)
    if id_index is None:
        return None
    title_index = next(
        (i for i in range(id_index + 1, len(cells))
         if labels[i] not in _TABLE_METADATA_HEADERS),
        id_index + 1,
    )
    return id_index, title_index


def _table_entry(cells: list[str], columns: tuple[int, int]) -> str:
    """One register entry from a table row: ``<id>: <title>`` plus its other cells.

    The cells after the title (severity, status) travel with the entry because
    ``_status`` reads them, and ``_match_tokens`` drops them at the headline
    separator so they never widen what a candidate is matched against.
    """
    id_index, title_index = columns
    if id_index >= len(cells) or title_index >= len(cells):
        return ""
    ref, title = cells[id_index].strip(), cells[title_index].strip()
    if not ref or not title or len(tokens(title)) < 2:
        return ""
    rest = [cell for i, cell in enumerate(cells)
            if i not in (id_index, title_index) and cell]
    text = f"{ref}: {title}"
    if rest:
        text += f"{_HEADLINE_SEP}{'; '.join(rest)}"
    return text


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

    Two shapes are read. A *list* is bullets or paragraphs under the heading, and
    every line is an issue. A *register* numbers its entries (``V4-18``,
    ``SA-21``, ``TOB-7``); in a register only the entries are issues, because the
    prose around them describes the register ("Spend authority granted outside
    the proposal process") and would otherwise be excluded as if it were one.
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

    # Lines read since the section opened, each tagged with whether it belongs to
    # a numbered entry. Held until the section closes so a section that turns out
    # to be a register can drop the lines that are not entries.
    pending: list[tuple[str, str]] = []
    entry_ref = ""
    entry_open = False
    entry_parts: list[str] = []
    # The (id, title) columns of the markdown table open in this section, once a
    # header row has named an identity column. Reset with the section, so a stale
    # header never claims a later table's rows.
    table_columns: tuple[int, int] | None = None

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

    def flush_entry() -> None:
        nonlocal entry_ref, entry_open, entry_parts
        if entry_open:
            # A PDF reduction doubles a table cell and repeats its page
            # furniture inside the register; both are artefacts of the
            # conversion, not the program's wording.
            entry_parts[:] = [
                _AUDIT_PAGE_NOISE.sub("", _undouble(part)).strip()
                for part in entry_parts
            ]
            body = " ".join(part for part in entry_parts if part).strip()
            # A register's cells are inline elements, so the reduction glues the
            # title to its description and the description to the status cells
            # ("membersA spending", "limits.Not a defect"). The first boundary is
            # the title/explanation split; every boundary is restored so the
            # tokens are words and not "membersa" or "limits.not".
            # An entry printed over several lines puts its title on the first
            # one and its explanation under it; the title is the identity.
            first = entry_parts[0].strip() if entry_parts else ""
            if len(entry_parts) > 1 and len(tokens(first)) >= 2:
                headline = re.sub(r"\s*[\u2013\u2014]\s*", " ", first).strip()
                rest = " ".join(entry_parts[1:])
                text = (f"{entry_ref}: {headline}" if entry_ref else headline).strip()
                if rest.strip():
                    text += f"{_HEADLINE_SEP}{rest.strip()}"
                if text:
                    pending.append((text, "entry"))
                entry_ref, entry_open, entry_parts = "", False, []
                return
            boundary = _CELL_BOUNDARY.search(body)
            rest_start = boundary.start() if boundary else len(body)
            # A register row prints its cells in order ("<title> Severity Impact
            # Affected Component Status <severity> ..."), and the title ends at
            # the first cell label even when no case change marks it.
            label = _TITLE_END_LABEL.search(body)
            if label is not None and label.start() < rest_start:
                rest_start = label.start()
            headline = body[:rest_start]
            if boundary is not None and len(tokens(headline)) < 2:
                # A title glued to its own first word ("TransactionMessage Not
                # Validated") split into a one-word title, an identity no
                # candidate can be held to. Take the word the title was glued to.
                following = body[boundary.start():].split()
                consumed = 0
                for word in following[:3]:
                    headline = f"{headline} {word}"
                    consumed += 1
                    if len(tokens(headline)) >= 2:
                        break
                rest_start = boundary.start() + len(" ".join(following[:consumed]))
            # The reduction renders a title's own word break as a dash
            # ("Transaction — Message Not Validated"), which is the same string
            # that separates the headline from the explanation. Left in place it
            # cut the title at its first dash and the issue was identified by a
            # single generic word, so every candidate mentioning "transaction"
            # was excluded as a restatement of it.
            headline = re.sub(r"\s*[\u2013\u2014]\s*", " ", headline).strip()
            rest = _CELL_BOUNDARY.sub(" ", body[rest_start:])
            text = (f"{entry_ref}: {headline}" if entry_ref else headline).strip()
            if rest.strip():
                text += f"{_HEADLINE_SEP}{rest.strip()}"
            if text:
                pending.append((text, "entry"))
        entry_ref, entry_open, entry_parts = "", False, []

    def flush_section() -> None:
        nonlocal pending
        if not pending:
            return
        # A section is a register, a bullet list or a set of paragraphs -- not a
        # mixture. Once it numbers its entries, prose around them describes the
        # register; once it lists bullets, a paragraph is commentary. Keeping the
        # stronger shape is what stops "Spend authority granted outside the
        # proposal process" from being excluded as if it were a known issue.
        kinds: tuple[str, ...] = ("entry", "bullet", "para")
        if section_name == "audit":
            # An audit's findings are a register. Prose under the same heading
            # ("we recommend remediation", "rating criteria in Appendix A")
            # describes the report, and taking it as an issue would exclude a
            # candidate that merely shares its words.
            kinds = ("entry",)
        for kind in kinds:
            if any(line_kind == kind for _, line_kind in pending):
                for line, line_kind in pending:
                    if line_kind == kind:
                        add(line, section_name)
                break
        pending = []

    lines = text.splitlines()

    def audit_entry_title(index: int) -> str:
        """The title of the finding heading at ``index``, else ``""``.

        A finding heading is followed by the severity line an audit prints under
        every title. An exploit scenario is numbered the same way, but its steps
        are followed by another step. Four further shapes are read because a
        real corpus of 24 reports used them and produced nothing: a subsection
        number ("4.1 Title", OffsideLabs), a bracketed audit id ("[M-01] Title",
        Sec3) and an id at the head of the title with no hyphen ("H01: Title",
        Adevar Labs).
        """
        line = lines[index].strip()

        def severity_follows() -> bool:
            # The evidence sits under the *heading*, which a PDF reduction wraps:
            # OffsideLabs prints "4.1 Vulnerability in ..." over two lines and
            # only then "Severity: Critical Status: Fixed". Reading the first
            # non-empty line alone found no evidence and dropped the finding.
            for text in lines[index + 1:index + 5]:
                text = text.strip()
                if not text:
                    continue
                if (text.lower().startswith("severity")
                        or _AUDIT_SEVERITY_WORD.match(text) is not None):
                    return True
            return False

        match = _AUDIT_ENTRY_HEADING.match(line)
        if match is not None:
            return match.group("title").strip() if severity_follows() else ""
        bracket = _AUDIT_BRACKET_ENTRY.match(line)
        if bracket is not None:
            title = bracket.group("title")
            if _AUDIT_INLINE_TAIL.search(title):
                title = _AUDIT_INLINE_SEVERITY.sub(" ", title)
            title = _undouble(title.strip())
            return f"[{bracket.group('id')}]: {title}"
        prefixed = _AUDIT_ENTRY_ID_PREFIX.match(line)
        if prefixed is not None:
            return f"{prefixed.group('id')}: {prefixed.group('title').strip()}"
        bare = _AUDIT_ID_LINE.match(line)
        if bare is not None and severity_follows():
            return bare.group("id")
        return ""

    for index, raw in enumerate(lines):
        heading = _HEADING.match(raw)
        if heading:
            level = len(heading.group(1))
            title = heading.group(2).strip().lower()
            flush_entry()
            # An audit's register is also opened by a *markdown* heading
            # ("## Findings and their status"); the plain-text check below never
            # saw it, so a rendered audit opened no section at all.
            opening = _opens_known_section(title) or (
                kind == "audit" and _opens_audit_findings(title))
            if section_open and (level <= section_level or opening):
                flush_section()
                section_open = False
                section_name = ""
                table_columns = None
            if opening:
                section_open = True
                table_columns = None
                section_name = "known" if kind == "policy" else kind
                section_level = level
                inline = re.sub(
                    r"^(known issues?|known bugs?|known risks?)\s*[:\-]\s*", "", title
                )
                if inline and inline != title:
                    for part in re.split(r"[;]", inline):
                        add(part, section_name)
                continue
            continue

        stripped = raw.strip()
        if not stripped:
            continue

        # A plain-text heading, e.g. "Known issues:" on its own line. It must
        # *begin* with the cue: a table cell that happens to contain the word
        # ("...de-duplicated first.") is not a heading, and treating it as one
        # opened a section in the middle of a table.
        bullet_match = _BULLET.match(raw)
        # A vendor numbers its section headings ("4. Findings"), and a number
        # followed by a space is also what a numbered list item looks like, so
        # the register was swallowed as a bullet and the whole report read as
        # having no findings. A section number may only win when the text
        # already reads as an audit's findings heading.
        section_numbered = _SECTION_NUMBER.match(stripped) is not None
        if (kind == "audit" and _opens_audit_findings(stripped.rstrip(":"))
                and (not bullet_match or section_numbered)):
            flush_entry()
            flush_section()
            section_open = True
            table_columns = None
            section_name = "audit"
            # A plain line carries no level: any structured heading ends it.
            section_level = 6
            continue
        plain = stripped.rstrip(":").strip().lower()
        # A heading can wrap across lines ("Out-of-scope" / "items include:").
        # Without the lookahead the register never opened and its two real
        # exclusions were lost with the heading.
        wrapped = ""
        if not stripped.endswith(":") and index + 1 < len(lines):
            following = lines[index + 1].strip()
            if following.endswith(":") and len(following.split()) <= 3:
                wrapped = f"{stripped} {following}".rstrip(":").strip().lower()
        heading_text = wrapped or plain
        if (not bullet_match and (stripped.endswith(":") or wrapped)
                and len(heading_text.split()) <= 6
                and any(heading_text.startswith(cue) for cue in _KNOWN_CUES)):
            flush_entry()
            flush_section()
            section_open = True
            table_columns = None
            section_name = "known" if kind == "policy" else kind
            # A plain line carries no level: any structured heading ends it.
            section_level = 6
            continue

        # A section opened by an unmarked heading has no level either, so a
        # following unmarked heading starts a new section instead of being read
        # as more of this one. A register that is a bare list of short titles has
        # no prose to bound it, so it stays open -- closing on its own entries
        # would lose the whole list.
        if (section_open and section_level == 6 and kind != "audit"
                and not bullet_match and _is_plain_heading(stripped)
                and any(not _is_plain_heading(line) for line, _ in pending)):
            flush_entry()
            flush_section()
            section_open = False
            section_name = ""
            table_columns = None
            continue

        if not section_open:
            continue

        if section_name == "audit" and _AUDIT_TOC_ROW.match(stripped):
            continue

        if section_name == "audit":
            cells = _table_cells(stripped)
            if cells is not None:
                # A markdown table is the register. The header row names the
                # columns; the rule row is layout; every other row is an entry.
                flush_entry()
                if _TABLE_RULE.match(stripped):
                    continue
                header = _table_columns(cells)
                if header is not None:
                    table_columns = header
                    continue
                if table_columns is not None:
                    row = _table_entry(cells, table_columns)
                    if row:
                        pending.append((row, "entry"))
                    continue
            title = audit_entry_title(index)
            if title:
                flush_entry()
                entry_open = True
                entry_parts.append(title)
                continue
            id_label = _FINDING_ID_LABEL.search(stripped)
            if id_label is not None and entry_open:
                entry_ref = id_label.group("id")
                continue

        # A lead-in introduces the list that follows ("... are risks to
        # understand and manage:"), and a cross-reference points at another page
        # ("See known risks ->"). Neither is an issue, and both were being
        # excluded as if they were. The cross-reference test is narrow on
        # purpose: a quoted register item ends in an arrow too.
        if not bullet_match and stripped.endswith(":"):
            continue
        if (not bullet_match and stripped.endswith("\u2192")
                and len(stripped.split()) <= 8
                and stripped.lower().startswith(("see ", "view ", "read ", "more "))):
            continue
        body = bullet_match.group(1) if bullet_match else stripped
        # Sub-headings inside the section ("Out of scope:") close it again.
        # An audit prints the same shape *inside* a finding ("Description:",
        # "Recommendation:"), so there it is part of the entry, not a boundary.
        if section_name == "audit" and _AUDIT_SECTION_HEADING.match(stripped):
            # "A. Vulnerability Categories" ends the register; the findings are
            # the entries above it.
            flush_entry()
            flush_section()
            section_open = False
            continue
        if (section_name != "audit" and not bullet_match
                and len(body.split()) <= 4 and body.endswith(":")):
            flush_entry()
            flush_section()
            section_open = False
            continue

        for chunk in _split_entries(body):
            head = _ENTRY_HEAD.match(chunk)
            tail = None if head else _ENTRY_TAIL.match(chunk)
            match = head or tail
            if match is not None:
                ref = match.group(1) if head else match.group("id")
                if _CODE_RANGE_ID.match(ref):
                    continue
                flush_entry()
                entry_open = True
                entry_ref = ref
                rest = chunk[match.end():].strip() if head else ""
                if rest:
                    entry_parts.append(rest)
                continue
            if entry_open:
                if chunk.lower().strip(" .:") in _ENTRY_METADATA:
                    continue
                if section_name == "audit" and _AUDIT_SEVERITY_LINE.match(chunk.strip()):
                    cell = _AUDIT_INLINE_SEVERITY.sub(" ", _undouble(chunk.strip()))
                    entry_parts.append(cell.strip())
                    continue
                entry_parts.append(chunk)
                continue
            for part in _QUOTED_ITEM.split(chunk):
                if part.strip():
                    pending.append((part, "bullet" if bullet_match else "para"))

    flush_entry()
    flush_section()
    if kind == "audit" and not issues:
        # The register heading did not survive the reduction, but the findings are
        # still there, numbered and labelled. Read them by their own shape rather
        # than reporting the report as having none.
        for title in _structured_audit_entries(text):
            issue = KnownIssue(
                text=title,
                section="audit",
                source_url=source_url,
                source_sha256=source_sha256,
            )
            if issue.key and issue.key not in seen:
                seen.add(issue.key)
                issues.append(issue)
    return issues


@dataclass
class KnownIssueCorpus:
    """A program's known issues, with the provenance of every document read."""

    program: str
    issues: list[KnownIssue] = field(default_factory=list)
    sources: list[dict] = field(default_factory=list)
    built_at: str = ""
    version: int = 1

    @cached_property
    def _idf(self) -> dict[str, float]:
        """How distinctive each term is across the corpus."""
        total = len(self.issues)
        frequency: dict[str, int] = {}
        for issue in self.issues:
            for token in set(issue.match_tokens):
                frequency[token] = frequency.get(token, 0) + 1
        return {token: math.log(1.0 + total / (1.0 + count))
                for token, count in frequency.items()}

    # -- construction ---------------------------------------------------- #

    def add_issue(self, issue: KnownIssue) -> bool:
        """Add one issue. Returns False when an identical issue is present."""
        if not issue.key:
            return False
        if any(existing.key == issue.key for existing in self.issues):
            return False
        self.issues.append(issue)
        self.__dict__.pop("_idf", None)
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
        # One shared word is not a restatement: a title that reduced to a single
        # generic word ("transaction") matched every candidate that mentioned it.
        if len(needle) < 2:
            return 0.0
        nset, hset = set(needle), set(hay)
        if not (nset & hset):
            return 0.0
        if phrase_in(needle, hay):
            score = 1.0
        else:
            # How much of the documented issue the candidate restates, weighted
            # by how distinctive each term is: an unweighted count put a novel
            # candidate at 0.50 on "proposal", "execution" and "vault" alone,
            # which is the one band a human has to read. The common *run* is the
            # primary signal (a restatement keeps the order); the shared mass is
            # a weaker fallback for a reordered one. No Jaccard term: a candidate
            # is normally longer than the issue, and penalising its extra words
            # would hide the match we are looking for.
            idf = self._idf
            mass = sum(idf.get(token, 0.0) for token in nset) or 1.0
            shared = sum(idf.get(token, 0.0) for token in nset & hset)
            run = sum(idf.get(token, 0.0) for token in _lcs_run(needle, hay))
            score = max(run, 0.8 * shared) / mass
        candidate_class = _classify(f"{category} {issue_category_hint(hay)}")
        if category and issue.category and _classify(category) == issue.category:
            candidate_class = issue.category
        if (issue.category and candidate_class == issue.category
                and issue.category in _NARROW_CLASSES):
            # A narrow class is excluded wherever it appears ("a program that
            # excludes self-XSS excludes it on every page"). A broad class is
            # not: "missing rate limits on the login endpoint" does not exclude
            # them on the signup endpoint, and a class floor alone put a novel
            # reentrancy candidate in the review band on "proposal" and "vault".
            score = max(score, 0.80)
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
