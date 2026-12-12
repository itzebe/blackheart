"""You.com-powered duplicate / known-issue check for a finding.

The operator's question is simple: *has this exact weakness already been
reported, fixed, or disclosed?* This module answers it with a search, and it is
careful about what a search can and cannot prove.

Statuses (and what each one actually means):

* ``LIKELY_DUPLICATE`` -- a strong match to an existing report/advisory that
  names the same component and class. A **lead**, not a verdict: a human still
  reads the source.
* ``KNOWN_FIXED`` -- a strong match whose text says fixed/patched/resolved, or
  names a CVE/advisory, so the issue may already be closed.
* ``RELATED`` -- a real but weak match (same component or same class).
* ``NO_MATCH`` -- the search ran and returned results, none of which overlapped.
  This is *not* proof the issue is novel.
* ``UNKNOWN`` -- no provider ran, or the search failed. Absence of evidence is
  not evidence of absence, so this is never reported as ``NO_MATCH``.

Everything returned by the provider is untrusted external data. It is carried
with its URL and provider so a human can attribute it, and it is never executed
or treated as an instruction.

The layer is deliberately provider-agnostic: it accepts any object with a
``search(query, *, count, order, allow_fallback, timeout) -> RoutedSearch``
method (the real :class:`~blackheart.intelligence.providers.SearchRouter`, or a
fake in tests).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .providers import (
    DEFAULT_ORDER,
    DEFAULT_TIMEOUT,
    SUBSTANTIVE_PROVIDERS,
    RoutedSearch,
    SearchRouter,
)
from .cache import QueryCache
from .youcom import IntelResult, Source, redact_secrets

#: A match at or above this score is strong enough to call a likely duplicate.
STRONG_SCORE = 0.50
#: A match at or above this score is at least related.
WEAK_SCORE = 0.20

STATUSES = ("LIKELY_DUPLICATE", "KNOWN_FIXED", "RELATED", "NO_MATCH", "UNKNOWN")
#: Public alias used by the package export.
DEDUPE_STATUSES = STATUSES

#: Sources where a security report is more likely to be authoritative.
_AUTHORITATIVE = (
    "github.com", "gitlab.com", "nvd.nist.gov", "cve.org", "cve.mitre.org",
    "immunefi.com", "cert.org", "openzeppelin.com", "consensys.net",
    "trailofbits.com", "halborn.com", "spearbit.com", "code4rena.com",
    "sherlock.xyz", "audits.soliditylang.org",
)

#: Words that suggest a report describes a fix rather than an open issue.
_FIX_WORDS = re.compile(
    r"\b(fixed|patched|resolved|mitigated|remediated|advisory|cve-\d{4}-\d+)\b",
    re.IGNORECASE,
)

#: Generic security words that would otherwise dominate the token overlap.
_STOP = frozenset(
    "a an and are as at be by for from has have in into is it its of on or that "
    "the their this to was were will with vulnerability exploit issue bug report "
    "security vulnerable attacker".split()
)

_CLASS_WORDS = (
    "overflow", "underflow", "reentrancy", "panic", "division", "divide",
    "oracle", "authorization", "access", "precision", "rounding", "slippage",
    "collision", "replay", "denial", "dos", "stale", "decimal", "mismatch",
    "reward", "governance", "frontrun", "sandwich", "signature", "nonce",
)


def _tokens(text: str) -> set[str]:
    return {t for t in re.findall(r"[a-z0-9_]+", (text or "").lower())
            if len(t) >= 3 and t not in _STOP}


def normalise_url(url: str) -> str:
    """A stable URL identity: lowercase host, no tracking params, no fragment."""
    try:
        parts = urlsplit((url or "").strip())
    except ValueError:
        return ""
    if not parts.netloc:
        return ""
    host = parts.netloc.lower().removeprefix("www.")
    query = [(k, v) for k, v in parse_qsl(parts.query)
             if not k.lower().startswith(("utm_", "fbclid", "gclid", "ref"))]
    path = parts.path.rstrip("/") or "/"
    return urlunsplit(("https", host, path, urlencode(query), ""))


def _host(url: str) -> str:
    try:
        return urlsplit(url or "").netloc.lower().removeprefix("www.")
    except ValueError:
        return ""


_GENERIC_SYMBOLS = frozenset("""
add sub mul div mod exp mint burn swap transfer deposit withdraw update set get init
initialize execute process handle call send receive approve allowance claim stake
unstake lock unlock pause unpause upgrade migrate sweep rescue
uint128 uint256 int128 int256 i128 u128 i64 u64 u32 i32 u16 u8 bytes string bool address
""".split())


def _component_candidates(finding: Any) -> list[str]:
    text = str(getattr(finding, "component", "") or getattr(finding, "target", "") or "")
    out: list[str] = []
    for part in text.split(";"):
        part = part.strip()
        head = part
        if "::" in part:
            symbol = part.split("::")[-1].strip().split("(")[0].strip()
            if symbol:
                out.append(symbol)
            head = part.split("::")[0].strip()
        base = head.rsplit("/", 1)[-1]
        base = re.sub(r"\.(go|sol|rs|vy|ts|js|py)$", "", base)
        if base:
            out.append(base)
    return out


def _short_component(finding: Any) -> str:
    """The most distinctive identifier in the component (never a generic word)."""
    for candidate in _component_candidates(finding):
        low = candidate.lower()
        if len(candidate) >= 5 and low not in _GENERIC_SYMBOLS \
                and not re.fullmatch(r"[a-z]*\d+", low):
            return candidate
    return _short_target(finding)


def _contains(text: str, needle: str) -> bool:
    """Word-boundary, case-insensitive containment (so ``Add`` != ``addition``)."""
    if not needle:
        return False
    pattern = r"(?<![a-z0-9])" + re.escape(needle.lower()) + r"(?![a-z0-9])"
    return re.search(pattern, text) is not None


def _finding_text(finding: Any) -> str:
    return " ".join(str(getattr(finding, f, "") or "") for f in (
        "title", "component", "target", "category", "vulnerable_implementation",
        "design_mistake", "why_controls_failed", "consequences", "root_cause"))


def _class_phrase(finding: Any) -> str:
    text = _finding_text(finding).lower()
    hits = [w for w in _CLASS_WORDS if w in text]
    return " ".join(list(dict.fromkeys(hits))[:3]) or "vulnerability"


def _short_target(finding: Any) -> str:
    target = str(getattr(finding, "target", "") or "")
    match = re.search(r"([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)", target)
    if match:
        return match.group(1).split("/")[-1]
    return (target.split("/")[-1].split(" ")[0][:40] or "target")


def build_queries(finding: Any, *, max_queries: int = 3) -> list[str]:
    """The focused queries a duplicate check runs, deduplicated and capped."""
    comp = _short_component(finding)
    cls = _class_phrase(finding)
    target = _short_target(finding)
    title = str(getattr(finding, "title", "") or "").strip()
    candidates = [
        f"{comp} {cls}".strip(),
        f"{target} {comp} exploit OR advisory OR CVE".strip(),
        f"{target} {cls} vulnerability".strip() if cls != "vulnerability"
        else title[:120],
    ]
    out: list[str] = []
    seen: set[str] = set()
    for query in candidates:
        query = " ".join(query.split())
        if query and query.lower() not in seen:
            seen.add(query.lower())
            out.append(query)
    return out[:max_queries]


@dataclass
class DedupeMatch:
    url: str
    title: str
    provider: str
    score: float
    reason: str
    snippets: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"url": self.url, "title": self.title, "provider": self.provider,
                "score": self.score, "reason": self.reason,
                "snippets": list(self.snippets)}


@dataclass
class DedupeResult:
    finding_id: str
    status: str
    searched: bool
    reason: str
    queries: list[str] = field(default_factory=list)
    providers: list[str] = field(default_factory=list)
    matches: list[DedupeMatch] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)

    @property
    def duplicate(self) -> bool:
        return self.status in ("LIKELY_DUPLICATE", "KNOWN_FIXED")

    @property
    def top(self) -> Optional[DedupeMatch]:
        return self.matches[0] if self.matches else None

    def gate_hints(self) -> dict:
        """The two ``bounty gate`` fields this check can inform.

        The gate is still the authority; a search can only *populate* the
        duplicate/known fields, never decide eligibility.
        """
        if self.duplicate and self.top is not None:
            # A strong match means novelty is *not* established. It is recorded
            # as the gate's "possible known issue" marker rather than a URL the
            # novelty gate would read as a clear check; only ``assume_known``
            # turns it into a knowledge claim.
            return {"known_or_fixed": None,
                    "duplicate_check": f"possible known issue: {self.top.url}"}
        substantive = bool(set(self.providers) & SUBSTANTIVE_PROVIDERS)
        if self.searched and substantive:
            # NO_MATCH clears novelty; RELATED says "read these sources" but does
            # not block. Either way a substantive provider answered.
            return {"known_or_fixed": None,
                    "duplicate_check": "searched, no strong match"}
        if self.searched:
            # A thin search completed but could not establish novelty; the gate
            # must read that as unchecked, not as a clear result.
            return {"known_or_fixed": None,
                    "duplicate_check": "searched only by thin providers ("
                                       + ", ".join(self.providers) + ")"}
        return {"known_or_fixed": None, "duplicate_check": "not searched"}

    def to_dict(self) -> dict:
        return {
            "finding_id": self.finding_id,
            "status": self.status,
            "searched": self.searched,
            "reason": self.reason,
            "queries": list(self.queries),
            "providers": list(self.providers),
            "matches": [m.to_dict() for m in self.matches],
            "limitations": list(self.limitations),
            "gate": self.gate_hints(),
        }

    def to_markdown(self) -> str:
        lines = [f"# Dedupe check: {self.finding_id}", "",
                 f"- status: **{self.status}**",
                 f"- searched: {self.searched}",
                 f"- reason: {self.reason}",
                 f"- queries: {', '.join(self.queries) or '(none)'}",
                 f"- providers: {', '.join(self.providers) or '(none)'}"]
        if self.matches:
            lines += ["", "## Matches"]
            for match in self.matches:
                lines.append(f"- **{match.score:.2f}** [{match.title or match.url}]({match.url}) "
                             f"— {match.provider}; {match.reason}")
        if self.limitations:
            lines += ["", "## Limitations"] + [f"- {item}" for item in self.limitations]
        return "\n".join(lines) + "\n"


def _search(searcher: Any, cache: Optional[QueryCache], query: str, *,
            count: int, order: tuple[str, ...], allow_fallback: bool,
            timeout: int, require_substantive: bool = False) -> RoutedSearch:
    if cache is not None:
        key = QueryCache.key(query, count=count, order=order,
                             allow_fallback=allow_fallback)
        hit = cache.get(key)
        # A cached answer from a thin provider is not an answer to a novelty
        # question: it was produced when the substantive provider was down, and
        # serving it again would hide the outage behind a fresh timestamp.
        # A failed request is not an answer: serving it again would report a
        # past outage as the current result. A thin answer is not an answer to a
        # novelty question. Both are re-searched.
        if hit is not None and (not hit.ok or (
                require_substantive and hit.provider not in SUBSTANTIVE_PROVIDERS)):
            hit = None
        if hit is not None:
            return RoutedSearch(ok=hit.ok, provider=hit.provider or "cache",
                                result=hit,
                                attempts=[{"provider": hit.provider or "cache",
                                           "cached": True, "ok": hit.ok}])
    try:
        routed = searcher.search(query, count=count, order=order,
                                 allow_fallback=allow_fallback, timeout=timeout)
    except Exception as exc:  # a provider failure is data, not a crash
        error = redact_secrets(str(exc))
        failure = IntelResult(operation="search", ok=False, error=error,
                              query=query)
        return RoutedSearch(ok=False, provider="", result=failure,
                            attempts=[{"provider": "", "ok": False, "error": error}])
    if cache is not None and routed.ok and routed.result is not None:
        cache.put(QueryCache.key(query, count=count, order=order,
                                 allow_fallback=allow_fallback), routed.result)
    return routed


def cached_search(searcher: Any, cache: Optional[QueryCache], query: str, *,
                  count: int = 10, order: tuple[str, ...] = DEFAULT_ORDER,
                  allow_fallback: bool = False,
                  timeout: int = DEFAULT_TIMEOUT) -> RoutedSearch:
    """Run one search through the cache (the public wrapper around ``_search``)."""
    return _search(searcher, cache, query, count=count, order=order,
                   allow_fallback=allow_fallback, timeout=timeout)


#: What makes a target/component *identifiable* in a search result: a repository
#: path or a deployed address. A bare contract name is not one.
_IDENTITY = re.compile(r"/|0x[0-9a-fA-F]{6,}")

def score_source(finding: Any, source: Source) -> tuple[float, str]:
    """A deterministic, explainable overlap score for one search result.

    A result that names neither the component nor the target is capped at
    ``RELATED``: generic "integer overflow" material is context, not a duplicate.
    """
    comp = _short_component(finding)
    target = _short_target(finding)
    class_terms = set(_class_phrase(finding).split()) - {"vulnerability"}
    finding_terms = _tokens(_finding_text(finding))
    text = " ".join([source.url or "", source.title or "",
                     source.description or "", *source.snippets]).lower()
    source_terms = _tokens(text)

    component_hit = _contains(text, comp)
    target_hit = _contains(text, target)
    class_hit = bool(class_terms & source_terms)
    shared = finding_terms & source_terms
    overlap = len(shared) / max(1, len(finding_terms))
    host = _host(source.url)
    authoritative = any(host == d or host.endswith("." + d) for d in _AUTHORITATIVE)

    score = (0.35 * component_hit + 0.25 * target_hit + 0.15 * class_hit
             + 0.15 * min(overlap, 1.0) + 0.10 * authoritative)
    if not (component_hit or target_hit):
        score = min(score, STRONG_SCORE - 0.01)
    # A bare contract name is not an identity: "VulnerableBank" names a different
    # example in a dozen unrelated test corpora, and reading that collision as a
    # duplicate would block a genuine report. A strong duplicate claim needs a
    # repository path or an address to bind it.
    identity = str(getattr(finding, "component", "") or "")
    if not identity.strip():
        identity = str(getattr(finding, "target", "") or "")
    identifiable = bool(_IDENTITY.search(identity))
    if not identifiable:
        score = min(score, STRONG_SCORE - 0.01)

    reasons = []
    if component_hit:
        reasons.append(f"component '{comp}' named")
    if target_hit:
        reasons.append(f"target '{target}' named")
    if class_hit:
        reasons.append("class " + ",".join(sorted(class_terms & source_terms)))
    if shared:
        reasons.append(f"{len(shared)} shared term(s)")
    if authoritative:
        reasons.append("authoritative source")
    return round(score, 3), "; ".join(reasons) or "no overlap"


def check_duplicate(finding: Any, *, searcher: Any = None,
                    cache: Optional[QueryCache] = None, count: int = 8,
                    max_queries: int = 3, allow_fallback: bool = True,
                    order: tuple[str, ...] = DEFAULT_ORDER,
                    timeout: int = DEFAULT_TIMEOUT) -> DedupeResult:
    """Search for an existing report of this finding and classify the result."""
    router = searcher if searcher is not None else SearchRouter()
    finding_id = str(getattr(finding, "finding_id", "") or "finding")
    queries = build_queries(finding, max_queries=max_queries)

    by_url: dict[str, DedupeMatch] = {}
    providers: set[str] = set()
    searched = False
    failures: list[str] = []

    for query in queries:
        routed = _search(router, cache, query, count=count, order=order,
                         allow_fallback=allow_fallback, timeout=timeout,
                         require_substantive=True)
        result = routed.result
        if result is not None and result.ok:
            searched = True
            providers.add(routed.provider or result.provider or "unknown")
            for source in result.sources:
                identity = normalise_url(source.url)
                if not identity:
                    continue
                score, reason = score_source(finding, source)
                previous = by_url.get(identity)
                if previous is None or score > previous.score:
                    by_url[identity] = DedupeMatch(
                        url=source.url, title=source.title or source.url,
                        provider=routed.provider or source.provider or "unknown",
                        score=score, reason=reason,
                        snippets=list(source.snippets))
        elif result is not None and result.error:
            failures.append(result.error)
        elif not routed.ok:
            failures.append("no provider returned a result")

    matches = sorted(by_url.values(), key=lambda m: m.score, reverse=True)
    limitations = ["A search result is a lead, not a verdict; NO_MATCH is not proof "
                   "the issue is novel."]

    substantive = sorted(providers & set(SUBSTANTIVE_PROVIDERS))
    if not matches:
        if searched and substantive:
            status, reason = "NO_MATCH", "search ran; no result overlapped the finding"
        elif searched:
            # An entity API answering "nothing" is not evidence about prior
            # reports. Say so instead of converting a thin search into novelty.
            status = "UNKNOWN"
            reason = ("searched only by providers that do not index vulnerability "
                      "reports (" + ", ".join(sorted(providers)) + "); this is "
                      "UNKNOWN, never NO_MATCH")
            limitations.append(
                "Only thin providers answered; no substantive provider ("
                + ", ".join(sorted(SUBSTANTIVE_PROVIDERS)) + ") completed a search.")
        else:
            status = "UNKNOWN"
            reason = "no search completed" + (": " + "; ".join(failures[:3]) if failures else "")
            limitations.append("No provider ran, so this is UNKNOWN, never NO_MATCH.")
    else:
        strong = [m for m in matches if m.score >= STRONG_SCORE]
        if strong:
            top = strong[0]
            if _FIX_WORDS.search(" ".join([top.title, *top.snippets])):
                status = "KNOWN_FIXED"
                reason = f"strong match that names a fix/advisory: {top.url}"
            else:
                status = "LIKELY_DUPLICATE"
                reason = f"strong match to an existing report: {top.url}"
        elif any(m.score >= WEAK_SCORE for m in matches):
            status = "RELATED"
            reason = "weak overlap with existing material; read the sources"
        elif substantive:
            status, reason = "NO_MATCH", "search ran; no result overlapped the finding"
        else:
            status = "UNKNOWN"
            reason = ("searched only by providers that do not index vulnerability "
                      "reports (" + ", ".join(sorted(providers)) + "); this is "
                      "UNKNOWN, never NO_MATCH")
            limitations.append(
                "Only thin providers answered; no substantive provider ("
                + ", ".join(sorted(SUBSTANTIVE_PROVIDERS)) + ") completed a search.")

    if failures:
        limitations.append(f"{len(failures)} query/queries failed: " + "; ".join(failures[:3]))

    return DedupeResult(
        finding_id=finding_id, status=status, searched=searched, reason=reason,
        queries=queries, providers=sorted(providers), matches=matches,
        limitations=limitations)


def apply_dedupe(record: Any, result: DedupeResult, *,
                 mark_duplicate: bool = False) -> int:
    """Record matched URLs on a finding (``related``, optionally ``duplicate_of``).

    Mutates ``record`` and returns the number of new ``related`` links; the
    caller persists the record. This is the only write path a dedupe check has,
    and it never changes the finding's verdict.
    """
    added = 0
    for match in result.matches:
        if match.url and match.url not in record.related:
            record.related.append(match.url)
            added += 1
    if mark_duplicate and result.top is not None:
        record.duplicate_of = result.top.url
    return added
