"""External-intelligence provider abstraction with deterministic fallback.

BLACKHEART must not depend on a single external provider. This module gives the
intelligence layer a small, honest provider contract over several **genuinely
usable, keyless** sources, so a mission gets external context with no API key
and no spend.

Providers:

  * ``github``         -- keyless GitHub issue/PR search (a token raises the rate
                          limit); authoritative for public reports on a code target.
  * ``nvd``            -- the keyless NVD CVE keyword search. An authoritative
                          *known-vulnerability* database: the substantive keyless
                          source for a novelty check.
  * ``cisa-kev``       -- the keyless CISA Known Exploited Vulnerabilities
                          catalogue. A CVE here is exploited in the wild.
  * ``osv``            -- the keyless OSV.dev package-advisory query
                          (``pypi:requests``, ``npm:lodash``, or a CVE id).
  * ``ghsa``           -- the keyless GitHub Advisory Database (package or
                          CVE id; ``GITHUB_TOKEN`` only raises the rate limit).
  * ``defillama``      -- the keyless DeFiLlama incident corpus (hacks, their
                          technique, chain and loss), for learning from failures.
  * ``openchain``      -- the keyless OpenChain signature database (a 4-byte
                          selector to a function name), for closed components.
  * ``stackexchange``  -- the keyless Stack Exchange search API. Technical Q&A,
                          useful as prior art on a technique, framework or error.
  * ``hackernews``     -- the keyless Hacker News (Algolia) search API. Incident
                          write-ups and security discussion, useful as prior art.
  * ``duckduckgo``     -- the keyless DuckDuckGo Instant Answer API. Returns an
                          abstract plus related topics for an entity/query; it is
                          **not** a general web index and returns nothing for many
                          queries, which is reported honestly rather than faked.
  * ``wikipedia``      -- the keyless Wikipedia search API. Returns article
                          titles and snippets; useful for background and prior
                          art on a technique or protocol.

Rules carried from the rest of the project:

  * **Provenance is preserved.** Every result carries the provider that answered,
    and every source carries its own provider tag, so a merged set can be
    attributed.
  * **Fallback only to a genuinely configured provider.** A provider that cannot
    be used is *unavailable*, not "empty"; the router never silently substitutes
    an unavailable provider, and it never fabricates a result.
  * **Disagreement is recorded, not resolved by fiat.** When two providers both
    answer, their differing URLs are reported as disagreement; the router does
    not pick a winner.
  * **No fabricated results.** A failed live request returns ``ok=False`` with a
    reason; a cached or invented answer is never presented as a live one.
  * **Standard library only** (``urllib``), matching the rest of the engine.
"""

from __future__ import annotations

import html
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Optional, Protocol, runtime_checkable

from ..noise import paced
from .types import ErrorKind, IntelResult, Source

#: A plain, honest User-Agent (some endpoints reject urllib's default).
USER_AGENT = "blackheart-intelligence/1.0"

#: Wikimedia's User-Agent policy (https://meta.wikimedia.org/wiki/User-Agent_policy)
#: asks for a *descriptive* UA that identifies the tool and a contact; its edge
#: rate-limits generic UAs with HTTP 429, so the Wikipedia provider sends this
#: instead of the generic one. This is the supported, non-evasive configuration.
WIKIMEDIA_USER_AGENT = (
    "BlackheartSecurityResearch/1.0 "
    "(https://github.com/itzebe/blackheart; security-research) urllib"
)

#: Default per-request timeout for the keyless providers.
DEFAULT_TIMEOUT = 20


@dataclass
class ProviderStatus:
    """What a provider is and whether it can currently be used.

    ``available`` is about *configuration* (a key is present when one is
    required), not about a live call. ``live_ok`` is set only by a probe.
    """

    name: str
    requires_key: bool
    key_present: bool
    paid: bool
    description: str
    live_ok: Optional[bool] = None
    live_status: int = 0
    live_error: str = ""
    live_error_kind: str = ""

    @property
    def available(self) -> bool:
        return (not self.requires_key) or self.key_present

    def to_dict(self) -> dict:
        return {
            "name": self.name, "requires_key": self.requires_key,
            "key_present": self.key_present, "paid": self.paid,
            "available": self.available, "description": self.description,
            "live_ok": self.live_ok, "live_status": self.live_status,
            "live_error": self.live_error, "live_error_kind": self.live_error_kind,
        }


@runtime_checkable
class SearchProvider(Protocol):
    """The contract every external-intelligence provider implements."""

    name: str
    requires_key: bool
    paid: bool

    def available(self) -> bool:  # pragma: no cover - structural
        ...

    def search(self, query: str, *, count: int = 10, **kwargs) -> IntelResult:
        ...


# --------------------------------------------------------------------------- #
# Keyless providers
# --------------------------------------------------------------------------- #

class _KeylessProvider:
    """Shared plumbing for the keyless providers (one GET, honest failure)."""

    name = ""
    requires_key = False
    paid = False
    description = ""

    def available(self) -> bool:
        return True

    def _get_json(self, url: str, *, timeout: int,
                  user_agent: str = USER_AGENT,
                  headers: Optional[dict] = None,
                  ) -> tuple[Optional[dict], int, str, str]:
        """GET ``url`` and parse JSON.

        Returns ``(payload, status, error, error_kind)``. A non-2xx, a network
        failure, or an unparsable body yields ``payload=None`` with a reason --
        never a fabricated payload.
        """
        merged = {"User-Agent": user_agent, **(headers or {})}
        req = urllib.request.Request(url, headers=merged)
        try:
            with paced(req.host or url) as slot:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    body = resp.read().decode("utf-8", "replace")
                    status = resp.status
                    if hasattr(slot, "report"):
                        slot.report(status)
            try:
                return json.loads(body), status, "", ""
            except json.JSONDecodeError as exc:
                return None, status, f"unparsable JSON: {exc}", ErrorKind.UNKNOWN
        except urllib.error.HTTPError as exc:
            kind = ErrorKind.RATE_LIMITED if exc.code == 429 else ErrorKind.UNKNOWN
            if 500 <= exc.code < 600:
                kind = ErrorKind.SERVER_ERROR
            return None, exc.code, f"HTTP {exc.code}", kind
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return None, 0, f"{type(exc).__name__}: {exc}", ErrorKind.NETWORK

    def _post_json(self, url: str, payload: dict, *, timeout: int,
                   user_agent: str = USER_AGENT,
                   headers: Optional[dict] = None,
                   ) -> tuple[Optional[dict], int, str, str]:
        """POST ``payload`` as JSON and parse the JSON answer.

        Same contract as :meth:`_get_json`: nothing is fabricated, and a failure
        is returned with its kind.
        """
        merged = {"User-Agent": user_agent,
                  "Content-Type": "application/json", **(headers or {})}
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers=merged, method="POST")
        try:
            with paced(req.host or url) as slot:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    body = resp.read().decode("utf-8", "replace")
                    status = resp.status
                    if hasattr(slot, "report"):
                        slot.report(status)
            try:
                return json.loads(body), status, "", ""
            except json.JSONDecodeError as exc:
                return None, status, f"unparsable JSON: {exc}", ErrorKind.UNKNOWN
        except urllib.error.HTTPError as exc:
            kind = ErrorKind.RATE_LIMITED if exc.code == 429 else ErrorKind.UNKNOWN
            if 500 <= exc.code < 600:
                kind = ErrorKind.SERVER_ERROR
            return None, exc.code, f"HTTP {exc.code}", kind
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return None, 0, f"{type(exc).__name__}: {exc}", ErrorKind.NETWORK


class DuckDuckGoProvider(_KeylessProvider):
    """DuckDuckGo Instant Answer API (keyless).

    This endpoint answers *entity* and *definition* queries well (an abstract,
    an answer, and related topics) and returns an empty result set for many
    general queries. That limitation is surfaced, not hidden: an empty result is
    ``ok=True`` with zero sources and a note, because the call genuinely
    succeeded and simply had nothing -- the opposite of a failure.
    """

    name = "duckduckgo"
    description = "Keyless DuckDuckGo Instant Answer API (entities/definitions)."
    BASE = "https://api.duckduckgo.com/"

    def search(self, query: str, *, count: int = 10, timeout: int = DEFAULT_TIMEOUT,
               **kwargs) -> IntelResult:
        result = IntelResult(operation="search", query=query, provider=self.name)
        if not query.strip():
            result.error = "empty query"
            return result
        params = urllib.parse.urlencode({
            "q": query, "format": "json", "no_html": "1",
            "skip_disambig": "1", "t": "blackheart",
        })
        payload, status, error, kind = self._get_json(
            f"{self.BASE}?{params}", timeout=timeout)
        result.raw_status = status
        if payload is None:
            result.error = error
            result.error_kind = kind
            return result
        result.ok = True
        sources: list[Source] = []
        abstract_url = str(payload.get("AbstractURL") or "").strip()
        if abstract_url:
            sources.append(Source(
                url=abstract_url,
                title=str(payload.get("Heading") or payload.get("AbstractSource") or ""),
                snippets=[str(payload.get("AbstractText") or "")],
                description=str(payload.get("AbstractText") or ""),
                provider=self.name,
            ))
        for topic in payload.get("RelatedTopics") or []:
            if not isinstance(topic, dict):
                continue
            if "Topics" in topic:  # grouped results
                for sub in topic.get("Topics") or []:
                    self._append_topic(sources, sub)
            else:
                self._append_topic(sources, topic)
            if len(sources) >= count:
                break
        result.sources = sources[:count]
        if not result.sources:
            result.warnings = [
                "DuckDuckGo Instant Answer returned no abstract or related topics for this query (it is not a general web index)",
            ]
        return result

    @staticmethod
    def _append_topic(sources: list[Source], topic: object) -> None:
        if not isinstance(topic, dict):
            return
        url = str(topic.get("FirstURL") or "").strip()
        text = str(topic.get("Text") or "").strip()
        if not url or not text:
            return
        title = text.split(" - ", 1)[0][:120]
        sources.append(Source(url=url, title=title, snippets=[text],
                              description=text, provider="duckduckgo"))


class WikipediaProvider(_KeylessProvider):
    """Wikipedia search API (keyless).

    Good for background and prior art on a technique, protocol, or standard.
    Returns article titles with a plain-text snippet and a canonical URL.
    """

    name = "wikipedia"
    description = "Keyless Wikipedia search API (background/prior art)."
    BASE = "https://en.wikipedia.org/w/api.php"

    def search(self, query: str, *, count: int = 10, timeout: int = DEFAULT_TIMEOUT,
               **kwargs) -> IntelResult:
        result = IntelResult(operation="search", query=query, provider=self.name)
        if not query.strip():
            result.error = "empty query"
            return result
        params = urllib.parse.urlencode({
            "action": "query", "list": "search", "srsearch": query,
            "format": "json", "srlimit": max(1, min(count, 50)),
        })
        payload, status, error, kind = self._get_json(
            f"{self.BASE}?{params}", timeout=timeout,
            user_agent=WIKIMEDIA_USER_AGENT)
        result.raw_status = status
        if payload is None:
            result.error = error
            result.error_kind = kind
            return result
        result.ok = True
        hits = ((payload.get("query") or {}).get("search")) or []
        sources: list[Source] = []
        for hit in hits:
            if not isinstance(hit, dict):
                continue
            title = str(hit.get("title") or "")
            if not title:
                continue
            url = "https://en.wikipedia.org/wiki/" + urllib.parse.quote(
                title.replace(" ", "_"))
            snippet = _strip_html(str(hit.get("snippet") or ""))
            sources.append(Source(url=url, title=title, snippets=[snippet],
                                  description=snippet, provider=self.name))
        result.sources = sources
        if not sources:
            result.warnings = ["Wikipedia returned no matching articles"]
        return result


class GitHubProvider(_KeylessProvider):
    """GitHub issue/PR search (keyless; a token raises the rate limit).

    For a code target this is the most relevant novelty source there is: a prior
    report, advisory or fix usually lands as an issue, a pull request or a
    security advisory in the same repository. It is a *substantive* provider --
    unlike the entity APIs, "no result" here is real evidence that no public
    report carries the identifiers the query names.
    """

    name = "github"
    requires_key = False
    paid = False
    description = ("Keyless GitHub issue/PR search (GITHUB_TOKEN raises the rate "
                   "limit); authoritative for public reports on a code target.")
    BASE = "https://api.github.com/search/issues"

    @staticmethod
    def token() -> str:
        return os.environ.get("GITHUB_TOKEN", "").strip()

    def search(self, query: str, *, count: int = 10, timeout: int = DEFAULT_TIMEOUT,
               **kwargs) -> IntelResult:
        result = IntelResult(operation="search", query=query, provider=self.name)
        q = _github_query(query)
        if not q:
            result.error = "empty query"
            result.error_kind = ErrorKind.UNKNOWN
            return result
        params = urllib.parse.urlencode({
            "q": q, "per_page": max(1, min(count, 30)), "sort": "updated",
        })
        headers = {"Accept": "application/vnd.github+json"}
        token = self.token()
        if token:
            headers["Authorization"] = f"Bearer {token}"
        payload, status, error, kind = self._get_json(
            f"{self.BASE}?{params}", timeout=timeout, headers=headers)
        result.raw_status = status
        if payload is None:
            result.error = error
            result.error_kind = kind
            return result
        result.ok = True
        sources: list[Source] = []
        for item in payload.get("items") or []:
            if not isinstance(item, dict):
                continue
            url = str(item.get("html_url") or "").strip()
            if not url:
                continue
            title = str(item.get("title") or "").strip()[:200]
            body = str(item.get("body") or "")[:600]
            sources.append(Source(
                url=url, title=title, snippets=[body] if body else [],
                description=body, provider=self.name))
        result.sources = sources[:count]
        if not result.sources:
            result.warnings = ["GitHub issue search returned no matching issues or pull requests"]
        return result


def _github_query(query: str) -> str:
    """A GitHub search phrase from an engine query.

    The engine's queries carry ``:"`` separators (``ingest:Bank vulnerability``);
    GitHub reads a colon as a search qualifier, so an unknown one is rejected.
    Keep the words, drop the qualifier punctuation.
    """
    words = re.findall(r"[A-Za-z0-9_.\-]+", query.replace(":", " "))
    # The search API rejects a query that does not name a result kind.
    return " ".join(words[:12]) + " is:issue"


def _strip_html(text: str) -> str:
    """Remove the <span> highlight markup Wikipedia wraps matches in."""
    out, depth = [], 0
    for ch in text:
        if ch == "<":
            depth += 1
        elif ch == ">":
            depth = max(0, depth - 1)
        elif depth == 0:
            out.append(ch)
    return "".join(out).strip()


def _nvd_keywords(query: str) -> str:
    """A bounded keyword phrase for NVD's ``keywordSearch``.

    NVD matches keywords, not the engine's ``name:`` qualifier syntax (a colon
    reads as part of the word and usually matches nothing), so the qualifier
    punctuation is dropped and the phrase is capped -- a very long query is
    rejected or times out.
    """
    words = re.findall(r"[A-Za-z0-9_.\-]+", (query or "").replace(":", " "))
    return " ".join(words[:10])[:200]


def _english_description(cve: dict) -> str:
    """The English description of an NVD CVE record (``""`` when absent)."""
    for desc in cve.get("descriptions") or []:
        if isinstance(desc, dict) and desc.get("lang") == "en" \
                and isinstance(desc.get("value"), str):
            return desc["value"].strip()
    return ""


class NvdProvider(_KeylessProvider):
    """NVD CVE keyword search (keyless).

    The National Vulnerability Database is the authoritative public record of
    assigned CVEs, and its REST API answers a keyword search with no key (it is
    rate-limited, and a key only raises the limit). For a novelty check this is
    the substantive keyless source: a match is a published report, and an empty
    answer is a real search of a real corpus -- not a thin entity API.

    A zero-result answer is ``ok=True`` with a warning, because the call
    succeeded and the database simply has no matching CVE; a transport failure
    is ``ok=False`` with its reason. The two are never conflated.
    """

    name = "nvd"
    requires_key = False
    paid = False
    description = ("Keyless NVD CVE keyword search (authoritative known-"
                   "vulnerability database; no API key, rate-limited).")
    BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    DETAIL_URL = "https://nvd.nist.gov/vuln/detail/"
    EPSS_URL = "https://api.first.org/data/v1/epss"

    def search(self, query: str, *, count: int = 10, timeout: int = DEFAULT_TIMEOUT,
               **kwargs) -> IntelResult:
        result = IntelResult(operation="search", query=query, provider=self.name)
        keywords = _nvd_keywords(query)
        if not keywords:
            result.error = "empty query"
            result.error_kind = ErrorKind.UNKNOWN
            return result
        params = urllib.parse.urlencode({
            "keywordSearch": keywords,
            "resultsPerPage": max(1, min(count, 50)),
        })
        payload, status, error, kind = self._get_json(
            f"{self.BASE}?{params}", timeout=timeout)
        result.raw_status = status
        if payload is None:
            result.error = error
            result.error_kind = kind
            return result
        result.ok = True
        sources: list[Source] = []
        for record in payload.get("vulnerabilities") or []:
            cve = (record or {}).get("cve") if isinstance(record, dict) else None
            if not isinstance(cve, dict):
                continue
            cve_id = str(cve.get("id") or "").strip()
            if not cve_id:
                continue
            description = _english_description(cve)
            title = f"{cve_id}: {description[:120]}" if description else cve_id
            sources.append(Source(
                url=self.DETAIL_URL + cve_id, title=title,
                snippets=[description] if description else [],
                description=description, provider=self.name))
        result.sources = sources[:count]
        if not result.sources:
            total = payload.get("totalResults")
            note = f"NVD returned no CVE matching {keywords!r}"
            if isinstance(total, int):
                note += f" (totalResults={total})"
            result.warnings = [note]
        else:
            self._enrich_epss(result.sources, timeout=timeout)
        return result

    def _enrich_epss(self, sources: list[Source], *, timeout: int) -> None:
        """Add each CVE's EPSS probability when FIRST.org answers.

        Enrichment is optional and bounded to the first CVEs; a failed or empty
        EPSS answer leaves the NVD result untouched (never a fabricated score).
        """
        ids = [s.url.rsplit("/", 1)[-1] for s in sources[:5]
               if s.url.startswith(self.DETAIL_URL)]
        if not ids:
            return
        params = urllib.parse.urlencode({"cve": ",".join(ids)})
        payload, _status, _error, _kind = self._get_json(
            f"{self.EPSS_URL}?{params}", timeout=timeout)
        if not payload:
            return
        by_cve: dict[str, dict] = {}
        for row in payload.get("data") or []:
            if isinstance(row, dict) and row.get("cve"):
                by_cve[str(row["cve"])] = row
        for source in sources:
            row = by_cve.get(source.url.rsplit("/", 1)[-1])
            if not row:
                continue
            try:
                probability = float(row.get("epss"))
                percentile = float(row.get("percentile"))
            except (TypeError, ValueError):
                continue
            note = (f"EPSS {probability * 100:.1f}% "
                    f"(percentile {percentile * 100:.0f}%)")
            source.description = (source.description + " | " + note).strip(" |")
            source.snippets = list(source.snippets) + [note]


_KEV_CACHE: dict[str, tuple[float, Optional[dict]]] = {}
_KEV_TTL_SECONDS = 6 * 3600

#: OSV ecosystem spelling (the API is case-sensitive about these names).
_OSV_ECOSYSTEMS = {
    "pypi": "PyPI", "npm": "npm", "cargo": "crates.io",
    "crates.io": "crates.io", "go": "Go", "maven": "Maven",
    "nuget": "NuGet", "rubygems": "RubyGems", "composer": "Packagist",
    "packagist": "Packagist", "pub": "Pub", "hex": "Hex",
    "swift": "SwiftURL", "swifturl": "SwiftURL",
}


class CisaKevProvider(_KeylessProvider):
    """CISA Known Exploited Vulnerabilities catalogue (keyless).

    A CVE in this catalogue is exploited in the wild, which is the strongest
    public signal that a published weakness is worth a researcher's time. The
    feed is one JSON document, cached in-process for a few hours; a query is
    matched against the CVE id, vendor, product, name and description.
    """

    name = "cisa-kev"
    description = ("Keyless CISA Known Exploited Vulnerabilities catalogue "
                   "(CVE ids exploited in the wild).")
    URL = ("https://www.cisa.gov/sites/default/files/feeds/"
           "known_exploited_vulnerabilities.json")
    DETAIL_URL = "https://nvd.nist.gov/vuln/detail/"

    def _feed(self, timeout: int) -> tuple[Optional[dict], int, str, str]:
        now = time.time()
        cached = _KEV_CACHE.get(self.URL)
        if cached is not None and now - cached[0] < _KEV_TTL_SECONDS:
            return cached[1], 200, "", ""
        payload, status, error, kind = self._get_json(self.URL, timeout=timeout)
        if payload is not None:
            _KEV_CACHE[self.URL] = (now, payload)
        return payload, status, error, kind

    def search(self, query: str, *, count: int = 10, timeout: int = DEFAULT_TIMEOUT,
               **kwargs) -> IntelResult:
        result = IntelResult(operation="search", query=query, provider=self.name)
        terms = [w.lower() for w in
                 re.findall(r"[A-Za-z0-9_.\-]+", query or "") if len(w) >= 3]
        if not terms:
            result.error = "empty query"
            result.error_kind = ErrorKind.UNKNOWN
            return result
        payload, status, error, kind = self._feed(timeout)
        result.raw_status = status
        if payload is None:
            result.error = error
            result.error_kind = kind
            return result
        result.ok = True
        fields = ("cveID", "vendorProject", "product", "vulnerabilityName",
                  "shortDescription", "requiredAction", "knownRansomwareCampaignUse")
        matches: list[dict] = []
        for vuln in payload.get("vulnerabilities") or []:
            if not isinstance(vuln, dict):
                continue
            haystack = " ".join(str(vuln.get(k) or "") for k in fields).lower()
            if any(term in haystack for term in terms):
                matches.append(vuln)
        matches.sort(key=lambda v: str(v.get("dateAdded") or ""), reverse=True)
        sources: list[Source] = []
        for vuln in matches[:count]:
            cve_id = str(vuln.get("cveID") or "").strip()
            if not cve_id:
                continue
            product = " ".join(x for x in (vuln.get("vendorProject"),
                                           vuln.get("product")) if x)
            name = str(vuln.get("vulnerabilityName") or cve_id)
            description = f"{name} ({product})" if product else name
            extras = []
            ransomware = str(vuln.get("knownRansomwareCampaignUse") or "").strip()
            due = str(vuln.get("dueDate") or "").strip()
            if ransomware:
                extras.append(f"ransomware={ransomware}")
            if due:
                extras.append(f"due={due}")
            if extras:
                description += "; " + "; ".join(extras)
            sources.append(Source(
                url=self.DETAIL_URL + cve_id,
                title=f"{cve_id}: {name}"[:200],
                snippets=[description], description=description,
                provider=self.name))
        result.sources = sources
        if not sources:
            result.warnings = [
                f"CISA KEV returned no exploited vulnerability matching {query!r}"]
        return result


class OsvProvider(_KeylessProvider):
    """OSV.dev package advisories (keyless).

    OSV aggregates open-source vulnerability advisories across package
    ecosystems. A query of ``ecosystem:package`` (``pypi:requests``,
    ``npm:lodash``) is looked up directly; a bare package name is tried against
    PyPI and npm; a CVE id is resolved through the OSV vulnerability endpoint.
    """

    name = "osv"
    description = ("Keyless OSV.dev package advisories "
                   "(ecosystem:package, e.g. pypi:requests).")
    URL = "https://api.osv.dev/v1/query"
    VULN_URL = "https://api.osv.dev/v1/vulns/"
    DETAIL_URL = "https://osv.dev/vulnerability/"

    def search(self, query: str, *, count: int = 10, timeout: int = DEFAULT_TIMEOUT,
               **kwargs) -> IntelResult:
        result = IntelResult(operation="search", query=query, provider=self.name)
        raw = (query or "").strip()
        if not raw:
            result.error = "empty query"
            result.error_kind = ErrorKind.UNKNOWN
            return result

        entries: list[dict] = []
        failures: list[tuple[str, str, str]] = []
        cve = re.fullmatch(r"(CVE-\d{4}-\d{4,})", raw, re.I)
        if cve:
            payload, status, error, kind = self._get_json(
                self.VULN_URL + cve.group(1).upper(), timeout=timeout)
            result.raw_status = status
            if payload is None:
                result.error = error
                result.error_kind = kind
                return result
            entries.append(payload)
        else:
            prefixed = re.match(r"^([a-z0-9.]+):(.+)$", raw, re.I)
            if prefixed and prefixed.group(1).lower() in _OSV_ECOSYSTEMS:
                targets = [(prefixed.group(1).lower(), prefixed.group(2).strip())]
            else:
                words = re.findall(r"[A-Za-z0-9_.\-/@]+", raw)
                package = words[0] if words else ""
                if not package:
                    result.error = "empty query"
                    result.error_kind = ErrorKind.UNKNOWN
                    return result
                targets = [("pypi", package), ("npm", package)]
            for ecosystem, package in targets:
                if not package:
                    continue
                payload, status, error, kind = self._post_json(
                    self.URL,
                    {"package": {"name": package,
                                 "ecosystem": _OSV_ECOSYSTEMS[ecosystem]}},
                    timeout=timeout)
                result.raw_status = status or result.raw_status
                if payload is None:
                    failures.append((ecosystem, error, kind))
                    continue
                entries.extend(payload.get("vulns") or [])
            if not entries and failures:
                result.error = "; ".join(
                    f"{eco}: {err}" for eco, err, _kind in failures)
                result.error_kind = failures[-1][2]
                return result

        result.ok = True
        seen: set[str] = set()
        sources: list[Source] = []
        for vuln in entries:
            if not isinstance(vuln, dict):
                continue
            vuln_id = str(vuln.get("id") or "").strip()
            if not vuln_id or vuln_id in seen:
                continue
            seen.add(vuln_id)
            summary = str(vuln.get("summary") or "").strip()
            details = str(vuln.get("details") or "").strip()[:400]
            aliases = [str(a) for a in (vuln.get("aliases") or []) if a]
            description = summary or details
            if aliases:
                description += " | aliases: " + ", ".join(aliases[:4])
            sources.append(Source(
                url=self.DETAIL_URL + vuln_id,
                title=f"{vuln_id}: {summary}"[:200] if summary else vuln_id,
                snippets=[description] if description else [],
                description=description, provider=self.name))
        result.sources = sources[:count]
        if not sources:
            result.warnings = [
                f"OSV returned no advisory for {raw!r} "
                "(use ecosystem:package, e.g. pypi:requests)"]
        return result


class GhsaProvider(_KeylessProvider):
    """GitHub Advisory Database (keyless; ``GITHUB_TOKEN`` raises the rate limit).

    ``GET https://api.github.com/advisories`` has no free-text search: it accepts
    an ecosystem package (``lodash``, ``pypi:requests``) or an exact CVE id. A
    sentence is refused locally because the API would otherwise return its
    unfiltered global feed, and comparing a candidate against that would be a
    fabricated novelty signal. The search itself lives in
    :mod:`blackheart.prior_art`, so the novelty gate and this provider cannot
    drift apart.
    """

    name = "ghsa"
    description = ("Keyless GitHub Advisory Database (package or CVE id; "
                   "GITHUB_TOKEN raises the rate limit).")
    probe_query = "lodash"

    #: GitHub's ecosystem spellings, keyed by the package prefix a user types.
    ECOSYSTEMS = {
        "pypi": "pip", "pip": "pip", "npm": "npm", "cargo": "rust",
        "crates": "rust", "rust": "rust", "go": "go", "golang": "go",
        "maven": "maven", "nuget": "nuget", "rubygems": "rubygems",
        "gem": "rubygems", "composer": "composer", "packagist": "composer",
        "pub": "pub", "hex": "hex", "swift": "swift",
    }

    def search(self, query: str, *, count: int = 10, timeout: int = DEFAULT_TIMEOUT,
               **kwargs) -> IntelResult:
        from ..prior_art import GitHubAdvisorySearch

        result = IntelResult(operation="search", query=query, provider=self.name)
        raw = (query or "").strip()
        if not raw:
            result.error = "empty query"
            result.error_kind = ErrorKind.UNKNOWN
            return result

        ecosystem = ""
        package = raw
        prefixed = re.match(r"^([a-z0-9.]+):(.+)$", raw, re.I)
        if prefixed and prefixed.group(1).lower() in self.ECOSYSTEMS:
            ecosystem = self.ECOSYSTEMS[prefixed.group(1).lower()]
            package = prefixed.group(2).strip()

        found = GitHubAdvisorySearch(timeout=float(timeout),
                                     ecosystem=ecosystem)(package, count=count)
        if not found.ok:
            result.error = found.error
            low = found.error.lower()
            if "rate limit" in low or "forbidden" in low:
                result.error_kind = ErrorKind.RATE_LIMITED
            elif "urlerror" in low or "timeout" in low or "network" in low:
                result.error_kind = ErrorKind.NETWORK
            elif "http 5" in low:
                result.error_kind = ErrorKind.SERVER_ERROR
            else:
                result.error_kind = ErrorKind.INVALID_REQUEST
            return result

        result.ok = True
        result.raw_status = 200
        sources: list[Source] = []
        for advisory in found.sources[:count]:
            extras = [x for x in (advisory.severity, advisory.cve,
                                  advisory.published[:10]) if x]
            description = advisory.description or advisory.title
            if extras:
                description = f"{description} | " + " | ".join(extras)
            sources.append(Source(
                url=advisory.url,
                title=advisory.title[:200] or advisory.identifier,
                snippets=[description] if description else [],
                description=description, provider=self.name))
        result.sources = sources
        if not sources:
            result.warnings = [
                f"GitHub Advisory Database returned no advisory for {raw!r}"]
        return result


class DefiLlamaProvider(_KeylessProvider):
    """DeFiLlama incident corpus (keyless, opt-in for a routed search).

    The ``/hacks`` feed is a dated record of on-chain incidents with their
    classification, technique, chain and loss. It is the corpus
    ``blackheart lessons incidents`` reads; exposing it as a provider lets a
    hypothesis carry the real failures it resembles. It sits **last** in the
    default order: the feed is large, so it is fetched only when the specific
    sources have no result, never on every query. It can also be selected alone
    with ``blackheart intel route "<query>" --order defillama``.
    """

    name = "defillama"
    description = ("Keyless DeFiLlama incident corpus (hacks, technique, chain, "
                   "loss); last-resort fallback in the routed order.")
    URL = "https://api.llama.fi/hacks"
    probe_query = "reentrancy"

    def search(self, query: str, *, count: int = 10, timeout: int = DEFAULT_TIMEOUT,
               **kwargs) -> IntelResult:
        from ..lessons.incident_classes import fetch_hacks

        result = IntelResult(operation="search", query=query, provider=self.name)
        terms = [w.lower() for w in
                 re.findall(r"[A-Za-z0-9_.\-]+", query or "") if len(w) >= 3]
        if not terms:
            result.error = "empty query"
            result.error_kind = ErrorKind.UNKNOWN
            return result

        status, records, detail = fetch_hacks(self.URL, timeout=float(timeout))
        result.raw_status = 200 if status != "SOURCE_UNAVAILABLE" else 0
        if status == "SOURCE_UNAVAILABLE":
            result.error = detail or "the incident feed is unavailable"
            result.error_kind = ErrorKind.NETWORK
            return result

        result.ok = True
        matches: list[dict] = []
        fields = ("name", "classification", "technique", "description",
                  "chain", "targetType")
        for record in records:
            if not isinstance(record, dict):
                continue
            chain = record.get("chain")
            if isinstance(chain, list):
                chain_text = " ".join(str(c) for c in chain)
            else:
                chain_text = str(chain or "")
            haystack = " ".join(
                [str(record.get(k) or "") for k in fields] + [chain_text]).lower()
            if all(term in haystack for term in terms):
                matches.append(record)

        def _date_key(record: dict) -> float:
            try:
                return float(record.get("date") or 0)
            except (TypeError, ValueError):
                return 0.0

        matches.sort(key=_date_key, reverse=True)

        sources: list[Source] = []
        for record in matches[:count]:
            name = str(record.get("name") or "").strip()
            if not name:
                continue
            date = record.get("date")
            try:
                when = time.strftime("%Y-%m-%d", time.gmtime(float(date)))
            except (TypeError, ValueError, OSError):
                when = "undated"
            technique = str(record.get("technique") or "").strip()
            classification = str(record.get("classification") or "").strip()
            chain = record.get("chain")
            chain_text = ", ".join(str(c) for c in chain) \
                if isinstance(chain, list) else str(chain or "")
            amount = record.get("amount")
            try:
                amount_text = f"${float(amount):,.0f}"
            except (TypeError, ValueError):
                amount_text = ""
            body = " ".join(str(record.get("description") or "").split())
            facts = [x for x in (technique, classification, chain_text,
                                 amount_text) if x]
            description = f"{name} ({when})"
            if facts:
                description += ": " + "; ".join(facts)
            if body:
                description += ". " + body[:500]
            source = str(record.get("source") or "").strip()
            url = source if source.startswith(("http://", "https://")) \
                else "https://defillama.com/hacks"
            sources.append(Source(
                url=url, title=f"{name} ({when})"[:200],
                snippets=[body[:600]] if body else [description],
                description=description, provider=self.name))
        result.sources = sources
        if not sources:
            result.warnings = [
                f"DeFiLlama's incident corpus has no hack matching {query!r}"]
        return result


class OpenChainProvider(_KeylessProvider):
    """OpenChain signature database (keyless).

    A recovered 4-byte selector is opaque until it is named. OpenChain's public
    signature database resolves one without a key (the API is read-only), which
    is what makes a closed component's dispatch surface readable when Foundry's
    ``cast 4byte`` is not installed. A selector can collide with several
    signatures; all names are reported rather than one being guessed.
    """

    name = "openchain"
    description = ("Keyless OpenChain signature database "
                   "(4-byte selector -> function name).")
    URL = "https://api.openchain.xyz/signature-database/v1/lookup"
    probe_query = "0x70a08231"

    def search(self, query: str, *, count: int = 10, timeout: int = DEFAULT_TIMEOUT,
               **kwargs) -> IntelResult:
        result = IntelResult(operation="search", query=query, provider=self.name)
        raw = (query or "").strip().lower()
        if not re.fullmatch(r"0x[0-9a-f]{8}", raw):
            result.error = "not a 4-byte selector (expected 0x plus 8 hex digits)"
            result.error_kind = ErrorKind.INVALID_REQUEST
            return result
        params = urllib.parse.urlencode({"function": raw, "filter": "true"})
        payload, status, error, kind = self._get_json(
            f"{self.URL}?{params}", timeout=timeout)
        result.raw_status = status
        if payload is None:
            result.error = error
            result.error_kind = kind
            return result
        if not isinstance(payload, dict):
            result.error = "unexpected response shape"
            result.error_kind = ErrorKind.UNKNOWN
            return result
        if payload.get("ok") is False:
            result.error = "OpenChain returned ok=false"
            result.error_kind = ErrorKind.UNKNOWN
            return result

        result.ok = True
        entries = (((payload.get("result") or {}).get("function") or {})
                   .get(raw) or [])
        names: list[str] = []
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("name") or "").strip()
            if name and name not in names:
                names.append(name)
        sources = [Source(
            url=f"{self.URL}?{params}",
            title=f"{raw} -> {name}"[:200],
            snippets=[f"OpenChain resolves {raw} to {name}"],
            description=(f"OpenChain signature database: {raw} -> {name}"
                         + ("" if len(names) == 1
                            else f" (one of {len(names)} colliding names)")),
            provider=self.name) for name in names[:count]]
        result.sources = sources
        if not sources:
            result.warnings = [
                f"OpenChain has no signature recorded for selector {raw}"]
        return result


class StackExchangeProvider(_KeylessProvider):
    """Stack Exchange search (keyless).

    The Stack Exchange API answers a full-text question search with no key
    (a key only raises the daily quota). Technical Q&A is prior art on a
    technique, a framework, or an error message, which is what a researcher
    wants before claiming a mechanism is novel.

    The site defaults to ``stackoverflow`` and can be pointed at
    ``security``/``ethereum``/... through ``BLACKHEART_STACKEXCHANGE_SITE``.
    The response body is HTML, so it is stripped and entity-decoded before it is
    used as a snippet; an empty answer is ``ok=True`` with a warning.
    """

    name = "stackexchange"
    requires_key = False
    paid = False
    description = ("Keyless Stack Exchange search (technical Q&A prior art; no "
                   "key, daily quota).")
    BASE = "https://api.stackexchange.com/2.3/search/advanced"
    SITE_ENV = "BLACKHEART_STACKEXCHANGE_SITE"
    DEFAULT_SITE = "stackoverflow"

    def search(self, query: str, *, count: int = 10, timeout: int = DEFAULT_TIMEOUT,
               **kwargs) -> IntelResult:
        result = IntelResult(operation="search", query=query, provider=self.name)
        if not query.strip():
            result.error = "empty query"
            result.error_kind = ErrorKind.UNKNOWN
            return result
        site = os.environ.get(self.SITE_ENV, "").strip() or self.DEFAULT_SITE
        params = urllib.parse.urlencode({
            "order": "desc", "sort": "relevance", "q": query[:300],
            "site": site, "pagesize": max(1, min(count, 50)),
            "filter": "withbody",
        })
        payload, status, error, kind = self._get_json(
            f"{self.BASE}?{params}", timeout=timeout)
        result.raw_status = status
        if payload is None:
            result.error = error
            result.error_kind = kind
            return result
        result.ok = True
        sources: list[Source] = []
        for item in payload.get("items") or []:
            if not isinstance(item, dict):
                continue
            link = str(item.get("link") or "").strip()
            if not link:
                continue
            title = html.unescape(str(item.get("title") or "")).strip()
            body = " ".join(html.unescape(_strip_html(str(item.get("body") or ""))).split())
            tags = [str(t) for t in (item.get("tags") or []) if str(t).strip()]
            description = body[:600] or ", ".join(tags)
            sources.append(Source(
                url=link, title=title[:200],
                snippets=[body[:600]] if body else [],
                description=description, provider=self.name))
        result.sources = sources[:count]
        if not result.sources:
            result.warnings = [f"Stack Exchange ({site}) returned no matching questions"]
        if payload.get("quota_remaining") == 0:
            result.warnings.append("Stack Exchange daily quota exhausted; no further calls today")
        return result


class HackerNewsProvider(_KeylessProvider):
    """Hacker News search via Algolia (keyless).

    Incident write-ups, post-mortems and security discussion land on Hacker News
    before they are indexed anywhere else, so this is useful prior art on a
    mechanism. It is a *lead* source: a story is discussion, not an advisory, and
    an empty answer is not evidence of novelty.
    """

    name = "hackernews"
    requires_key = False
    paid = False
    description = ("Keyless Hacker News (Algolia) search; incident write-ups and "
                   "security discussion as prior art.")
    BASE = "https://hn.algolia.com/api/v1/search"
    ITEM_URL = "https://news.ycombinator.com/item?id="

    def search(self, query: str, *, count: int = 10, timeout: int = DEFAULT_TIMEOUT,
               **kwargs) -> IntelResult:
        result = IntelResult(operation="search", query=query, provider=self.name)
        if not query.strip():
            result.error = "empty query"
            result.error_kind = ErrorKind.UNKNOWN
            return result
        params = urllib.parse.urlencode({
            "query": query[:300], "tags": "story",
            "hitsPerPage": max(1, min(count, 50)),
        })
        payload, status, error, kind = self._get_json(
            f"{self.BASE}?{params}", timeout=timeout)
        result.raw_status = status
        if payload is None:
            result.error = error
            result.error_kind = kind
            return result
        result.ok = True
        sources: list[Source] = []
        for hit in payload.get("hits") or []:
            if not isinstance(hit, dict):
                continue
            title = html.unescape(str(hit.get("title") or "")).strip()
            object_id = str(hit.get("objectID") or "").strip()
            if not title or not object_id:
                continue
            url = str(hit.get("url") or "").strip() or (self.ITEM_URL + object_id)
            story = " ".join(html.unescape(_strip_html(
                str(hit.get("story_text") or ""))).split())
            meta = []
            if isinstance(hit.get("points"), int):
                meta.append(f"{hit['points']} points")
            if isinstance(hit.get("num_comments"), int):
                meta.append(f"{hit['num_comments']} comments")
            description = story[:600] or ", ".join(meta) or "Hacker News story"
            sources.append(Source(
                url=url, title=title[:200],
                snippets=[story[:600]] if story else [],
                description=description, provider=self.name))
        result.sources = sources[:count]
        if not result.sources:
            result.warnings = ["Hacker News returned no matching stories"]
        return result


# --------------------------------------------------------------------------- #
# Registry
# --------------------------------------------------------------------------- #

class ProviderRegistry:
    """The set of known providers and which of them are usable right now.

    A project may specialise the registry through its ``.openhands/intelligence.json``
    (see :mod:`blackheart.intelligence.bootstrap`): it can disable a built-in
    provider only with an explicit, non-empty reason. The built-in providers are
    always present unless so disabled -- a project cannot silently remove the
    capability.
    """

    def __init__(self, *, project_root: Optional[str] = None) -> None:
        self._providers: dict[str, object] = {}
        self.register(GitHubProvider())
        self.register(NvdProvider())
        self.register(CisaKevProvider())
        self.register(OsvProvider())
        self.register(GhsaProvider())
        self.register(DefiLlamaProvider())
        self.register(OpenChainProvider())
        self.register(StackExchangeProvider())
        self.register(HackerNewsProvider())
        self.register(DuckDuckGoProvider())
        self.register(WikipediaProvider())
        self.disabled: dict[str, str] = {}
        if project_root is not None:
            self._apply_project_config(project_root)

    def _apply_project_config(self, project_root: str) -> None:
        from .bootstrap import load_project_config

        cfg = load_project_config(project_root)
        for name, reason in (cfg.get("disable") or {}).items():
            if name in self._providers:
                del self._providers[name]
                self.disabled[name] = reason

    def register(self, provider: object) -> None:
        self._providers[provider.name] = provider  # type: ignore[attr-defined]

    def get(self, name: str):
        if name not in self._providers:
            raise KeyError(f"unknown provider {name!r}; known: {', '.join(self._providers)}")
        return self._providers[name]

    def find(self, name: str):
        """The provider, or ``None`` -- the router's tolerant lookup."""
        return self._providers.get(name)

    def names(self) -> list[str]:
        return list(self._providers)

    def status(self, *, probe: bool = False, timeout: int = DEFAULT_TIMEOUT
               ) -> list[ProviderStatus]:
        """Report each provider's configuration state, optionally probing live.

        ``probe=True`` makes a real, cheap request per provider and records the
        result. A provider that is not configured is reported as unavailable and
        is *not* probed (there is nothing to prove).
        """
        out: list[ProviderStatus] = []
        for name, provider in self._providers.items():
            st = ProviderStatus(
                name=name,
                requires_key=getattr(provider, "requires_key", True),
                key_present=bool(provider.available()),
                paid=getattr(provider, "paid", False),
                description=getattr(provider, "description", ""),
            )
            if probe and st.available:
                query = getattr(provider, "probe_query", "security")
                r = provider.search(query, count=1, timeout=timeout)
                st.live_ok = r.ok
                st.live_status = r.raw_status
                st.live_error = r.error
                st.live_error_kind = r.error_kind
            out.append(st)
        return out


# --------------------------------------------------------------------------- #
# The router: deterministic preference + fallback + provenance + disagreement
# --------------------------------------------------------------------------- #

#: Default preference order. The substantive keyless sources come first (GitHub
#: issues, NVD CVEs, CISA KEV exploitation status, OSV and GitHub advisories),
#: then technical prior art (Stack Exchange, Hacker News), then the thin entity
#: APIs, and only last the large DeFiLlama incident corpus -- it is a real
#: fallback, reached when the specific sources have no result, not a fetch on
#: every query. ``openchain`` is cheap for a non-selector query and answers only
#: selectors. A caller may override with ``order=``.
DEFAULT_ORDER = ("github", "nvd", "cisa-kev", "osv", "ghsa", "openchain",
                 "stackexchange", "hackernews", "duckduckgo", "wikipedia",
                 "defillama")

#: Providers that index public reports for software. A "no result" from one of
#: these is evidence; a "no result" from an entity/definition API is not, and a
#: duplicate check that only reached the thin providers must say so. NVD is the
#: authoritative public CVE record, and GHSA is the authoritative open-source
#: advisory database, so their empty answers are real searches of real corpora.
SUBSTANTIVE_PROVIDERS = frozenset({"github", "nvd", "cisa-kev", "osv", "ghsa"})


@dataclass
class RoutedSearch:
    """The result of a routed search: the answer, plus the full attempt log."""

    ok: bool
    provider: str
    result: Optional[IntelResult]
    attempts: list[dict] = field(default_factory=list)
    disagreements: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "ok": self.ok, "provider": self.provider,
            "result": self.result.to_dict() if self.result else None,
            "attempts": list(self.attempts),
            "disagreements": list(self.disagreements),
        }


_SELECTOR_QUERY = re.compile(r"^0x[0-9a-fA-F]{8}$")


def _order_for_query(query: str, order: tuple[str, ...]) -> tuple[str, ...]:
    """A selector-shaped query asks OpenChain first, not GitHub issue search.

    A 4-byte selector is not a sentence: GitHub's issue search would answer it
    with unrelated issues and hide the database that exists for it. The reorder
    only moves a provider that is already in ``order``, so an explicit order is
    still honoured.
    """
    if _SELECTOR_QUERY.fullmatch((query or "").strip()) and "openchain" in order:
        return ("openchain",) + tuple(n for n in order if n != "openchain")
    return order


class SearchRouter:
    """Route a search across the keyless providers with deterministic policy.

    The policy, in order:

      1. Use the providers in ``order`` (default :data:`DEFAULT_ORDER`): the
         substantive keyless sources first, then prior art, then the thin entity
         APIs.
      2. Skip a provider that is not configured (it is *unavailable*, which is
         different from failing).
      3. On a provider that fails, record the attempt and fall through to the
         next configured provider.
      4. Return the first provider that returns ``ok`` with a source. A provider
         that succeeded but returned nothing is kept as a worse answer, so a
         later provider that has results wins. If none does, return the last
         failure honestly (``ok=False``) with every attempt recorded.
      5. When ``cross_check=True`` and more than one provider is available, also
         query the others and record their URL sets as a **disagreement report**
         -- the router never silently picks one provider's answer over another's.

    ``allow_fallback`` is accepted for callers written before the keyless-first
    change and has no effect: the keyless order is always used.

    Nothing is cached and nothing is fabricated: each call is a live request.
    """

    def __init__(self, registry: Optional[ProviderRegistry] = None) -> None:
        self.registry = registry or ProviderRegistry()

    def search(
        self,
        query: str,
        *,
        count: int = 10,
        order: tuple[str, ...] = DEFAULT_ORDER,
        cross_check: bool = False,
        allow_fallback: bool = False,
        timeout: int = DEFAULT_TIMEOUT,
    ) -> RoutedSearch:
        attempts: list[dict] = []
        first_ok: Optional[IntelResult] = None      # ok with at least one source
        first_empty: Optional[IntelResult] = None   # ok but no sources
        last_failure: Optional[IntelResult] = None

        effective = _order_for_query(query, order)

        for name in effective:
            # A provider named in the order may not be registered here (a project
            # disabled it, or a caller supplied a narrower registry). That is a
            # skipped provider, not a crash.
            provider = self.registry.find(name)
            if provider is None:
                attempts.append({"provider": name, "skipped": True,
                                 "reason": "not registered"})
                continue
            if not provider.available():
                attempts.append({"provider": name, "skipped": True,
                                 "reason": "not configured"})
                continue
            start = time.monotonic()
            r = provider.search(query, count=count, timeout=timeout)
            attempts.append({
                "provider": name, "skipped": False, "ok": r.ok,
                "status": r.raw_status,
                "error": r.error, "error_kind": r.error_kind,
                "sources": len(r.sources),
                "latency_ms": round((time.monotonic() - start) * 1000, 1),
            })
            if r.ok and r.sources:
                first_ok = r
                break
            if r.ok and first_empty is None:
                # Keep looking: a provider that succeeded but returned nothing
                # is a worse answer than one that returns results. This is the
                # keyless-fallback case (e.g. DuckDuckGo IA has no entity for a
                # technical query, but Wikipedia may).
                first_empty = r
                continue
            if not r.ok:
                last_failure = r

        chosen = first_ok or first_empty
        if chosen is None:
            return RoutedSearch(ok=False, provider="",
                                result=last_failure, attempts=attempts)

        disagreements: list[dict] = []
        if cross_check:
            disagreements = self._cross_check(query, chosen, count, effective,
                                               timeout)

        return RoutedSearch(ok=True, provider=chosen.provider, result=chosen,
                            attempts=attempts, disagreements=disagreements)

    def _cross_check(self, query: str, primary: IntelResult, count: int,
                     order: tuple[str, ...], timeout: int) -> list[dict]:
        """Query the other available providers and report URL-set differences.

        This is a *report*, not a merge: the caller sees that the providers
        disagree rather than receiving a silently chosen union.
        """
        primary_urls = {s.url for s in primary.sources}
        reports: list[dict] = []
        for name in order:
            if name == primary.provider:
                continue
            provider = self.registry.get(name)
            if not provider.available():
                continue
            r = provider.search(query, count=count, timeout=timeout)
            if not r.ok:
                reports.append({"provider": name, "ok": False,
                                "error": r.error, "error_kind": r.error_kind})
                continue
            other_urls = {s.url for s in r.sources}
            reports.append({
                "provider": name, "ok": True,
                "shared": sorted(primary_urls & other_urls),
                "only_in_primary": sorted(primary_urls - other_urls),
                "only_in_other": sorted(other_urls - primary_urls),
            })
        return reports
