"""Public sources the tactic corpus learns from, fetched read-only and cached.

Every feed is a document or a keyless public API a human can open: the SWC
registry, a disclosure index, a curated vulnerability list, and the newest judged
contest reports. Fetching is GET-only, ETag-aware and cached by URL,
so the second run of ``tactics ingest`` is cheap and an offline host still has
what it learned before.

**A feed that cannot be read is a gap, never "nothing new".**
``SOURCE_UNAVAILABLE`` is reported per feed, the command exits 2, and the corpus
is left as it was.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

from .extract import extract
from .model import Tactic

FRESH = "FRESH"
CACHED = "CACHED"
NOT_MODIFIED = "NOT_MODIFIED"
SOURCE_UNAVAILABLE = "SOURCE_UNAVAILABLE"

USER_AGENT = "blackheart-tactics/1 (+read-only)"
MAX_BYTES = 4_000_000


@dataclass(frozen=True)
class Feed:
    """One public document (or directory listing) to learn from."""

    id: str
    kind: str            # "registry" | "index" | "markdown" | "incidents"
                         # | "catalogue" | "audit-api" | "audit-org"
    url: str
    note: str = ""
    #: For a directory listing: how many entries to read per ingest.
    limit: int = 12
    #: A directory listing: fetch the JSON, then each entry it names.
    listing: bool = False

    def to_dict(self) -> dict:
        return {"id": self.id, "kind": self.kind, "url": self.url,
                "note": self.note, "limit": self.limit, "listing": self.listing}


#: Keyless, public, and each one a document a reader can re-fetch. The registry
#: is read through its directory listing so a new entry is picked up without a
#: code change; the two indexes are single documents.
FEEDS: tuple[Feed, ...] = (
    Feed(
        id="swc-registry",
        kind="registry",
        url="https://api.github.com/repos/SmartContractSecurity/SWC-registry/contents/entries/docs",
        note="the Smart Contract Weakness Classification entries (archived in 2020)",
        limit=37,
        listing=True,
    ),
    Feed(
        id="defi-hacks",
        kind="incidents",
        url="https://raw.githubusercontent.com/SunWeb3Sec/DeFiHackLabs/main/README.md",
        note="a public index of on-chain incidents (names are leads, not mechanisms)",
    ),
    Feed(
        id="not-so-smart-contracts",
        kind="catalogue",
        url="https://raw.githubusercontent.com/crytic/not-so-smart-contracts/master/README.md",
        note="Trail of Bits' curated vulnerable-contract catalogue",
    ),
    Feed(
        id="sherlock-audit",
        kind="audit-api",
        # One keyless request gives the judged report, not a tree of duplicate
        # issue files: the mechanisms contests are paying for now.
        url="https://audits.sherlock.xyz/api/contests?page=1",
        note=("the newest finished public audit competitions: judged findings, "
              "not only names"),
        limit=12,
    ),
)


@dataclass(frozen=True)
class FeedResult:
    feed: str
    status: str
    tactics: int = 0
    detail: str = ""
    sha256: str = ""
    url: str = ""

    def to_dict(self) -> dict:
        return {"feed": self.feed, "status": self.status, "tactics": self.tactics,
                "detail": self.detail, "sha256": self.sha256, "url": self.url}


@dataclass
class IngestReport:
    results: list[FeedResult] = field(default_factory=list)
    tactics: list[Tactic] = field(default_factory=list)
    #: Directed class pairs the documents name, for the corpus to count.
    observations: list = field(default_factory=list)
    retrieved_at: str = ""

    @property
    def unavailable(self) -> tuple[FeedResult, ...]:
        return tuple(r for r in self.results if r.status == SOURCE_UNAVAILABLE)

    def to_dict(self) -> dict:
        return {
            "retrieved_at": self.retrieved_at,
            "feeds": [r.to_dict() for r in self.results],
            "tactics": len(self.tactics),
            "observations": len(self.observations),
            "unavailable": [r.feed for r in self.unavailable],
        }


class FeedCache:
    """Per-URL cache: the body, its ETag and when it was fetched."""

    def __init__(self, root: os.PathLike | str) -> None:
        self.root = Path(root).expanduser()
        self.root.mkdir(parents=True, exist_ok=True)

    def _path(self, url: str) -> Path:
        return self.root / (hashlib.sha256(url.encode("utf-8")).hexdigest()[:32] + ".json")

    def get(self, url: str) -> Optional[dict]:
        path = self._path(url)
        if not path.exists():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return None

    def put(self, url: str, *, body: str, etag: str = "", status: int = 200) -> None:
        self._path(url).write_text(json.dumps({
            "url": url, "body": body, "etag": etag, "status": status,
            "fetched_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }), encoding="utf-8")


def fetch(url: str, cache: FeedCache, *, timeout: float = 20.0,
          offline: bool = False) -> tuple[str, str, str]:
    """``(status, body, detail)``; ``SOURCE_UNAVAILABLE`` when the body is unknown."""
    cached = cache.get(url)
    if offline:
        if cached and cached.get("body"):
            return CACHED, cached["body"], "offline: served from the cache"
        return SOURCE_UNAVAILABLE, "", "offline and not cached"
    headers = {"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"}
    if cached and cached.get("etag"):
        headers["If-None-Match"] = cached["etag"]
    request = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                return SOURCE_UNAVAILABLE, "", f"body larger than {MAX_BYTES} bytes"
            body = raw.decode("utf-8", "replace")
            etag = response.headers.get("ETag", "") or ""
            cache.put(url, body=body, etag=etag,
                      status=int(getattr(response, "status", 200)))
            return FRESH, body, f"{len(body)} bytes"
    except urllib.error.HTTPError as exc:
        if exc.code == 304 and cached and cached.get("body"):
            return NOT_MODIFIED, cached["body"], "not modified since the last ingest"
        return SOURCE_UNAVAILABLE, "", f"HTTP {exc.code}"
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        if cached and cached.get("body"):
            # The network is down but the document is known: say which it is.
            return CACHED, cached["body"], (
                f"network error ({type(exc).__name__}); served from the cache")
        return SOURCE_UNAVAILABLE, "", f"network error ({type(exc).__name__})"


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def _observe_document(body: str, *, document: str, source: str) -> list:
    """The class pairs one document names, per *incident* where it has sections.

    A single index document (the disclosure README) describes hundreds of
    incidents; counting its classes once would make one document support every
    pair it mentions anywhere. Each dated section is its own document, so support
    means "this many incidents named both classes".
    """
    from .extract import _DATED, observe

    headings = list(_DATED.finditer(body))
    if not headings:
        return list(observe(body, document=document, source=source))
    out: list = []
    for index, heading in enumerate(headings):
        start = heading.end()
        end = headings[index + 1].start() if index + 1 < len(headings) else len(body)
        section = f"{heading.group(2)}\n{body[start:end]}"
        stamp = heading.group(1)
        out.extend(observe(section, document=f"{document}#{stamp}",
                           source=source))
    return out


def _spread(paths: list[tuple[str, str, str]], limit: int) -> list[tuple[str, str, str]]:
    """Take a few findings from each repository/severity directory, not the first N.

    A judging repository groups findings by duplicate class (`001-M/`, `002-M/`),
    and the first directory is often twenty copies of one bug. Reading the first
    N paths would teach one class and call it an audit corpus. Round-robin across
    the directories gives breadth without reading the whole competition.
    """
    groups: dict[tuple[str, str], list[tuple[str, str, str]]] = {}
    for repo, branch, path in paths:
        top = path.split("/", 1)[0] if "/" in path else ""
        groups.setdefault((repo, top), []).append((repo, branch, path))
    ordered = [items for _, items in sorted(groups.items())]
    out: list[tuple[str, str, str]] = []
    while len(out) < limit and any(ordered):
        for items in ordered:
            if items and len(out) < limit:
                out.append(items.pop(0))
    return out


def _audit_findings(feed: Feed, cache: FeedCache, *, timeout: float,
                    offline: bool, limit: Optional[int],
                    retrieved_at: str) -> tuple[FeedResult, list[Tactic], list]:
    """Read the newest public audit competitions' finding write-ups.

    Two API reads per competition (repository list, tree) plus one raw read per
    finding. Keyless GitHub endpoints; a token only raises the rate limit. The
    text is a finding write-up, so it carries a mechanism and code-shaped
    signals rather than a bare incident name.
    """
    status, body, detail = fetch(feed.url, cache, timeout=timeout, offline=offline)
    if status == SOURCE_UNAVAILABLE:
        return FeedResult(feed.id, status, detail=detail, url=feed.url), [], []
    try:
        repos = json.loads(body)
    except json.JSONDecodeError:
        return (FeedResult(feed.id, SOURCE_UNAVAILABLE,
                           detail="repository listing was not JSON", url=feed.url),
                [], [])
    if not isinstance(repos, list):
        return (FeedResult(feed.id, SOURCE_UNAVAILABLE,
                           detail="repository listing was not a list", url=feed.url),
                [], [])
    candidates = [
        repo for repo in repos
        if isinstance(repo, dict)
        and str(repo.get("name", "")).endswith("-judging")
        and repo.get("full_name")
    ][:8]
    if not candidates:
        return (FeedResult(feed.id, SOURCE_UNAVAILABLE,
                           detail="no judging repository in the listing",
                           url=feed.url), [], [])

    paths: list[tuple[str, str, str]] = []
    failures: list[str] = []
    competitions = 0
    for repo in candidates:
        if competitions >= 2:
            break
        full = str(repo["full_name"])
        branch = str(repo.get("default_branch") or "main")
        tree_url = (f"https://api.github.com/repos/{full}/git/trees/"
                    f"{branch}?recursive=1")
        tree_status, tree_body, tree_detail = fetch(
            tree_url, cache, timeout=timeout, offline=offline)
        if tree_status == SOURCE_UNAVAILABLE:
            failures.append(f"{full}: {tree_detail}")
            continue
        try:
            tree = json.loads(tree_body)
        except json.JSONDecodeError:
            failures.append(f"{full}: tree was not JSON")
            continue
        found_paths: list[tuple[str, str, str]] = []
        for item in tree.get("tree", []) if isinstance(tree, dict) else []:
            path = str(item.get("path", "")) if isinstance(item, dict) else ""
            if not path.endswith(".md"):
                continue
            if path.startswith("invalid/") or path.startswith(".github/"):
                continue
            if path.rsplit("/", 1)[-1].lower().startswith("readme"):
                continue
            found_paths.append((full, branch, path))
        # A newer contest repository may publish only its README until judging
        # finishes. It is not an audit corpus yet; keep looking rather than
        # reporting "no findings" over a competition still in progress.
        if found_paths:
            paths.extend(found_paths)
            competitions += 1

    cap = limit if limit is not None else feed.limit
    selected = _spread(paths, cap)
    if not selected:
        reason = "; ".join(failures) or "no finding write-ups in the tree"
        return FeedResult(feed.id, SOURCE_UNAVAILABLE, detail=reason,
                          url=feed.url), [], []

    tactics: list[Tactic] = []
    observations: list = []
    read = 0
    for full, branch, path in selected:
        raw_url = f"https://raw.githubusercontent.com/{full}/{branch}/{path}"
        raw_status, raw_body, raw_detail = fetch(
            raw_url, cache, timeout=timeout, offline=offline)
        if raw_status == SOURCE_UNAVAILABLE:
            failures.append(f"{path}: {raw_detail}")
            continue
        read += 1
        source = f"{feed.id}/{full}/{path}"
        found = extract(raw_body, source=source, url=raw_url,
                        retrieved_at=retrieved_at, kind="finding")
        tactics.extend(found)
        # A finding is its own document for composition support: two classes in
        # one report are evidence of a chain, not of every pair in the corpus.
        observations.extend(_observe_document(
            raw_body, document=f"{source}:{_digest(raw_body)}", source=feed.id))
    status_out = FRESH if read else SOURCE_UNAVAILABLE
    note = (f"{read} of {len(selected)} finding(s) read from "
            f"{competitions} competition(s); {len(tactics)} carry a usable "
            "mechanism")
    if failures:
        note += f"; {len(failures)} read(s) unavailable: {failures[0]}"
    return (FeedResult(feed.id, status_out, tactics=len(tactics), detail=note,
                       url=feed.url), tactics, observations)


def _audit_api(feed: Feed, cache: FeedCache, *, timeout: float,
               offline: bool, limit: Optional[int],
               retrieved_at: str) -> tuple[FeedResult, list[Tactic], list]:
    """Read judged reports from the public contest API (Sherlock, keyless).

    The listing names the contests; each finished contest's detail carries the
    full judged report as Markdown. One report is many findings, so this is both
    richer and cheaper than walking a judging repository. A contest with no
    report yet (still judging) is skipped, not read as "no findings".
    """
    status, body, detail = fetch(feed.url, cache, timeout=timeout, offline=offline)
    if status == SOURCE_UNAVAILABLE:
        return FeedResult(feed.id, status, detail=detail, url=feed.url), [], []
    try:
        listing = json.loads(body)
    except json.JSONDecodeError:
        return (FeedResult(feed.id, SOURCE_UNAVAILABLE,
                           detail="contest listing was not JSON", url=feed.url),
                [], [])
    items = listing.get("items", []) if isinstance(listing, dict) else []
    candidates = [
        item for item in items
        if isinstance(item, dict)
        and item.get("status") == "FINISHED"
        and item.get("id")
    ][:4]
    if not candidates:
        return (FeedResult(feed.id, SOURCE_UNAVAILABLE,
                           detail="no finished contest in the listing",
                           url=feed.url), [], [])
    cap = limit if limit is not None else feed.limit
    tactics: list[Tactic] = []
    observations: list = []
    read = 0
    reports = 0
    failures: list[str] = []
    for item in candidates:
        if len(tactics) >= cap:
            break
        contest_id = item["id"]
        title = str(item.get("title") or f"contest {contest_id}")
        detail_url = f"https://audits.sherlock.xyz/api/contests/{contest_id}"
        d_status, d_body, d_detail = fetch(
            detail_url, cache, timeout=timeout, offline=offline)
        if d_status == SOURCE_UNAVAILABLE:
            failures.append(f"{title}: {d_detail}")
            continue
        try:
            contest = json.loads(d_body)
        except json.JSONDecodeError:
            failures.append(f"{title}: detail was not JSON")
            continue
        report = str(contest.get("report") or "")
        if len(report) < 200:
            continue
        read += 1
        reports += 1
        slug = re.sub(r"[^a-z0-9]+", "-", title.lower())[:60].strip("-")
        source = f"{feed.id}/{slug}"
        found = extract(report, source=source, url=detail_url,
                        retrieved_at=retrieved_at, kind="audit-report")
        tactics.extend(found[:max(0, cap - len(tactics))])
        observations.extend(_observe_document(
            report, document=f"{source}:{_digest(report)}", source=feed.id))
    status_out = status if read and tactics else SOURCE_UNAVAILABLE
    note = (f"{reports} judged report(s) read from {len(candidates)} finished "
            f"contest(s); {len(tactics)} finding(s) carry a usable mechanism")
    if read and not tactics:
        note += ("; the report(s) parsed no issue with a code-shaped signal, "
                 "which is a corpus gap, not a clean result")
    if failures:
        note += f"; {len(failures)} read(s) unavailable: {failures[0]}"
    return (FeedResult(feed.id, status_out, tactics=len(tactics), detail=note,
                       url=feed.url), tactics, observations)


def ingest(feeds: Iterable[Feed] = FEEDS, *, cache_dir: os.PathLike | str,
           offline: bool = False, limit: Optional[int] = None,
           timeout: float = 20.0) -> IngestReport:
    """Read every feed, extract its tactics, and report each feed's outcome."""
    cache = FeedCache(cache_dir)
    report = IngestReport(retrieved_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    for feed in feeds:
        if feed.kind == "audit-api":
            result, tactics, observations = _audit_api(
                feed, cache, timeout=timeout, offline=offline, limit=limit,
                retrieved_at=report.retrieved_at)
            report.results.append(result)
            report.tactics.extend(tactics)
            report.observations.extend(observations)
            continue
        if feed.kind == "audit-org":
            result, tactics, observations = _audit_findings(
                feed, cache, timeout=timeout, offline=offline, limit=limit,
                retrieved_at=report.retrieved_at)
            report.results.append(result)
            report.tactics.extend(tactics)
            report.observations.extend(observations)
            continue
        if feed.listing:
            status, body, detail = fetch(feed.url, cache, timeout=timeout, offline=offline)
            if status == SOURCE_UNAVAILABLE:
                report.results.append(FeedResult(feed.id, status, detail=detail,
                                                 url=feed.url))
                continue
            try:
                entries = json.loads(body)
            except json.JSONDecodeError:
                report.results.append(FeedResult(
                    feed.id, SOURCE_UNAVAILABLE, detail="listing was not JSON",
                    url=feed.url))
                continue
            urls = [e.get("download_url") or e.get("url") for e in entries
                    if isinstance(e, dict) and str(e.get("name", "")).endswith(".md")]
            cap = limit if limit is not None else feed.limit
            taken = 0
            for entry_url in urls[:cap]:
                if not entry_url:
                    continue
                entry_status, entry_body, entry_detail = fetch(
                    entry_url, cache, timeout=timeout, offline=offline)
                if entry_status == SOURCE_UNAVAILABLE:
                    report.results.append(FeedResult(
                        feed.id, entry_status, detail=f"{entry_url}: {entry_detail}",
                        url=entry_url))
                    continue
                name = entry_url.rsplit("/", 1)[-1]
                source = f"{feed.id}/{name}"
                found = extract(entry_body, source=source, url=entry_url,
                                retrieved_at=report.retrieved_at, kind="registry")
                report.tactics.extend(found)
                report.observations.extend(_observe_document(
                    entry_body, document=f"{source}:{_digest(entry_body)}", source=feed.id))
                taken += len(found)
            report.results.append(FeedResult(
                feed.id, status, tactics=taken,
                detail=f"{min(len(urls), cap)} of {len(urls)} entries; {detail}",
                url=feed.url))
            continue
        status, body, detail = fetch(feed.url, cache, timeout=timeout, offline=offline)
        if status == SOURCE_UNAVAILABLE:
            report.results.append(FeedResult(feed.id, status, detail=detail, url=feed.url))
            continue
        found = extract(body, source=feed.id, url=feed.url,
                        retrieved_at=report.retrieved_at, kind=feed.kind)
        report.tactics.extend(found)
        digest = _digest(body)
        report.observations.extend(_observe_document(
            body, document=f"{feed.id}:{digest}", source=feed.id))
        report.results.append(FeedResult(feed.id, status, tactics=len(found),
                                         detail=detail, sha256=digest, url=feed.url))
    return report
