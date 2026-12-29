"""Lesson sources: the built-in feeds, plus ones the operator adds.

The built-ins live in :mod:`blackheart.tactics.feeds`. An operator adds a document
without a code change:

* ``--feed URL`` for one run, or
* ``~/.blackheart/feeds.json`` -- a list of ``{"id", "url", "kind", "note"}`` --
  for every run.

A feed is refused unless it is an ``https`` URL with a host and no embedded
credentials. A lesson source is a document a human can open and re-fetch; it is
never an arbitrary request, and it is never a file on this host.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from ..tactics.feeds import FEEDS, Feed

#: Operator feeds live next to the corpus, so a container image can mount both.
FEEDS_PATH = Path.home() / ".blackheart" / "feeds.json"

KINDS = ("markdown", "registry", "catalogue", "incidents", "index",
         "finding", "audit-report", "audit-org", "audit-api")


class FeedRefused(ValueError):
    """A feed URL that is not a document a human can open."""


@dataclass(frozen=True)
class FeedSpec:
    id: str
    url: str
    kind: str = "markdown"
    note: str = ""

    def __post_init__(self) -> None:
        parts = urlsplit(self.url)
        if parts.scheme != "https":
            raise FeedRefused(f"{self.url!r}: a feed must be https")
        if not parts.hostname:
            raise FeedRefused(f"{self.url!r}: a feed must name a host")
        if parts.username or parts.password:
            raise FeedRefused(f"{self.url!r}: a feed URL must not carry credentials")
        if self.kind not in KINDS:
            raise FeedRefused(f"{self.id!r}: unknown feed kind {self.kind!r}")

    def to_feed(self) -> Feed:
        return Feed(id=self.id, kind=self.kind, url=self.url, note=self.note)


def load_feed_specs(path: Path | None = None) -> tuple[FeedSpec, ...]:
    """Operator feeds from ``feeds.json``; an absent file is no feeds, not an error."""
    resolved = Path(path).expanduser() if path else FEEDS_PATH
    if not resolved.exists():
        return ()
    try:
        payload = json.loads(resolved.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise FeedRefused(f"{resolved}: {exc}") from exc
    if not isinstance(payload, list):
        raise FeedRefused(f"{resolved}: expected a list of feed objects")
    specs = []
    for entry in payload:
        if not isinstance(entry, dict):
            raise FeedRefused(f"{resolved}: every feed must be an object")
        specs.append(FeedSpec(
            id=str(entry.get("id", "")), url=str(entry.get("url", "")),
            kind=str(entry.get("kind", "markdown")), note=str(entry.get("note", "")),
        ))
    return tuple(specs)


def merged_feeds(extra: tuple[str, ...] = (), path: Path | None = None) -> tuple[Feed, ...]:
    """Built-in feeds, then operator feeds, then one-off ``--feed`` URLs.

    Deduplicated by URL, so re-listing a built-in does not fetch it twice.
    """
    feeds = list(FEEDS)
    for spec in load_feed_specs(path):
        feeds.append(spec.to_feed())
    for index, url in enumerate(extra, start=1):
        feeds.append(FeedSpec(id=f"operator-{index}", url=url).to_feed())
    seen: set[str] = set()
    out = []
    for feed in feeds:
        if feed.url in seen:
            continue
        seen.add(feed.url)
        out.append(feed)
    return tuple(out)
