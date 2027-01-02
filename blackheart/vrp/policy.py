"""Verified policy snapshots for the VRP layer.

A program is a claim about a document, so "verified" has to mean something a
caller cannot type: a snapshot fetched over HTTPS, hashed, dated, and stored. The
reference a routing carries is ``<program>:<sha256-prefix>`` and it is only
honoured when a stored snapshot re-hashes to that prefix. A typed reference with
no snapshot behind it is a claim, not a verification.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Optional

__all__ = [
    "PolicySnapshot",
    "POLICY_STORE",
    "fetch_policy",
    "is_substantive",
    "visible_text",
    "verify_reference",
    "store_path",
]

#: Where snapshots live unless the caller names another directory.
POLICY_STORE = Path(os.environ.get(
    "BLACKHEART_VRP_POLICY_STORE",
    str(Path.home() / ".blackheart" / "vrp" / "policies"),
))

_MAX_BYTES = 1_000_000

_WS_RE = re.compile(r"\s+")

#: Words a rules document uses. Matched against the *visible prose*, never the
#: raw bytes, then counted together with the thresholds below.
_MARKERS = ("in scope", "out of scope", "reward", "report", "vulnerab")

# Measured 2027-01-02 against the nine official Google VRP pages: each is a
# client-rendered shell whose entire visible prose is the page title -- 58 to 83
# characters, 1.6-2.2% of the document, and at most two markers. A rules
# document that can actually be read clears all three bounds by a wide margin.
_MIN_PROSE = 1_500
_MIN_PROSE_RATIO = 0.05


class _ProseExtractor(HTMLParser):
    """Collects only the text a reader would see.

    A parser rather than a tag-stripping regex, because the title, the ``meta``
    description and the scripts are exactly what made a 3.7 KB shell look like
    rules: the description says "in scope" and "reward amounts", which are the
    words a rule uses, inside a tag nobody reads as a rule.
    """

    _SKIP = frozenset({"script", "style", "noscript", "template"})
    #: Block-level tags end a line of prose. Rendering the AI VRP policy as one
    #: collapsed line left a downstream parser nothing to read headings, bullets
    #: or table rows from, so it reported an unknown scope over a page that
    #: states its scope.
    _BLOCK = frozenset({
        "p", "div", "br", "li", "ul", "ol", "dl", "dt", "dd", "tr", "table",
        "thead", "tbody", "section", "article", "header", "footer", "nav",
        "main", "aside", "h1", "h2", "h3", "h4", "h5", "h6", "blockquote",
        "pre", "figure", "figcaption", "form", "hr",
    })

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skipping = 0
        self._parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        if tag in self._SKIP:
            self._skipping += 1
        elif tag in self._BLOCK:
            self._parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag in self._SKIP and self._skipping:
            self._skipping -= 1
        elif tag in self._BLOCK:
            self._parts.append("\n")

    def handle_data(self, data: str) -> None:
        if not self._skipping:
            self._parts.append(data)

    def prose(self) -> str:
        lines = (_WS_RE.sub(" ", line).strip()
                 for line in "".join(self._parts).split("\n"))
        return "\n".join(line for line in lines if line)


def visible_text(text: str) -> str:
    """The prose a reader could actually read, with the markup removed."""
    parser = _ProseExtractor()
    parser.feed(text)
    parser.close()
    return parser.prose()


def _prose(text: str) -> str:
    """Visible prose, whether the input is a document or already prose."""
    return text if "<" not in text else visible_text(text)


def is_substantive(text: str) -> bool:
    """Whether a fetched document carries rules a person could read.

    Three bounds and no judgement call: enough prose to be a document, a large
    enough share of the file to be *prose* rather than markup, and the rule
    vocabulary inside that prose. A page that fails any of them says so, and the
    caller must read the rules in a browser instead of assuming them.
    """
    prose = _prose(text)
    if len(prose) < _MIN_PROSE:
        return False
    if len(prose) / max(1, len(text)) < _MIN_PROSE_RATIO:
        return False
    lowered = prose.lower()
    return sum(1 for marker in _MARKERS if marker in lowered) >= 3


@dataclass(frozen=True)
class PolicySnapshot:
    program: str
    policy_url: str
    final_url: str
    retrieved_at: str
    status: int
    sha256: str
    size: int
    text: str
    #: The visible prose of a browser-rendered reading, when one was taken. The
    #: fetched ``text`` stays the integrity authority; this is what a reader saw.
    rendered_text: str = ""
    #: Why the reading is rendered or not, so an empty render is never "no rules".
    render_detail: str = ""

    @property
    def rendered(self) -> bool:
        return bool(self.rendered_text)

    @property
    def visible_text(self) -> str:
        """The snapshot's readable prose: the rendered reading when one was taken."""
        return _prose(self.rendered_text or self.text)

    @property
    def substantive(self) -> bool:
        """Whether the document carries rule text, not only a client-rendered shell.

        A VRP page renders its rules in JavaScript, so a fetched document can be
        a few kilobytes of navigation. ``verify_reference`` still proves the
        snapshot is intact; this flag says whether anyone could *read* a rule in
        it, so a routing never implies the policy was understood when it was not.
        """
        return is_substantive(self.rendered_text or self.text)

    @property
    def reference(self) -> str:
        return f"{self.program}:{self.sha256[:16]}"

    def to_dict(self, *, include_text: bool = True) -> dict:
        data = {
            "program": self.program,
            "policy_url": self.policy_url,
            "final_url": self.final_url,
            "retrieved_at": self.retrieved_at,
            "status": self.status,
            "sha256": self.sha256,
            "size": self.size,
            "reference": self.reference,
            "substantive": self.substantive,
            "rendered": self.rendered,
            "render_detail": self.render_detail,
        }
        if include_text:
            data["text"] = self.text
            # The rendered reading travels with the snapshot: a verification that
            # cannot see it would report a readable policy as unreadable.
            data["rendered_text"] = self.rendered_text
        return data


def store_path(program: str, store: Optional[Path] = None, digest: str = "") -> Path:
    """``<program>-<digest>.json`` for a frozen snapshot, ``<program>.json`` for latest.

    A reference names a *specific* snapshot, so it must stay verifiable after a
    later fetch: the digest-suffixed copy is written once and never overwritten.
    """
    base = Path(store or POLICY_STORE)
    if digest:
        return base / f"{program}-{digest[:16]}.json"
    return base / f"{program}.json"


def fetch_policy(program: str, policy_url: str, *, timeout: float = 20.0,
                 store: Optional[Path] = None, render: bool = False,
                 render_timeout: float = 60.0) -> PolicySnapshot:
    """Fetch a program's official policy over HTTPS and store a hashed snapshot.

    A non-HTTPS URL is refused before any request: a policy is the authority a
    routing rests on, and fetching it over a downgradeable channel would make
    the verification meaningless.

    ``render=True`` takes a second reading through a real browser when the fetch
    is not substantive. The fetched bytes stay the integrity authority; the
    rendered prose is what a person could actually read, so a client-rendered
    rules page yields its rules instead of its title. A render that cannot run
    records the reason and leaves the snapshot unreadable -- never silently clean.
    """
    if not policy_url.lower().startswith("https://"):
        raise ValueError(f"{policy_url!r} is not https; refusing to fetch a policy over it")
    request = urllib.request.Request(policy_url, headers={"User-Agent": "blackheart-vrp/1"})
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 - https asserted above
        status = int(getattr(response, "status", 200))
        raw = response.read(_MAX_BYTES + 1)
        final_url = response.geturl()
    if len(raw) > _MAX_BYTES:
        raise ValueError(f"policy document exceeds {_MAX_BYTES} bytes")
    text = raw.decode("utf-8", "replace")
    rendered_text, render_detail = "", ""
    if render and not is_substantive(text):
        from ..web.js_runtime import dump_dom

        dom, why = dump_dom(final_url, timeout=render_timeout)
        render_detail = why
        if dom:
            rendered_text = visible_text(dom)
    snapshot = PolicySnapshot(
        program=program,
        policy_url=policy_url,
        final_url=final_url,
        retrieved_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        status=status,
        sha256=hashlib.sha256(raw).hexdigest(),
        size=len(raw),
        text=text,
        rendered_text=rendered_text,
        render_detail=render_detail,
    )
    payload = json.dumps(snapshot.to_dict(), indent=2)
    latest = store_path(program, store)
    latest.parent.mkdir(parents=True, exist_ok=True)
    latest.write_text(payload, encoding="utf-8")
    frozen = store_path(program, store, snapshot.sha256)
    if not frozen.exists():
        frozen.write_text(payload, encoding="utf-8")
    return snapshot


def verify_reference(reference: str, *, store: Optional[Path] = None) -> tuple[bool, str]:
    """Whether ``<program>:<sha-prefix>`` is backed by a stored snapshot.

    The digest is recomputed from the stored text, so an edited snapshot fails
    and a typed reference with no snapshot behind it fails too. Returns
    ``(verified, reason)``; the reason is printed either way.
    """
    if not reference:
        return (False, "no policy reference supplied")
    program, _, prefix = reference.partition(":")
    if not program or not prefix:
        return (False, "expected <program>:<sha256-prefix>")
    path = store_path(program, store, prefix)
    if not path.exists():
        fallback = store_path(program, store)
        if not fallback.exists():
            return (False, f"no snapshot stored for {program} matching {prefix}")
        path = fallback
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return (False, f"snapshot unreadable: {exc}")
    text = data.get("text", "")
    digest = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
    if data.get("sha256") and data.get("sha256") != digest:
        return (False, "snapshot text does not match its recorded digest")
    if not digest.startswith(prefix) and not str(data.get("sha256", "")).startswith(prefix):
        return (False, f"digest {digest[:16]} does not match reference prefix {prefix}")
    # Recomputed from the stored text, never read from the stored flag: a
    # snapshot written before this check was honest (or hand-edited to claim it)
    # would otherwise certify readable rules over a page that has none.
    readable = ("yes" if is_substantive(data.get("rendered_text") or text)
                else "no - the page may be client-rendered; read the rules in a browser")
    return (True, f"verified against snapshot {path.name} retrieved "
                  f"{data.get('retrieved_at', '?')} (rule text present: {readable})")
