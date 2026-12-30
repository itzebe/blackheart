"""Read a program's documents and exclude its known issues before work starts.

The rule this module exists to enforce: **a mission does not start until the
program's own documents have been read and its known issues are excluded.** A
finding that restates something the program already published is not a finding,
and no amount of later analysis turns it into one.

:func:`preflight` takes any mix of URLs and local files (a policy page, a scope
markdown file, an audit report, a "known issues" page), reads each one, extracts
the known issues with :mod:`blackheart.program_intel.known`, and writes a durable
corpus. The corpus is what the hunt screens hypotheses against and what the bounty
gate reads before it will call anything submission-ready.

Honesty rules, because a preflight that lies is worse than none:

  * a document that could not be fetched is recorded with its error, never
    silently skipped;
  * a corpus with no issues says so -- "the program published none" is reported
    as ``READY_NO_KNOWN_ISSUES``, not as a clean bill of health;
  * if no document could be read, the state is ``BLOCKED`` and the exit is
    non-zero, because an unread program is not an excluded program.
"""

from __future__ import annotations

import hashlib
import re
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import Iterable, Optional

from ..models import utcnow
from .known import KnownIssue, KnownIssueCorpus

__all__ = [
    "Document",
    "PreflightReport",
    "READY",
    "READY_NO_KNOWN_ISSUES",
    "BLOCKED_NO_DOCUMENTS",
    "BLOCKED_UNREACHABLE",
    "read_document",
    "html_to_text",
    "slugify",
    "corpus_path_for",
    "preflight",
    "load_corpus",
    "DEFAULT_ROOT",
]

READY = "READY"
READY_NO_KNOWN_ISSUES = "READY_NO_KNOWN_ISSUES"
BLOCKED_NO_DOCUMENTS = "BLOCKED_NO_DOCUMENTS"
BLOCKED_UNREACHABLE = "BLOCKED_UNREACHABLE"

DEFAULT_ROOT = ".blackheart/known-issues"

#: A policy page is text; anything past this is not a document we should read.
MAX_DOCUMENT_BYTES = 5_000_000
_USER_AGENT = "blackheart-preflight/1.0 (+known-issue exclusion)"

_BLOCK_TAGS = frozenset({
    "p", "div", "br", "li", "tr", "section", "article", "header", "footer",
    "main", "nav", "table", "ul", "ol", "dl", "dt", "dd", "blockquote", "pre",
    "hr", "form", "fieldset", "figure", "figcaption",
})
_SKIP_TAGS = frozenset({"script", "style", "noscript", "template", "svg", "head"})
#: Table cells are separated, not glued: a scope or reward table published as
#: ``<td>www.example.com</td><td>In scope</td>`` must not read as one token.
_CELL_TAGS = frozenset({"td", "th"})


class _TextExtractor(HTMLParser):
    """Reduce HTML to text, keeping heading levels as markdown ``#`` lines."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._skip_depth = 0
        self._heading_level = 0
        self._heading_buf: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        if tag in _SKIP_TAGS:
            self._skip_depth += 1
            return
        if re.fullmatch(r"h[1-6]", tag):
            self._heading_level = int(tag[1])
            self._heading_buf = []
            return
        if tag in _CELL_TAGS:
            self.parts.append(" | ")
            return
        if tag in _BLOCK_TAGS:
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag in _SKIP_TAGS:
            self._skip_depth = max(0, self._skip_depth - 1)
            return
        if re.fullmatch(r"h[1-6]", tag) and self._heading_level:
            text = " ".join("".join(self._heading_buf).split())
            if text:
                self.parts.append("\n" + "#" * self._heading_level + " " + text + "\n")
            self._heading_level = 0
            self._heading_buf = []
            return
        if tag in _BLOCK_TAGS:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth:
            return
        if self._heading_level:
            self._heading_buf.append(data)
        else:
            self.parts.append(data)

    def text(self) -> str:
        joined = "".join(self.parts)
        lines = [" ".join(line.split()) for line in joined.splitlines()]
        out: list[str] = []
        for line in lines:
            # A row ends with its last cell's separator; an empty cell leaves two.
            line = re.sub(r"(?:\s*\|\s*)+", " | ", line).strip()
            line = re.sub(r"^\|\s*", "", line)
            if line:
                out.append(line)
        return "\n".join(out)


def html_to_text(markup: str) -> str:
    """Convert HTML to text without a third-party dependency."""
    parser = _TextExtractor()
    try:
        parser.feed(markup)
        parser.close()
    except Exception:  # a malformed page still yields whatever was parsed
        pass
    return parser.text()


@dataclass(frozen=True)
class Document:
    """One document read during preflight, with provenance or the failure."""

    source: str
    kind: str = "policy"
    sha256: str = ""
    retrieved_at: str = ""
    chars: int = 0
    issues_found: int = 0
    error: str = ""
    #: The URL the server finally served, after redirects. Empty for a local file
    #: and for a document that failed. A policy URL that redirects to another
    #: site was not read first-party, and a path that redirects to the site's home
    #: page is a catch-all, not a policy.
    final_url: str = ""

    @property
    def ok(self) -> bool:
        return not self.error

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "kind": self.kind,
            "sha256": self.sha256,
            "retrieved_at": self.retrieved_at,
            "chars": self.chars,
            "issues_found": self.issues_found,
            "error": self.error,
            "final_url": self.final_url,
        }


def _is_url(source: str) -> bool:
    return bool(re.match(r"^https?://", source, re.IGNORECASE))


def _fetch(url: str, timeout: float) -> tuple[str, str]:
    """Fetch one URL, returning ``(text, effective URL)``.

    The effective URL is what the server finally served after redirects, and it is
    recorded so a caller can tell a document from a site's catch-all page: several
    single-page applications answer ``200`` with the home page for every path, and
    reading that as the program's policy would verify a document nobody published.
    """
    request = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
        geturl = getattr(response, "geturl", None)
        final_url = (geturl() if callable(geturl) else "") or url
        raw = response.read(MAX_DOCUMENT_BYTES + 1)
        if len(raw) > MAX_DOCUMENT_BYTES:
            raise ValueError(f"document larger than {MAX_DOCUMENT_BYTES} bytes")
        charset = response.headers.get_content_charset() or "utf-8"
        body = raw.decode(charset, errors="replace")
        content_type = (response.headers.get_content_type() or "").lower()
    if content_type in {"application/pdf", "application/octet-stream"} and raw[:4] == b"%PDF":
        raise ValueError(
            "the document is a PDF; this tool reads text, so extract it first "
            "(for example `pypdf`) and pass the .txt")
    if content_type in {"text/html", "application/xhtml+xml"} or "<html" in body[:2000].lower():
        return html_to_text(body), final_url
    return _require_text(body, url), final_url


def _require_text(text: str, source: str) -> str:
    """Refuse a binary payload: decoding it would record a read that did not happen.

    A PDF, an archive or an image decoded as UTF-8 is mostly replacement
    characters, and the preflight would then report the document as read while its
    text is noise -- a silently empty known-issue corpus, which is the one outcome
    the eligibility gate must never accept.
    """
    if not text:
        return text
    sample = text[:4096]
    noise = sample.count("\ufffd") + sample.count("\x00")
    if noise > max(8, len(sample) // 20):
        raise ValueError(
            f"{source} is not text (binary content); extract its text and pass that "
            "instead -- it cannot be read as a document")
    return text


def _read(source: str, *, kind: str, timeout: float) -> tuple[Document, str]:
    """Read one document once, returning its record and its text."""
    retrieved = utcnow()
    final_url = ""
    try:
        if _is_url(source):
            text, final_url = _fetch(source, timeout)
        else:
            path = Path(source).expanduser()
            if not path.is_file():
                raise FileNotFoundError(f"no such file: {source}")
            if path.stat().st_size > MAX_DOCUMENT_BYTES:
                raise ValueError(f"document larger than {MAX_DOCUMENT_BYTES} bytes")
            raw = path.read_bytes()
            if raw[:4] == b"%PDF":
                raise ValueError(
                    "the document is a PDF; this tool reads text, so extract it "
                    "(for example `pypdf`) and pass the .txt -- a PDF decoded as "
                    "UTF-8 would be recorded as read and its text would be noise")
            text = _require_text(raw.decode("utf-8", errors="replace"), source)
            if path.suffix.lower() in {".html", ".htm"} or "<html" in text[:2000].lower():
                text = html_to_text(text)
    except (urllib.error.URLError, urllib.error.HTTPError, OSError, ValueError) as exc:
        return Document(source=source, kind=kind, retrieved_at=retrieved, error=str(exc)), ""
    return Document(
        source=source,
        kind=kind,
        sha256=hashlib.sha256(text.encode("utf-8")).hexdigest(),
        retrieved_at=retrieved,
        chars=len(text),
        final_url=final_url,
    ), text


def read_document(source: str, *, kind: str = "policy",
                  timeout: float = 25.0) -> Document:
    """Read one URL or file. Never raises: a failure becomes ``Document.error``."""
    return _read(source, kind=kind, timeout=timeout)[0]


def read_policy(source: str, *, timeout: float = 25.0) -> tuple[Document, str]:
    """Read the official policy itself: its record and its text.

    This is the provenance the eligibility gate needs. The caller gets the
    document's retrieval time and content hash with the text, so a program record
    built from a fetched policy names what it read instead of restating it.
    """
    return _read(source, kind="policy", timeout=timeout)


def slugify(program: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", program.strip().lower()).strip("-")
    return slug or "program"


def corpus_path_for(program: str, root: str | Path = DEFAULT_ROOT) -> Path:
    return Path(root) / f"{slugify(program)}.json"


@dataclass
class PreflightReport:
    """What the preflight established, and what it could not."""

    program: str
    state: str
    documents: list[Document] = field(default_factory=list)
    corpus: Optional[KnownIssueCorpus] = None
    corpus_path: str = ""
    gaps: list[str] = field(default_factory=list)
    built_at: str = ""

    @property
    def ready(self) -> bool:
        return self.state in {READY, READY_NO_KNOWN_ISSUES}

    @property
    def issues(self) -> list[KnownIssue]:
        return list(self.corpus.issues) if self.corpus else []

    def to_dict(self) -> dict:
        return {
            "program": self.program,
            "state": self.state,
            "ready": self.ready,
            "built_at": self.built_at,
            "corpus_path": self.corpus_path,
            "documents": [d.to_dict() for d in self.documents],
            "gaps": list(self.gaps),
            "corpus": self.corpus.summary() if self.corpus else None,
            "issues": [i.to_dict() for i in self.issues],
        }

    def to_markdown(self) -> str:
        lines = [f"# Preflight — {self.program}", "", f"**State:** `{self.state}`", ""]
        if self.corpus_path:
            lines += [f"**Corpus:** `{self.corpus_path}`", ""]
        lines += ["## Documents", ""]
        if not self.documents:
            lines.append("_No document was supplied._")
        for doc in self.documents:
            if doc.ok:
                lines.append(
                    f"- `{doc.source}` ({doc.kind}) — {doc.chars} chars, "
                    f"{doc.issues_found} known issue(s), sha256 `{doc.sha256[:16]}…`"
                )
            else:
                lines.append(f"- `{doc.source}` ({doc.kind}) — **failed:** {doc.error}")
        lines += ["", f"## Known issues excluded ({len(self.issues)})", ""]
        if not self.issues:
            lines.append("_None published or recognised — see the gaps below._")
        for issue in self.issues[:100]:
            source = f" — {issue.source_url}" if issue.source_url else ""
            lines.append(f"- `{issue.issue_id}` [{issue.status}] {issue.text}{source}")
        if len(self.issues) > 100:
            lines.append(f"- … and {len(self.issues) - 100} more (see the corpus JSON)")
        if self.gaps:
            lines += ["", "## Gaps (not a clean bill of health)", ""]
            lines += [f"- {gap}" for gap in self.gaps]
        return "\n".join(lines) + "\n"


def preflight(
    program: str,
    sources: Iterable[str],
    *,
    root: str | Path = DEFAULT_ROOT,
    extra_issues: Iterable[str] = (),
    kind: str = "policy",
    timeout: float = 25.0,
    save: bool = True,
) -> PreflightReport:
    """Read every document, build the corpus, persist it, and report honestly."""
    source_list = [s for s in sources if str(s).strip()]
    corpus = KnownIssueCorpus(program=program, built_at=utcnow())
    documents: list[Document] = []
    gaps: list[str] = []

    for source in source_list:
        doc, text = _read(source, kind=kind, timeout=timeout)
        if not doc.ok:
            documents.append(doc)
            gaps.append(f"document unreadable: {source} ({doc.error})")
            continue
        added = corpus.add_text(
            text,
            source_url=source,
            source_sha256=doc.sha256,
            kind=kind,
        )
        documents.append(
            Document(
                source=doc.source, kind=doc.kind, sha256=doc.sha256,
                retrieved_at=doc.retrieved_at, chars=doc.chars, issues_found=added,
            )
        )

    for text in extra_issues:
        issue = KnownIssue(text=str(text), section="operator", source_url="operator")
        if not corpus.add_issue(issue):
            gaps.append(f"operator issue already present: {text}")

    read_ok = [d for d in documents if d.ok]
    if not documents:
        state = BLOCKED_NO_DOCUMENTS
        gaps.append("no program document was supplied; known issues cannot be excluded")
    elif not read_ok:
        state = BLOCKED_UNREACHABLE
        gaps.append("no document could be read; known issues cannot be excluded")
    elif not corpus.issues:
        state = READY_NO_KNOWN_ISSUES
        gaps.append(
            "documents were read but no known-issue section was recognised; "
            "check the documents by hand before trusting a NOVEL verdict"
        )
    else:
        state = READY

    path = ""
    if save and state != BLOCKED_NO_DOCUMENTS:
        target = corpus.save(corpus_path_for(program, root))
        path = str(target)

    return PreflightReport(
        program=program,
        state=state,
        documents=documents,
        corpus=corpus,
        corpus_path=path,
        gaps=gaps,
        built_at=corpus.built_at,
    )


def load_corpus(
    program: str = "",
    *,
    path: str | Path = "",
    root: str | Path = DEFAULT_ROOT,
) -> Optional[KnownIssueCorpus]:
    """Load a corpus by explicit path, or by program name under ``root``."""
    target = Path(path) if path else (corpus_path_for(program, root) if program else None)
    if target is None or not target.is_file():
        return None
    return KnownIssueCorpus.load(target)
