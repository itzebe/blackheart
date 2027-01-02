"""The grounding audit: every claim resolves, or the gate refuses it.

Statuses are four, and only one of them is a pass:

* ``GROUNDED`` -- the artifact exists and the assertion matches it;
* ``UNGROUNDED`` -- the artifact the claim names does not exist (a hallucinated
  path, symbol, command, engine, class, finding or evidence id);
* ``CONTRADICTED`` -- the artifact exists and says something else (a line that
  does not hold the cited symbol, a quote that is not in the file, a recorded
  number that disagrees with its log, an overclaim the doctrine forbids);
* ``UNVERIFIABLE`` -- it cannot be checked from here (prose, a bare number with no
  artifact, a live URL with no stored snapshot). It is **never** counted as
  grounded.

The report is fail-closed: ``GROUNDED`` exits 0, ``PARTIAL`` (nothing false, but
something unverified) exits 1, and anything false or absent exits 2.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

from .claims import FORBIDDEN_CONCLUSION_WORDS, Claim
from .resolve import GroundTruth, GroundingError, normalise_space

GROUNDED = "GROUNDED"
UNGROUNDED = "UNGROUNDED"
CONTRADICTED = "CONTRADICTED"
UNVERIFIABLE = "UNVERIFIABLE"

_STATUS_ORDER = {CONTRADICTED: 3, UNGROUNDED: 2, UNVERIFIABLE: 1, GROUNDED: 0}

#: How far from a cited line a symbol or quote may sit and still be the same
#: reference. A three-line window tolerates a docstring/decorator above a
#: declaration; a symbol twenty lines away is a different statement.
DEFAULT_LINE_WINDOW = 3

_OVERCLAIM_RE = re.compile(
    r"\b(?:is|are|remains?)\s+(?:safe|secure)\b"
    r"|\bfree\s+of\s+(?:bugs|vulnerabilit(?:y|ies))\b"
    r"|\bno\s+(?:bugs|vulnerabilit(?:y|ies))\s+(?:exist|exists|were\s+found)\b"
    r"|\bvulnerability[- ]free\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ClaimResult:
    claim: Claim
    status: str
    detail: str
    resolved: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "claim": self.claim.to_dict(),
            "status": self.status,
            "detail": self.detail,
            "resolved": self.resolved,
        }


@dataclass
class GroundingReport:
    root: str
    results: list[ClaimResult] = field(default_factory=list)
    document_errors: list[str] = field(default_factory=list)

    # -- aggregate -------------------------------------------------------- #
    @property
    def counts(self) -> dict[str, int]:
        out = {GROUNDED: 0, UNGROUNDED: 0, CONTRADICTED: 0, UNVERIFIABLE: 0}
        for result in self.results:
            out[result.status] = out.get(result.status, 0) + 1
        return out

    @property
    def status(self) -> str:
        if not self.results:
            return "EMPTY"
        worst = max((_STATUS_ORDER[r.status] for r in self.results), default=0)
        # A malformed entry is a claim that could not even be made honestly, so
        # it counts as ungrounded rather than being dropped as a document note.
        if self.document_errors:
            worst = max(worst, _STATUS_ORDER[UNGROUNDED])
        if worst >= _STATUS_ORDER[CONTRADICTED]:
            return CONTRADICTED
        if worst >= _STATUS_ORDER[UNGROUNDED]:
            return UNGROUNDED
        if worst >= _STATUS_ORDER[UNVERIFIABLE]:
            return "PARTIAL"
        return GROUNDED

    @property
    def ok(self) -> bool:
        return self.status == GROUNDED

    @property
    def sound(self) -> bool:
        """No claim is *false*: nothing ungrounded, nothing contradicted.

        This is the rule the self-audit states for a document -- a citation of a
        third-party tree, written ``external:<path>``, is counted and printed,
        never failed -- and it is not ``ok``, which demands that every claim was
        verified from an artifact here. A record being confirmed needs ``ok``;
        a document that names what it could not read honestly needs this.
        """
        return not self.failures()

    @property
    def exit_code(self) -> int:
        status = self.status
        if status == GROUNDED:
            return 0
        if status == "PARTIAL":
            return 1
        return 2

    def failures(self) -> list[ClaimResult]:
        return [r for r in self.results
                if r.status in (UNGROUNDED, CONTRADICTED)]

    def unverified(self) -> list[ClaimResult]:
        return [r for r in self.results if r.status == UNVERIFIABLE]

    # -- rendering -------------------------------------------------------- #
    def to_dict(self) -> dict:
        return {
            "root": self.root,
            "status": self.status,
            "counts": self.counts,
            "claims": [r.to_dict() for r in self.results],
            "document_errors": list(self.document_errors),
            "rule": (
                "A claim is a reference to an artifact, never a sentence to be "
                "believed. GROUNDED means the artifact exists and the assertion "
                "matches it; UNVERIFIABLE is not grounded; nothing false passes."
            ),
        }

    def verdict_line(self) -> str:
        counts = self.counts
        if self.status == "EMPTY":
            reason = self.document_errors[0] if self.document_errors else "no claims"
            return f"GROUNDING: EMPTY -- {reason}"
        return (
            f"GROUNDING: {self.status} -- {counts[GROUNDED]} grounded, "
            f"{counts[UNGROUNDED]} ungrounded, {counts[CONTRADICTED]} contradicted, "
            f"{counts[UNVERIFIABLE]} unverifiable"
        )

    def render(self) -> str:
        lines = [self.verdict_line(), f"root: {self.root}"]
        for error in self.document_errors:
            lines.append(f"  [DOCUMENT] {error}")
        failures = self.failures()
        for result in failures:
            lines.append(f"  [{result.status}] {_describe(result)} :: {result.detail}")
        for result in self.unverified():
            lines.append(f"  [UNVERIFIABLE] {_describe(result)} :: {result.detail}")
        for result in self.results:
            if result.status == GROUNDED:
                lines.append(f"  [GROUNDED] {_describe(result)}")
        if self.status == "PARTIAL":
            lines.append(
                "  Nothing false was found, but not every claim was verified from an "
                "artifact. A partial grounding is not a pass.")
        return "\n".join(lines)


def _describe(result: ClaimResult) -> str:
    claim = result.claim
    if claim.kind in ("file", "file_line"):
        where = claim.path
        if claim.line:
            where += f":{claim.line}"
            if claim.end_line:
                where += f"-{claim.end_line}"
        return f"{claim.kind} {where}"
    if claim.kind in ("symbol", "quote"):
        return f"{claim.kind} {claim.path} :: {claim.symbol or claim.quote[:40]}"
    if claim.kind in ("metric", "conclusion", "url"):
        return f"{claim.kind} {claim.text[:60] or claim.name}"
    return f"{claim.kind} {claim.name}"


def audit_claim(
    claim: Claim,
    truth: GroundTruth,
    *,
    line_window: int = DEFAULT_LINE_WINDOW,
) -> ClaimResult:
    """Resolve one claim against ground truth. Never guesses."""
    if claim.kind not in _KINDS:
        return ClaimResult(claim, UNGROUNDED,
                           claim.note or
                           f"unknown claim kind {claim.kind!r}; a claim must name a "
                           "kind the resolver knows")
    missing = claim.missing_fields()
    if missing:
        return ClaimResult(claim, UNGROUNDED,
                           "missing required field(s): " + ", ".join(missing))
    try:
        return _KINDS[claim.kind](claim, truth, line_window)
    except GroundingError as exc:
        return ClaimResult(claim, exc.status, exc.reason, dict(exc.context))


# --------------------------------------------------------------------------- #
# One resolver per kind
# --------------------------------------------------------------------------- #

def _check_location(
    claim: Claim, truth: GroundTruth, line_window: int,
) -> tuple[list[int], Optional[int]]:
    """Validate path+line+symbol+quote. Returns (symbol lines, quote line)."""
    _, lines = truth.lines(claim.path)
    symbol_lines: list[int] = []
    quote_line: Optional[int] = None
    total = len(lines)
    if claim.line is not None:
        if claim.line < 1:
            raise GroundingError("CONTRADICTED",
                                 f"line {claim.line} is not a line number")
        if claim.end_line is not None and claim.end_line < claim.line:
            raise GroundingError(
                "CONTRADICTED",
                f"range {claim.line}-{claim.end_line} ends before it starts")
        top = claim.end_line or claim.line
        if top > total:
            raise GroundingError(
                "CONTRADICTED",
                f"line {top} is past the end of {claim.path} ({total} lines)")
    if claim.symbol:
        symbol_lines = truth.symbol_lines(claim.path, claim.symbol)
        if not symbol_lines:
            raise GroundingError(
                "UNGROUNDED",
                f"symbol {claim.symbol!r} does not appear in {claim.path}")
    if claim.quote:
        quote_line = truth.quote_line(claim.path, claim.quote)
        if quote_line is None:
            raise GroundingError(
                "CONTRADICTED",
                f"the quoted excerpt does not appear in {claim.path}")
    window = range(0, 0)
    if claim.line is not None:
        start = claim.line
        top = claim.end_line or start
        window = range(start - line_window, top + line_window + 1)
        if claim.symbol and not any(line in window for line in symbol_lines):
            nearest = min(symbol_lines, key=lambda n: abs(n - start))
            raise GroundingError(
                "CONTRADICTED",
                f"symbol {claim.symbol!r} is at line {nearest} of {claim.path}, "
                f"not within {line_window} line(s) of {claim.line}",
                nearest_line=nearest)
        if claim.quote and quote_line not in window:
            raise GroundingError(
                "CONTRADICTED",
                f"the quoted excerpt starts at line {quote_line} of {claim.path}, "
                f"not within {line_window} line(s) of {claim.line}",
                quote_line=quote_line)
        if claim.expect and not truth.expect_on_line(claim.path, claim.line, claim.expect):
            raise GroundingError(
                "CONTRADICTED",
                f"line {claim.line} of {claim.path} does not contain "
                f"{claim.expect!r}")
    return symbol_lines, quote_line


def _file(claim: Claim, truth: GroundTruth, _window: int) -> ClaimResult:
    resolved = truth.resolve_path(claim.path)
    relative = (str(resolved.relative_to(truth.root))
                if resolved.is_relative_to(truth.root) else str(resolved))
    note = "" if relative == claim.path else f" (resolved as {relative})"
    return ClaimResult(claim, GROUNDED, f"{claim.path} exists{note}",
                       {"path": relative, "as_written": claim.path})


def _file_line(claim: Claim, truth: GroundTruth, window: int) -> ClaimResult:
    symbol_lines, quote_line = _check_location(claim, truth, window)
    _, lines = truth.lines(claim.path)
    return ClaimResult(
        claim, GROUNDED,
        f"{claim.path} has {len(lines)} line(s)"
        + (f"; {claim.symbol!r} at {symbol_lines[:3]}" if symbol_lines else "")
        + (f"; quote at {quote_line}" if quote_line else ""),
        {"line_count": len(lines), "symbol_lines": symbol_lines[:10],
         "quote_line": quote_line})


def _symbol(claim: Claim, truth: GroundTruth, window: int) -> ClaimResult:
    symbol_lines, quote_line = _check_location(claim, truth, window)
    return ClaimResult(claim, GROUNDED,
                       f"{claim.symbol!r} appears at line(s) "
                       f"{', '.join(str(n) for n in symbol_lines[:5])} of {claim.path}",
                       {"symbol_lines": symbol_lines[:20], "quote_line": quote_line})


def _quote(claim: Claim, truth: GroundTruth, window: int) -> ClaimResult:
    symbol_lines, quote_line = _check_location(claim, truth, window)
    return ClaimResult(claim, GROUNDED,
                       f"the quote appears at line {quote_line} of {claim.path}",
                       {"quote_line": quote_line, "symbol_lines": symbol_lines[:10]})


def _command(claim: Claim, truth: GroundTruth, _window: int) -> ClaimResult:
    choices = truth.command_choices()
    name = claim.name.strip()
    if name not in choices:
        raise GroundingError(
            "UNGROUNDED",
            f"command {name!r} is not registered in the CLI parser")
    subs = truth.command_subs(name)
    sub = claim.sub.strip()
    if sub and subs and sub not in subs:
        raise GroundingError(
            "UNGROUNDED",
            f"`blackheart {name} {sub}` is not a registered subcommand "
            f"(known: {', '.join(sorted(subs)) or 'none'})")
    if sub and not subs:
        # A command with no subcommands takes its second word as an argument.
        sub = ""
    written = f"`blackheart {name}{' ' + sub if sub else ''}`"
    return ClaimResult(claim, GROUNDED, f"{written} is registered",
                       {"subcommands": sorted(subs)})


def _engine(claim: Claim, truth: GroundTruth, _window: int) -> ClaimResult:
    names = truth.engine_names()
    if claim.name.lower() not in {n.lower() for n in names}:
        raise GroundingError(
            "UNGROUNDED",
            f"engine {claim.name!r} is not registered "
            f"(known: {', '.join(sorted(names))})")
    return ClaimResult(claim, GROUNDED, f"engine {claim.name!r} is registered")


def _category(claim: Claim, truth: GroundTruth, _window: int) -> ClaimResult:
    names = truth.category_names()
    if claim.name not in names:
        raise GroundingError(
            "UNGROUNDED", f"objective category {claim.name!r} is not in the catalog")
    return ClaimResult(claim, GROUNDED, f"category {claim.name!r} is in the catalog")


def _class(claim: Claim, truth: GroundTruth, _window: int) -> ClaimResult:
    names = truth.class_names()
    if claim.name not in names:
        raise GroundingError(
            "UNGROUNDED", f"attack class {claim.name!r} is not in the class ledger")
    return ClaimResult(claim, GROUNDED, f"class {claim.name!r} is in the ledger")


def _test(claim: Claim, truth: GroundTruth, _window: int) -> ClaimResult:
    names = truth.test_names()
    if claim.name not in names:
        raise GroundingError(
            "UNGROUNDED", f"test {claim.name!r} does not exist in the suite")
    return ClaimResult(claim, GROUNDED, f"test {claim.name!r} exists")


def _finding(claim: Claim, truth: GroundTruth, _window: int) -> ClaimResult:
    record = truth.finding(claim.name)
    return ClaimResult(claim, GROUNDED,
                       f"finding {claim.name!r} resolves (status {record.status})",
                       {"status": record.status, "title": record.title})


def _evidence(claim: Claim, truth: GroundTruth, _window: int) -> ClaimResult:
    record = truth.evidence(claim.name)
    return ClaimResult(claim, GROUNDED,
                       f"evidence {claim.name!r} resolves ({record.kind})",
                       {"kind": record.kind, "sha256": record.sha256})


def _verdict(claim: Claim, truth: GroundTruth, _window: int) -> ClaimResult:
    word = claim.name.strip().upper()
    if word in FORBIDDEN_CONCLUSION_WORDS and word != "CLEAN":
        raise GroundingError(
            "CONTRADICTED",
            f"{word!r} asserts a negative the doctrine forbids: a bounded search is "
            "'not found within budget', never safe or secure")
    if word == "CLEAN":
        # ``CLEAN`` is a real subsystem result (differential-fuzz reports no
        # divergence), and it is never a security conclusion. The producing
        # command must be named, so the claim cannot borrow the word.
        if not claim.sub:
            raise GroundingError(
                "CONTRADICTED",
                "CLEAN is a subsystem result, not a security conclusion; name the "
                "command or engine that produced it in 'sub'")
        if claim.sub not in truth.command_choices() and \
                claim.sub.lower() not in {n.lower() for n in truth.engine_names()}:
            raise GroundingError(
                "UNGROUNDED",
                f"CLEAN names no registered producer: {claim.sub!r} is neither a "
                "command nor an engine")
        return ClaimResult(claim, GROUNDED,
                           f"{claim.sub} reports CLEAN; that is not a security claim",
                           {"producer": claim.sub})
    allowed = truth.verdict_words()
    if word not in allowed:
        raise GroundingError(
            "UNGROUNDED",
            f"status word {claim.name!r} is not in the repository's status vocabulary")
    return ClaimResult(claim, GROUNDED, f"{word} is an allowed status word")


def _metric(claim: Claim, truth: GroundTruth, _window: int) -> ClaimResult:
    if not claim.artifact:
        raise GroundingError(
            "UNVERIFIABLE",
            "a number with no artifact is not grounded; name the log or report "
            "that recorded it with 'artifact'")
    text = truth.read_text(claim.artifact)
    needle = normalise_space(claim.text)
    if needle and needle.lower() in normalise_space(text).lower():
        return ClaimResult(claim, GROUNDED,
                           f"{claim.text!r} appears in {claim.artifact}",
                           {"artifact": claim.artifact})
    raise GroundingError(
        "CONTRADICTED",
        f"{claim.text!r} does not appear in {claim.artifact}")


def _url(claim: Claim, truth: GroundTruth, _window: int) -> ClaimResult:
    if not claim.artifact:
        raise GroundingError(
            "UNVERIFIABLE",
            "a URL is not ground truth by itself; cite the stored snapshot that "
            "contains it with 'artifact', or record it as unverified")
    text = truth.read_text(claim.artifact)
    if claim.name and claim.name in text:
        return ClaimResult(claim, GROUNDED,
                           f"{claim.name!r} appears in {claim.artifact}")
    raise GroundingError(
        "CONTRADICTED", f"{claim.name!r} does not appear in {claim.artifact}")


def _conclusion(claim: Claim, truth: GroundTruth, _window: int) -> ClaimResult:
    match = _OVERCLAIM_RE.search(claim.text)
    if match:
        raise GroundingError(
            "CONTRADICTED",
            f"the conclusion {match.group(0)!r} asserts safety; the doctrine says a "
            "bounded negative is never clean")
    return ClaimResult(claim, UNVERIFIABLE,
                       "prose is not ground truth; attach file/command/finding claims "
                       "to the statement")


_KINDS = {
    "file": _file,
    "file_line": _file_line,
    "symbol": _symbol,
    "quote": _quote,
    "command": _command,
    "engine": _engine,
    "category": _category,
    "class": _class,
    "test": _test,
    "finding": _finding,
    "evidence": _evidence,
    "verdict": _verdict,
    "metric": _metric,
    "url": _url,
    "conclusion": _conclusion,
}


# --------------------------------------------------------------------------- #
# Audits
# --------------------------------------------------------------------------- #

def audit_claims(
    claims: Iterable[Claim],
    *,
    root: str = ".",
    findings_root: Optional[str] = None,
    evidence_root: Optional[str] = None,
    line_window: int = DEFAULT_LINE_WINDOW,
    document: Optional[str] = None,
) -> GroundingReport:
    truth = GroundTruth(root, findings_root=findings_root, evidence_root=evidence_root,
                        document=document)
    report = GroundingReport(root=str(truth.root))
    for claim in claims:
        report.results.append(audit_claim(claim, truth, line_window=line_window))
    return report


#: ``external:`` marks a citation of a tree this repository does not carry (the
#: scanned target, an audit report, another project), which is ``UNVERIFIABLE``
#: rather than a false pass or a false failure.
_CITATION_RE = re.compile(
    r"(?<![\w/.:-])((?:external:)?(?:\./)?[\w][\w./-]*\.(?:py|md|sol|vy|rs|go|ts|js|"
    r"mjs|json|toml|ya?ml|sh|txt)):(\d+)(?:-(\d+))?(?![\w:])")
#: A backticked path with a directory component is a citation of a file. It is
#: weaker than ``path:line`` (it asserts existence, not a location), and it is
#: still checkable, so a document cannot cite a module that does not exist and
#: pass as "no references found". A path in plain prose is a mention, not a
#: citation: only the backticked form is read, which is the convention this
#: repository writes references in.
_PATH_RE = re.compile(
    r"`(external:)?([\w][\w./-]*/[\w./-]+\.(?:py|md|sol|vy|rs|go|ts|js|mjs|json|toml|"
    r"ya?ml|sh|txt|cfg|ini))`")
_COMMAND_RE = re.compile(
    r"`(?:python3? -m )?blackheart\s+([a-z][a-z0-9-]+)(?:\s+([a-z][a-z0-9-]+))?"
    r"(?=[\s`])")
#: A fenced-block invocation (``$ blackheart ground FILE``) is a reference too.
#: It is read only inside a fenced block: a sentence that happens to begin with
#: "blackheart scoreboard reads ..." is prose, and its second word is not a
#: subcommand.
_LINE_COMMAND_RE = re.compile(
    r"^[ \t]*(?:\$[ \t]*)?(?:python3?[ \t]+-m[ \t]+blackheart|blackheart)[ \t]+"
    r"([a-z][a-z0-9-]+)(?:[ \t]+([a-z][a-z0-9-]+))?", re.M)
#: A fence may be indented (a block inside a numbered list), so the marker
#: is matched with its own leading whitespace.
_FENCE_RE = re.compile(r"^[ \t]*```[^\n]*\n(.*?)^[ \t]*```", re.M | re.S)


def claims_from_text(
    text: str, *, include_commands: bool = True,
) -> list[Claim]:
    """Extract verifiable references from prose: ``path:line`` and ``blackheart x``.

    Only references are extracted. Prose, numbers and URLs are deliberately *not*
    turned into claims here, because a report's numbers must be backed by an
    explicit ``metric`` claim naming its log -- extracting them automatically
    would turn an unverifiable sentence into a verified-looking one.
    """
    found: list[Claim] = []
    seen: set[tuple[Any, ...]] = set()
    # A fenced block is quoted data -- a tool's own output, a source excerpt -- so
    # a path inside one is what another program printed, not this author's claim
    # about this repository. Editing a recorded run to satisfy a linter would
    # falsify the record, so only prose citations are read as path claims (a
    # fenced ``blackheart`` invocation is still read, below, because showing the
    # command is the point of the block).
    fenced = [(block.start(1), block.end(1)) for block in _FENCE_RE.finditer(text or "")]

    def in_fence(position: int) -> bool:
        return any(start <= position < end for start, end in fenced)

    for match in _CITATION_RE.finditer(text or ""):
        if in_fence(match.start()):
            continue
        path, start, end = match.group(1), match.group(2), match.group(3)
        key: tuple[Any, ...] = ("file_line", path, start, end)
        if key in seen:
            continue
        seen.add(key)
        found.append(Claim(kind="file_line", path=path, line=int(start),
                           end_line=int(end) if end else None,
                           note=_snippet(text, match.start())))
    cited_paths = {claim.path for claim in found}
    for match in _PATH_RE.finditer(text or ""):
        if in_fence(match.start()):
            continue
        external, path = match.group(1) or "", match.group(2)
        path = external + path  # keep the marker: it is what makes it external
        if path in cited_paths:
            continue  # already read as a file_line claim, which is stronger
        key = ("file", path)
        if key in seen:
            continue
        seen.add(key)
        cited_paths.add(path)
        found.append(Claim(kind="file", path=path,
                           note=_snippet(text, match.start())))
    if include_commands:
        haystacks = [text or ""]
        # ``match.start()`` indexes the block, so keep the offset for the note.
        blocks = [(block.start(1), block.group(1)) for block in _FENCE_RE.finditer(text or "")]
        for offset, block in blocks:
            for match in _LINE_COMMAND_RE.finditer(block):
                name = match.group(1)
                sub = match.group(2) or ""
                key = ("command", name, sub)
                if key in seen:
                    continue
                seen.add(key)
                start = offset + match.start()
                found.append(Claim(kind="command", name=name, sub=sub,
                                   note=_snippet(text, start)))
        for match in _COMMAND_RE.finditer(haystacks[0]):
            name = match.group(1)
            sub = match.group(2) or ""
            key = ("command", name, sub)
            if key in seen:
                continue
            seen.add(key)
            found.append(Claim(kind="command", name=name, sub=sub,
                               note=_snippet(text, match.start())))
    return found


def _snippet(text: str, position: int, width: int = 60) -> str:
    start = max(0, position - width)
    end = min(len(text), position + width)
    return normalise_space(text[start:end])


def audit_text(
    text: str,
    *,
    root: str = ".",
    line_window: int = DEFAULT_LINE_WINDOW,
    document: Optional[str] = None,
) -> GroundingReport:
    claims = claims_from_text(text)
    report = audit_claims(claims, root=root, line_window=line_window, document=document)
    if not claims:
        report.document_errors.append(
            "no path:line citation or `blackheart <command>` reference was found; "
            "a document with no references cannot be grounded")
    return report


def require_grounded(report: GroundingReport, *, subject: str = "claim") -> None:
    """Refuse to proceed on an ungrounded report (the enforcement point)."""
    if report.ok:
        return
    failures = report.failures()
    detail = "; ".join(f"{_describe(r)}: {r.detail}" for r in failures[:3])
    raise GroundingError(
        report.status if report.status in (UNGROUNDED, CONTRADICTED) else "UNVERIFIABLE",
        f"grounding refused for {subject}: "
        + (detail or (report.document_errors[0] if report.document_errors
                      else "no claim was verified")))


# --------------------------------------------------------------------------- #
# Helpers for model-authored references
# --------------------------------------------------------------------------- #

def ground_reference(
    text: str,
    *,
    path: str = "",
    symbol: str = "",
    quote: str = "",
    line: Optional[int] = None,
) -> tuple[bool, str]:
    """Ground a symbol/quote a model produced about a file it was given.

    Returns ``(ok, reason)``. The text is the file's content the caller actually
    supplied, so this cannot be talked into accepting a file it never read.
    """
    if path and not text:
        return False, f"no content was supplied for {path!r}"
    lines = text.splitlines()
    if line is not None and (line < 1 or line > len(lines)):
        return False, f"line {line} is past the end of {path} ({len(lines)} lines)"
    if symbol:
        pattern = re.compile(r"(?<![\w$.])" + re.escape(symbol) + r"(?![\w$])")
        matches = [n for n, value in enumerate(lines, start=1) if pattern.search(value)]
        if not matches:
            return False, f"symbol {symbol!r} does not appear in {path or 'the source'}"
        if line is not None and not any(
                abs(n - line) <= DEFAULT_LINE_WINDOW for n in matches):
            nearest = min(matches, key=lambda n: abs(n - line))
            return False, (f"symbol {symbol!r} is at line {nearest} of "
                           f"{path or 'the source'}, not near line {line}")
    if quote:
        haystack = normalise_space(text)
        if normalise_space(quote) not in haystack:
            return False, f"the quoted code does not appear verbatim in {path or 'the source'}"
    return True, ""


def merge_reports(reports: Iterable[GroundingReport]) -> GroundingReport:
    merged: Optional[GroundingReport] = None
    for report in reports:
        if merged is None:
            merged = GroundingReport(root=report.root)
        merged.results.extend(report.results)
        merged.document_errors.extend(report.document_errors)
    if merged is None:
        merged = GroundingReport(root="")
    return merged


def dumps(report: GroundingReport) -> str:
    return json.dumps(report.to_dict(), indent=2, sort_keys=True, default=str)
