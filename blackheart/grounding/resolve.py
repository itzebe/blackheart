"""Ground truth for a claim: the artifacts a claim can be checked against.

Every resolver answers one question and names the artifact it read. Nothing here
guesses: a path that escapes the root, a symbol that is absent, a command that is
not registered and a test that does not exist are all *negative* answers with a
reason, never a silent pass.

The repository's own registries are the source of truth, so the gate cannot drift
from the code: commands come from the live argparse tree, engines from
``engines.ENGINE_ADAPTERS``, categories from the objective catalog, classes from
the taxonomy registry, findings from the findings repository and evidence from the
content-addressed store.
"""

from __future__ import annotations

import argparse
import os
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable, Optional

from .. import doctrine, objectives


#: How the repository writes a path, in the order a citation is resolved: the
#: root, then the package (a module path is written without ``blackheart/``), then
#: the fixture tree (a fixture is written by its own relative path), then a
#: dot-directory written without its dot (``github/workflows/ci.yml``).
SEARCH_ROOTS: tuple[str, ...] = ("", "blackheart", "tests/fixtures")

#: A dot-directory is often written without the dot. These are the ones the
#: repository's own documents cite that way.
DOTTED_DIRS: tuple[str, ...] = ("github", "openhands")


def _candidate_paths(raw: str, document_dir: Optional[Path] = None) -> list[str]:
    """Every way this repository writes ``raw``, in resolution order."""
    candidates: list[str] = []
    if document_dir is not None and str(document_dir) not in ("", "."):
        candidates.append(str(document_dir / raw))
    candidates += [f"{prefix}/{raw}" if prefix else raw for prefix in SEARCH_ROOTS]
    head = raw.split("/", 1)[0]
    if head in DOTTED_DIRS:
        candidates.append(f".{raw}")
    return candidates

#: A citation written this way names a file in a tree this repository does not
#: carry (a scanned target, an audit report, another project).
EXTERNAL_PREFIX = "external:"


class GroundingError(Exception):
    """A reference did not resolve. ``status`` is ``UNGROUNDED``/``CONTRADICTED``."""

    def __init__(self, status: str, reason: str, **context: Any) -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason
        self.context = context


@lru_cache(maxsize=4096)
def _token_re(symbol: str) -> re.Pattern[str]:
    return re.compile(r"(?<![\w$.])" + re.escape(symbol) + r"(?![\w$])")


@lru_cache(maxsize=8)
def _ignored_top_level(root: str = ".") -> frozenset[str]:
    """The top-level directories the repository's own ``.gitignore`` excludes."""
    try:
        text = (Path(root) / ".gitignore").read_text(encoding="utf-8")
    except OSError:
        return frozenset()
    names: set[str] = set()
    for line in text.splitlines():
        entry = line.strip()
        if not entry or entry.startswith(("#", "!")):
            continue
        head = entry.split("*", 1)[0].strip("/")
        if not head:
            continue
        names.add(head.split("/", 1)[0] + "/")
    return frozenset(names)


@lru_cache(maxsize=1)
def _cli_parser() -> Any:
    """The CLI parser, built once: building it costs ~0.2 s and never changes."""
    from ..cli import build_parser

    return build_parser()


@lru_cache(maxsize=1)
def _command_map() -> dict[str, Any]:
    for action in _cli_parser()._actions:  # noqa: SLF001 - argparse has no public API
        if isinstance(action, argparse._SubParsersAction):  # noqa: SLF001
            return {str(name): sub for name, sub in action.choices.items()}
    return {}


@lru_cache(maxsize=1)
def _verdict_vocabulary() -> frozenset[str]:
    allowed = set(doctrine.FINDING_VERDICTS) | set(doctrine.EXECUTION_STATUSES)
    allowed |= set(_observed_status_words(str(Path(__file__).resolve().parent.parent)))
    return frozenset(allowed)


_UPPER_WORD_RE = re.compile(r"['\"]([A-Z][A-Z0-9_]{2,40})['\"]")


@lru_cache(maxsize=2)
def _observed_status_words(package_dir: str) -> frozenset[str]:
    """Every upper-snake string literal the package carries, as its vocabulary."""
    words: set[str] = set()
    for path in Path(package_dir).rglob("*.py"):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        words.update(_UPPER_WORD_RE.findall(text))
    return frozenset(words)


def normalise_space(text: str) -> str:
    return re.sub(r"\s+", " ", text or "").strip()


class GroundTruth:
    """Resolve references against one repository root and its durable stores."""

    def __init__(
        self,
        root: str | os.PathLike = ".",
        *,
        findings_root: Optional[str | os.PathLike] = None,
        evidence_root: Optional[str | os.PathLike] = None,
        document: Optional[str | os.PathLike] = None,
    ) -> None:
        self.root = Path(root).expanduser().resolve()
        self._findings_root = findings_root
        self._evidence_root = evidence_root
        #: The document being audited, relative to the root. A README cites its
        #: own files relative to itself (`test/Fork.t.sol` in that harness), so
        #: its directory is searched before the repository's own conventions.
        self.document_dir = Path(document).parent if document else None
        self._lines: dict[Path, list[str]] = {}
        self._test_names: Optional[set[str]] = None
        #: Which search root answered the last ``resolve_path`` call.
        self.last_resolved: str = ""

    # -- files ---------------------------------------------------------- #
    def resolve_path(self, path: str) -> Path:
        """A path inside the root, or ``UNGROUNDED`` when it is absent/escapes.

        The repository writes a module path without its package prefix
        (``ingest/synthesize.py``), a fixture by its fixture-relative path and a
        workflow without the leading dot, so each of those roots is tried in
        order and ``last_resolved`` records which one answered. A citation that
        names an external tree (``external:<path>``) and a path under a
        git-ignored store are ``UNVERIFIABLE`` with the reason -- never a false
        pass and never a false failure.
        """
        raw = (path or "").strip().strip("`'\"")
        if not raw:
            raise GroundingError("UNGROUNDED", "the claim names no path")
        if raw.startswith(EXTERNAL_PREFIX):
            named = raw[len(EXTERNAL_PREFIX):]
            raise GroundingError(
                "UNVERIFIABLE",
                f"{named!r} is relative to an external tree (the target or a "
                "third-party source), which this repository cannot check")
        if os.path.isabs(raw):
            raise GroundingError(
                "UNGROUNDED", f"{raw!r} is absolute; a claim is grounded inside the root")
        for written in _candidate_paths(raw, self.document_dir):
            candidate = (self.root / written).resolve()
            try:
                inside = os.path.commonpath(
                    [str(self.root), str(candidate)]) == str(self.root)
            except ValueError:
                inside = False
            if not inside:
                raise GroundingError(
                    "UNGROUNDED", f"{raw!r} escapes the root {str(self.root)!r}")
            if not candidate.exists():
                continue
            if candidate.is_dir():
                raise GroundingError("CONTRADICTED", f"{raw!r} is a directory, not a file")
            self.last_resolved = written
            return candidate
        if self._under_ignored_store(raw):
            raise GroundingError(
                "UNVERIFIABLE",
                f"{raw!r} lives under a git-ignored store; it exists only on an "
                "operator's host and this repository cannot carry it")
        tried = ", ".join(repr(written) for written in _candidate_paths(raw, self.document_dir))
        raise GroundingError(
            "UNGROUNDED", f"{raw!r} does not exist under the root (tried {tried})")

    def _under_ignored_store(self, raw: str) -> bool:
        """Is the path under a top-level directory ``.gitignore`` excludes?"""
        first = raw.split("/", 1)[0] + "/"
        return first in _ignored_top_level(str(self.root))

    def lines(self, path: str) -> tuple[Path, list[str]]:
        resolved = self.resolve_path(path)
        if resolved not in self._lines:
            try:
                text = resolved.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                raise GroundingError(
                    "UNVERIFIABLE", f"{path!r} is unreadable: {exc}") from exc
            self._lines[resolved] = text.splitlines()
        return resolved, self._lines[resolved]

    # -- symbols and quotes --------------------------------------------- #
    def symbol_lines(self, path: str, symbol: str) -> list[int]:
        _, lines = self.lines(path)
        pattern = _token_re(symbol)
        return [index for index, line in enumerate(lines, start=1)
                if pattern.search(line)]

    def quote_line(self, path: str, quote: str) -> Optional[int]:
        """The 1-based line the whitespace-normalised quote starts on, or ``None``."""
        _, lines = self.lines(path)
        needle = normalise_space(quote)
        if not needle:
            return None
        joined: list[str] = []
        owners: list[int] = []
        for index, line in enumerate(lines, start=1):
            tokens = normalise_space(line)
            if not tokens:
                continue
            if joined:
                joined.append(" ")
                owners.append(index)
            joined.append(tokens)
            owners.extend([index] * len(tokens))
        haystack = "".join(joined)
        position = haystack.find(needle)
        if position < 0:
            return None
        return owners[position] if position < len(owners) else None

    def expect_on_line(self, path: str, line: int, expect: str) -> bool:
        _, lines = self.lines(path)
        if line < 1 or line > len(lines):
            return False
        return normalise_space(expect) in normalise_space(lines[line - 1])

    # -- registries ------------------------------------------------------ #
    def command_choices(self) -> dict[str, Any]:
        return dict(_command_map())

    def command_subs(self, name: str) -> set[str]:
        """The subcommands a command accepts: a subparser set or a *positional* choice.

        ``--language {solidity,rust,...}`` is an option's value set, not a
        subcommand list; only a positional whose value is constrained (the
        ``blackheart benchmark {list,fetch,run,model}`` shape) names subcommands.
        Reading an option's choices as subcommands made ``blackheart ingest path``
        look like a misquoted subcommand.
        """
        parser = self.command_choices().get(name)
        if parser is None:
            return set()
        for action in parser._actions:  # noqa: SLF001
            if isinstance(action, argparse._SubParsersAction):  # noqa: SLF001
                return set(action.choices)
        for action in parser._actions:  # noqa: SLF001
            choices = getattr(action, "choices", None)
            if choices and not getattr(action, "option_strings", None):
                return {str(choice) for choice in choices}
        return set()

    @staticmethod
    def engine_names() -> set[str]:
        from ..engines import ENGINE_ADAPTERS

        return set(ENGINE_ADAPTERS)

    @staticmethod
    def category_names() -> set[str]:
        return set(objectives.available_categories())

    @staticmethod
    def class_names() -> set[str]:
        from ..taxonomy import all_classes

        return {bug.key for bug in all_classes()}

    @staticmethod
    def verdict_words() -> set[str]:
        """The status vocabulary, read from the repository's own code.

        Curating this list by hand would drift from the code that emits the
        statuses, so the vocabulary is *observed*: every upper-snake string
        literal in the package plus the doctrine's verdict classes. A word that
        appears nowhere in the code is a word the repository does not carry, and
        a claim using it is ungrounded.
        """
        return set(_verdict_vocabulary())

    def test_names(self) -> set[str]:
        """Every ``def test_*`` in the suite, as ``name`` and ``path::name``."""
        if self._test_names is not None:
            return self._test_names
        names: set[str] = set()
        tests_dir = self.root / "tests"
        if not tests_dir.is_dir():
            self._test_names = names
            return names
        pattern = re.compile(r"^\s*(?:async\s+)?def\s+(test_\w+)\s*\(", re.MULTILINE)
        for path in sorted(tests_dir.rglob("test_*.py")):
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            rel = path.relative_to(self.root).as_posix()
            for match in pattern.finditer(text):
                names.add(match.group(1))
                names.add(f"{rel}::{match.group(1)}")
        self._test_names = names
        return names

    # -- durable stores -------------------------------------------------- #
    def finding(self, finding_id: str) -> Any:
        from ..findings import FindingRepository
        from ..store_paths import findings_root

        root = self._findings_root or findings_root()
        record = FindingRepository(root).get(finding_id)
        if record is None:
            raise GroundingError(
                "UNGROUNDED",
                f"finding {finding_id!r} is not in the findings repository at {root!r}")
        return record

    def evidence(self, evidence_id: str) -> Any:
        from ..evidence import EvidenceStore
        from ..store_paths import evidence_root

        root = self._evidence_root or evidence_root()
        record = EvidenceStore(root).get(evidence_id)
        if record is None:
            raise GroundingError(
                "UNGROUNDED",
                f"evidence {evidence_id!r} does not resolve in the store at {root!r}")
        return record

    # -- convenience ------------------------------------------------------ #
    def read_text(self, path: str) -> str:
        resolved = self.resolve_path(path)
        try:
            return resolved.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise GroundingError("UNVERIFIABLE", f"{path!r} is unreadable: {exc}") from exc

    def files_named(self, name: str, *, limit: int = 20) -> list[Path]:
        """Paths whose basename or relative path ends with ``name``."""
        needle = name.strip().strip("/")
        found: list[Path] = []
        if not needle:
            return found
        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = [d for d in dirnames
                           if d not in {".git", "__pycache__", "node_modules", ".venv"}]
            for filename in filenames:
                path = Path(dirpath) / filename
                rel = path.relative_to(self.root).as_posix()
                if rel == needle or rel.endswith("/" + needle) or filename == needle:
                    found.append(path)
                    if len(found) >= limit:
                        return found
        return found


def iter_lines_with_numbers(lines: Iterable[str]) -> Iterable[tuple[int, str]]:
    return enumerate(lines, start=1)
