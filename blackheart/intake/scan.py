"""One honest pass over any tree: what it contains, what was opened, what was not.

The intake traverses any repository -- old, huge, mixed, malformed -- and never
crashes on a file. It opens the languages that have a scanner, records the
languages that do not as named gaps, and refuses to call a partial pass clean.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from .detect import PRODUCTION
from .walk import DEFAULT_MAX_FILE_BYTES, DEFAULT_SKIP_DIRS, FileRecord, walk_tree


@dataclass(frozen=True)
class LanguageReport:
    language: str
    files: int
    scanner: str
    status: str          # SCANNED | SCANNED_WITH_ERRORS | UNSCANNED | ALLOWED | ERROR
    units: int = 0
    errors: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "language": self.language,
            "files": self.files,
            "scanner": self.scanner,
            "status": self.status,
            "units": self.units,
            "errors": list(self.errors),
        }


@dataclass(frozen=True)
class UniversalIntake:
    root: str
    status: str          # COMPLETE | PARTIAL | INCOMPLETE | BLOCKED | EMPTY
    files: tuple[FileRecord, ...]
    languages: dict[str, int]
    reports: tuple[LanguageReport, ...]
    skipped_dirs: tuple[str, ...]
    oversized: tuple[str, ...]
    binary: tuple[str, ...]
    unreadable: tuple[str, ...]
    reasons: tuple[str, ...]

    @property
    def complete(self) -> bool:
        return self.status == "COMPLETE"

    def to_dict(self) -> dict:
        return {
            "root": self.root,
            "status": self.status,
            "complete": self.complete,
            "languages": dict(sorted(self.languages.items())),
            "reports": [r.to_dict() for r in self.reports],
            "skipped_dirs": list(self.skipped_dirs),
            "oversized": list(self.oversized),
            "binary": list(self.binary),
            "unreadable": list(self.unreadable),
            "reasons": list(self.reasons),
            "files": [f.to_dict() for f in self.files],
        }


def _read(record: FileRecord) -> str:
    return Path(record.absolute).read_text(encoding="utf-8", errors="replace")


def _scan_solidity(records: list[FileRecord]) -> tuple[int, list[str]]:
    from ..ingest.solidity import scan_source

    units: int = 0
    errors: list[str] = []
    for record in records:
        try:
            units += len(scan_source(_read(record), record.absolute))
        except Exception as exc:  # noqa: BLE001 -- per-file isolation
            errors.append(f"{record.path}: {type(exc).__name__}: {exc}")
    return units, errors


def _scan_vyper(records: list[FileRecord]) -> tuple[int, list[str]]:
    from ..ingest.vyper import scan_vyper

    units: int = 0
    errors: list[str] = []
    for record in records:
        try:
            report = scan_vyper(_read(record), record.absolute)
            units += len(report.functions)
            errors.extend(f"{record.path}: {e}" for e in report.errors)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{record.path}: {type(exc).__name__}: {exc}")
    return units, errors


def _scan_rust(root: str) -> tuple[int, list[str]]:
    from ..ingest.rust import ingest_rust

    report = ingest_rust(root)
    return len(report.modules), list(report.errors)


def _scan_go(root: str) -> tuple[int, list[str]]:
    from ..ingest.golang import ingest_go

    report = ingest_go(root)
    return len(report.packages), list(report.errors)


def _scan_js_ts(root: str) -> tuple[int, list[str]]:
    from ..scan.engine import scan_tree

    report = scan_tree(root, languages={"JavaScript/TypeScript"})
    units = sum(
        c.files for c in report.coverage if c.language == "JavaScript/TypeScript"
    )
    return units, []


def _scan_python(root: str) -> tuple[int, list[str]]:
    from ..scan.engine import scan_tree

    report = scan_tree(root, languages={"Python"})
    units = sum(c.files for c in report.coverage if c.language == "Python")
    return units, []


def _scan_c_cpp(root: str) -> tuple[int, list[str]]:
    from ..scan.engine import scan_tree

    report = scan_tree(root, languages={"C/C++"})
    units = sum(c.files for c in report.coverage if c.language == "C/C++")
    return units, []


def _scan_java(root: str) -> tuple[int, list[str]]:
    from ..ingest.java import ingest_java

    report = ingest_java(root)
    return len(report.classes), list(report.errors)


def _scan_csharp(root: str) -> tuple[int, list[str]]:
    from ..ingest.csharp import ingest_csharp

    report = ingest_csharp(root)
    return len(report.classes), list(report.errors)


def _scan_php(root: str) -> tuple[int, list[str]]:
    from ..ingest.php import ingest_php

    report = ingest_php(root)
    return len(report.classes), list(report.errors)


def _scan_by_language(root: str, language: str) -> tuple[int, list[str]]:
    from ..scan.engine import scan_tree

    report = scan_tree(root, languages={language})
    units = sum(c.files for c in report.coverage if c.language == language)
    return units, []


def _scan_shell(root: str) -> tuple[int, list[str]]:
    return _scan_by_language(root, "Shell")


def _scan_sql(root: str) -> tuple[int, list[str]]:
    return _scan_by_language(root, "SQL")


def _scan_protobuf(root: str) -> tuple[int, list[str]]:
    return _scan_by_language(root, "Protobuf")


_SCANNERS = {
    "solidity": ("scan_source", _scan_solidity),
    "vyper": ("scan_vyper", _scan_vyper),
    "rust": ("ingest_rust", _scan_rust),
    "go": ("ingest_go", _scan_go),
    "javascript": ("scan_tree", _scan_js_ts),
    "typescript": ("scan_tree", _scan_js_ts),
    "python": ("scan_tree", _scan_python),
    "c": ("scan_tree", _scan_c_cpp),
    "cpp": ("scan_tree", _scan_c_cpp),
    "java": ("ingest_java", _scan_java),
    "csharp": ("ingest_csharp", _scan_csharp),
    "php": ("ingest_php", _scan_php),
    "shell": ("scan_tree", _scan_shell),
    "sql": ("scan_tree", _scan_sql),
    "protobuf": ("scan_tree", _scan_protobuf),
}


def intake(root: str | Path, *, max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
           allow_unscanned: tuple[str, ...] = (),
           skip_dirs: frozenset[str] = DEFAULT_SKIP_DIRS) -> UniversalIntake:
    walk = walk_tree(root, max_file_bytes=max_file_bytes, skip_dirs=skip_dirs)
    production = [r for r in walk.files if r.language in PRODUCTION]
    languages = Counter(r.language for r in production)
    allowed = {a.casefold() for a in allow_unscanned}

    reports: list[LanguageReport] = []
    reasons: list[str] = []
    for language, count in sorted(languages.items()):
        name, scanner = _SCANNERS.get(language, ("", None))
        if scanner is None:
            status = "ALLOWED" if language.casefold() in allowed else "UNSCANNED"
            reports.append(LanguageReport(language, count, "", status))
            if status == "UNSCANNED":
                reasons.append(f"{language}: {count} production file(s), no scanner")
            continue
        records = [r for r in production if r.language == language]
        try:
            units, errors = (scanner(records) if language in ("solidity", "vyper")  # type: ignore[operator]
                             else scanner(walk.root))  # type: ignore[operator]
            status = "SCANNED_WITH_ERRORS" if errors else "SCANNED"
        except Exception as exc:  # noqa: BLE001 -- the tree must still complete
            units, errors, status = 0, [f"{type(exc).__name__}: {exc}"], "ERROR"
        reports.append(LanguageReport(language, count, name, status, units, tuple(errors)))
        if errors:
            reasons.append(f"{language}: {len(errors)} scanner error(s)")

    oversized = tuple(r.path for r in production if r.kind == "oversized")
    binary = tuple(r.path for r in production if r.kind == "binary")
    unreadable = tuple(r.path for r in production if r.kind == "unreadable")
    if oversized:
        reasons.append(f"{len(oversized)} production file(s) exceed the size cap and were not read")
    if binary:
        reasons.append(f"{len(binary)} production file(s) are binary and were not parsed")
    if unreadable:
        reasons.append(f"{len(unreadable)} production file(s) could not be read")

    unallowed = [r for r in reports if r.status == "UNSCANNED"]
    allowed_only = [r for r in reports if r.status == "ALLOWED"]
    hard_gaps = bool(oversized or binary or unreadable) or any(
        r.status in ("ERROR", "SCANNED_WITH_ERRORS") for r in reports)
    if not production:
        status = "EMPTY"
        reasons.append("no production source was found; this is not a clean result")
    elif unallowed or hard_gaps:
        scanned_any = any(r.status in ("SCANNED", "SCANNED_WITH_ERRORS") for r in reports)
        status = "INCOMPLETE" if scanned_any else "BLOCKED"
    elif allowed_only:
        status = "PARTIAL"
    else:
        status = "COMPLETE"

    return UniversalIntake(
        root=walk.root,
        status=status,
        files=walk.files,
        languages=dict(sorted(languages.items())),
        reports=tuple(reports),
        skipped_dirs=walk.skipped_dirs,
        oversized=oversized,
        binary=binary,
        unreadable=unreadable,
        reasons=tuple(reasons),
    )
