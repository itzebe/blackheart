"""Walk any tree without crashing or lying about what was read.

The walker never follows a symlink (so a cycle cannot loop it), never raises on
a permission error or a vanished file, caps how much it reads, and classifies
every file it meets: source, binary, oversized, unreadable or skipped. A file
it could not read is recorded with the reason, not silently dropped.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from .detect import detect_language

DEFAULT_SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", "node_modules", "target", "dist", "build",
    "__pycache__", ".venv", "venv", ".mypy_cache", ".pytest_cache",
    ".yarn", ".pnpm-store",
})
DEFAULT_MAX_FILE_BYTES = 2_000_000


def _is_test_file(name: str) -> bool:
    """A test/spec file is not production source (a vendored tool is not either).

    Matches ``*.test.*`` / ``*.spec.*`` / ``test_*`` / ``*_test.py`` -- the same
    harness exclusion the source-tree hygiene applies to directories, at the file
    level, so a ``*.test.js`` fixture cannot read as a production gap.
    """
    lowered = name.casefold()
    if lowered.startswith(("test_", "test-", "spec_", "spec-")):
        return True
    if lowered.endswith(("_test.py", "_test.go", "_test.rs", "_test.ts")):
        return True
    return any(part in ("test", "spec") for part in lowered.split(".")[:-1])


@dataclass(frozen=True)
class FileRecord:
    path: str
    absolute: str
    size: int
    kind: str          # source | binary | oversized | unreadable | skipped
    language: str = ""
    reason: str = ""

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "size": self.size,
            "kind": self.kind,
            "language": self.language,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class WalkResult:
    root: str
    files: tuple[FileRecord, ...]
    skipped_dirs: tuple[str, ...]

    def to_dict(self) -> dict:
        return {
            "root": self.root,
            "files": [f.to_dict() for f in self.files],
            "skipped_dirs": list(self.skipped_dirs),
        }


def _relative(path: Path, root: Path) -> str:
    return str(path.relative_to(root)) if path.is_relative_to(root) else str(path)


def _classify_file(path: Path, rel: str, max_file_bytes: int) -> FileRecord:
    hint = detect_language(path.name, "")
    try:
        stat = path.lstat()
    except OSError as exc:
        return FileRecord(rel, str(path), 0, "unreadable", hint, str(exc))
    if path.is_symlink():
        return FileRecord(rel, str(path), stat.st_size, "skipped", hint,
                          "symlink (not followed)")
    if not path.is_file():
        return FileRecord(rel, str(path), stat.st_size, "skipped", hint,
                          "not a regular file")
    if stat.st_size > max_file_bytes:
        return FileRecord(rel, str(path), stat.st_size, "oversized", hint,
                          f"{stat.st_size} > {max_file_bytes} bytes")
    try:
        raw = path.read_bytes()
    except OSError as exc:
        return FileRecord(rel, str(path), stat.st_size, "unreadable", hint, str(exc))
    if b"\x00" in raw[:8192]:
        return FileRecord(rel, str(path), stat.st_size, "binary", hint,
                          "NUL byte in the first 8 KiB")
    text = raw.decode("utf-8", errors="replace")
    return FileRecord(rel, str(path), stat.st_size, "source",
                      detect_language(path.name, text))


def walk_tree(root: str | Path, *, max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
              skip_dirs: frozenset[str] = DEFAULT_SKIP_DIRS) -> WalkResult:
    root_path = Path(root).expanduser()
    if not root_path.exists():
        raise FileNotFoundError(str(root_path))
    if root_path.is_file():
        return WalkResult(str(root_path),
                          (_classify_file(root_path, root_path.name, max_file_bytes),), ())
    records: list[FileRecord] = []
    skipped: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root_path, followlinks=False):
        dirnames.sort()
        keep: list[str] = []
        for name in dirnames:
            full = Path(dirpath) / name
            if name in skip_dirs or full.is_symlink():
                skipped.append(_relative(full, root_path))
            else:
                keep.append(name)
        dirnames[:] = keep
        for name in sorted(filenames):
            if _is_test_file(name):
                continue
            path = Path(dirpath) / name
            record = _classify_file(path, _relative(path, root_path), max_file_bytes)
            if record.kind == "skipped" and record.reason == "not a regular file":
                continue
            records.append(record)
    return WalkResult(str(root_path), tuple(records), tuple(sorted(set(skipped))))
