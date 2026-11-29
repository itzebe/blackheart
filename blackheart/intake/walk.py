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
})
DEFAULT_MAX_FILE_BYTES = 2_000_000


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


def walk_tree(root: str | Path, *, max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
              skip_dirs: frozenset[str] = DEFAULT_SKIP_DIRS) -> WalkResult:
    root_path = Path(root).expanduser()
    if not root_path.exists():
        raise FileNotFoundError(str(root_path))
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
            path = Path(dirpath) / name
            rel = _relative(path, root_path)
            hint = detect_language(name, "")
            try:
                stat = path.lstat()
            except OSError as exc:
                records.append(FileRecord(rel, str(path), 0, "unreadable", hint, str(exc)))
                continue
            if path.is_symlink():
                records.append(FileRecord(rel, str(path), stat.st_size, "skipped", hint,
                                          "symlink (not followed)"))
                continue
            if not path.is_file():
                continue
            if stat.st_size > max_file_bytes:
                records.append(FileRecord(
                    rel, str(path), stat.st_size, "oversized", hint,
                    f"{stat.st_size} > {max_file_bytes} bytes"))
                continue
            try:
                raw = path.read_bytes()
            except OSError as exc:
                records.append(FileRecord(rel, str(path), stat.st_size, "unreadable",
                                          hint, str(exc)))
                continue
            if b"\x00" in raw[:8192]:
                records.append(FileRecord(rel, str(path), stat.st_size, "binary", hint,
                                          "NUL byte in the first 8 KiB"))
                continue
            text = raw.decode("utf-8", errors="replace")
            records.append(FileRecord(rel, str(path), stat.st_size, "source",
                                      detect_language(name, text)))
    return WalkResult(str(root_path), tuple(records), tuple(sorted(set(skipped))))
