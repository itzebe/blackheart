"""Universal intake: traverse any tree and report what can and cannot be modelled."""

from .detect import LANGUAGE_BY_EXT, PRODUCTION, SCANNED, detect_language
from .scan import LanguageReport, UniversalIntake, intake
from .walk import (
    DEFAULT_MAX_FILE_BYTES,
    DEFAULT_SKIP_DIRS,
    FileRecord,
    WalkResult,
    walk_tree,
)

__all__ = [
    "DEFAULT_MAX_FILE_BYTES",
    "DEFAULT_SKIP_DIRS",
    "FileRecord",
    "LANGUAGE_BY_EXT",
    "LanguageReport",
    "PRODUCTION",
    "SCANNED",
    "UniversalIntake",
    "WalkResult",
    "detect_language",
    "intake",
    "walk_tree",
]
