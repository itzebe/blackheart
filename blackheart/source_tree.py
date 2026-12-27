"""One source-tree hygiene for every reader: what a tree *is*.

Two questions a reader can ask of a path, and the same answer everywhere:

* is this a *build* path (compiler output, a vendored dependency, a VCS or tool
  cache)? Such a file is never evidence of what the tree is, and it is not the
  target's own code.
* is this a *harness* path (a test, a script, a mock, a fuzzer corpus)? It is
  real code, but it is not the protocol's attack surface.

The rules lived in three modules before this one -- ``control.load_source_tree``,
``delta_audit`` and ``ingest.detect_language`` -- and they drifted: the language
detector counted a Vyper protocol's 60 Python test files and decided the tree was
a Python project, so a Vyper target was refused by the Solidity pipeline as "not
Solidity, its language is Python". A tree's language is a claim about its
*production* code, so the denominator has to be production code.

``vendor`` is deliberately in :data:`NON_SOURCE_DIRS` and not in
:data:`BUILD_DIRS`: a Solidity project may keep real, compilable sources under
``vendor/`` (the Twyne wrapper does), but a vendored dependency is never evidence
of the tree's own language.
"""

from __future__ import annotations

import re
from pathlib import Path

__all__ = [
    "BUILD_DIRS", "GENERATED_TEST_RE", "HARNESS_DIRS", "NON_SOURCE_DIRS",
    "is_build_path", "is_harness_path", "is_production_path",
]

#: A harness tree is not the target's attack surface. ``corpus`` is where a
#: fuzzer writes the repro it generated (an Echidna run drops
#: ``corpus/echidna/foundry/Test.<n>.sol``, which imports ``forge-std``); reading
#: one made a harness derive the whole forge-std library set -- 1,149 helpers
#: merged into every contract, minutes of work, and ``console``/``MockERC20``
#: standing in the target's surface.
HARNESS_DIRS: frozenset[str] = frozenset({
    "test", "tests", "script", "scripts", "mock", "mocks", "snapshots", "dev",
    "corpus",
    # Fuzzing / formal-verification harness dirs. A harness often *disables* a
    # guard so the fuzzer can reach the body (Frax's echidna copy comments out
    # ``onlyOwnerOrFactory``), so reading it as production reported a guarded
    # setter as unguarded -- a false positive, worse than a gap.
    "echidna", "medusa", "halmos", "certora", "crytic", "fuzz", "fuzzing",
})

#: Compiler output, vendored dependencies and tool caches. Never the tree's own
#: code, and never a target's attack surface.
BUILD_DIRS: frozenset[str] = frozenset({"out", "lib", "cache", "node_modules", ".git"})

#: Every path that cannot be evidence of what a tree is: the build paths above
#: plus a Rust ``target``, a vendored ``vendor`` and the Python tool caches. A
#: *reader* may still read ``vendor`` (a project can keep compilable sources
#: there); a *language decision* may not count it.
NON_SOURCE_DIRS: frozenset[str] = BUILD_DIRS | frozenset({
    "target", "vendor", "__pycache__", ".venv", "venv", ".mypy_cache",
    ".pytest_cache", ".ruff_cache", ".tox", "dist", "build",
})

#: A generated repro's own name: Echidna writes ``Test.<digits>.sol`` beside the
#: project it exercised, even when that is not under ``corpus/``.
GENERATED_TEST_RE = re.compile(r"^Test\.\d+\.sol$")

#: Solidity test/script suffixes. A file named this way is a harness whatever
#: directory it sits in.
_HARNESS_SUFFIXES = (".t.sol", ".s.sol")


def _parts(relative: Path | str) -> tuple[str, ...]:
    path = Path(relative)
    return path.parts[:-1]


def is_build_path(relative: Path | str) -> bool:
    """True when any parent directory is compiler output or a dependency."""
    return any(part in BUILD_DIRS for part in _parts(relative))


def is_harness_path(relative: Path | str) -> bool:
    """True when the file is a test, a script, a mock or a generated repro."""
    path = Path(relative)
    if any(part in HARNESS_DIRS for part in _parts(path)):
        return True
    return bool(GENERATED_TEST_RE.match(path.name)) or path.name.endswith(_HARNESS_SUFFIXES)


def is_production_path(relative: Path | str) -> bool:
    """True when a reader may count this file as the tree's own code."""
    path = Path(relative)
    if any(part in NON_SOURCE_DIRS for part in _parts(path)):
        return False
    return not is_harness_path(path)


def relative_parts(root: Path | str, path: Path | str) -> tuple[str, ...]:
    """``path``'s parts *relative to the root the operator named*, else its own.

    Every walker here has to judge a file against the root it was handed:
    naming a harness directory directly means that directory *is* the target.
    ``js_ts_synth`` and ``py_synth`` compared absolute parts, so a model that
    exists looked absent for any tree whose own path held a ``tests/`` segment --
    a bug class this repository has now found three times, which is why the
    conversion lives here instead of in each walker.
    """
    try:
        return Path(path).relative_to(Path(root)).parts
    except ValueError:
        return Path(path).parts


def relative_skipped(root: Path | str, path: Path | str,
                     skip_dirs: frozenset[str] | set[str]) -> bool:
    """True when ``path`` sits under one of ``skip_dirs`` relative to ``root``."""
    return any(part in skip_dirs for part in relative_parts(root, path))
