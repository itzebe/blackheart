"""What a tree is, and which ways in it admits.

Detection reuses the scanner's own language counts and the one language
registry, so the playbook cannot claim a language the rest of the repository
does not know. A technique whose need is absent is reported with the need, never
silently dropped.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from .model import DEEP, NOT_APPLICABLE, UNAVAILABLE, Technique

#: Needs a source tree can satisfy; anything else is a reason it cannot.
_SOURCE_NEEDS = frozenset({"source", "tool"})


@dataclass(frozen=True)
class Context:
    root: str
    languages: tuple[str, ...]
    counts: dict[str, int]
    tiers: dict[str, str]
    derivable: bool
    git: bool
    #: Compiled runtime artifacts the tree carries (``out/``, ``artifacts/``,
    #: ``build/``). A deep bytecode technique can read these; a delegated one
    #: still names its command.
    artifacts: tuple[str, ...] = ()
    #: Directories the readers do not follow, so an empty tree explains itself.
    symlinks: tuple[str, ...] = ()


def _symlinked_dirs(root: Path, *, limit: int = 8,
                    dir_budget: int = 4_000) -> tuple[str, ...]:
    """Symlinked directories under ``root``, which no reader follows.

    ``os.walk(followlinks=False)`` lists a symlinked directory without
    descending into it, so this costs one stat per directory and stops after
    ``dir_budget`` of them.
    """
    found: list[str] = []
    seen = 0
    for dirpath, dirnames, _files in os.walk(root, followlinks=False):
        for name in sorted(dirnames):
            full = Path(dirpath) / name
            if full.is_symlink():
                if len(found) < limit:
                    found.append(str(full.relative_to(root)))
                continue
            seen += 1
            if seen >= dir_budget:
                return tuple(found)
    return tuple(found)


def _in_git_tree(path: Path) -> bool:
    return any((candidate / ".git").exists() for candidate in (path, *path.parents))


def detect(root: str | Path) -> Context:
    from .. import languages as registry
    from ..scan import detect_languages

    from .deep import artifact_files

    path = Path(root).expanduser()
    counts = detect_languages(path)
    names = tuple(counts)
    return Context(
        root=str(path),
        languages=names,
        counts=counts,
        tiers={name: registry.tier(name) for name in names},
        derivable=any(registry.derivable(name) for name in names),
        git=_in_git_tree(path),
        artifacts=artifact_files(str(path)) if path.is_dir() else (),
        symlinks=_symlinked_dirs(path) if path.is_dir() else (),
    )


def status_for(technique: Technique, context: Context, *,
               bytecode_supplied: bool = False) -> tuple[str, str]:
    """``("", "")`` when the technique can run, else its status and the reason.

    ``bytecode_supplied`` says the operator handed the playbook the two runtime
    programs ``blindspot`` needs (``--target-code``/``--control-code``), which a
    source tree does not otherwise carry.
    """
    # A compiled runtime is a surface the tree carries whatever source languages
    # it has (or lacks): a deployment bundle with no source is a target, and the
    # bytecode reader is the way in, not a reason to call the tree blind.
    if (technique.executor == DEEP and "bytecode" in technique.needs
            and context.artifacts):
        return ("", "")
    if not technique.applies_to(context.languages):
        return (NOT_APPLICABLE,
                "the tree carries no " + " / ".join(technique.languages) + " source")
    for need in technique.needs:
        if need in _SOURCE_NEEDS:
            continue
        if need == "model":
            if not context.derivable:
                return (UNAVAILABLE,
                        "no executable model is derivable from this tree's languages")
            continue
        if need == "git":
            if not context.git:
                return (NOT_APPLICABLE,
                        "not a git work tree, so there is no change to attack")
            continue
        if need == "bytecode":
            if technique.executor == DEEP and context.artifacts:
                continue
            if bytecode_supplied and technique.key == "blindspot":
                continue
            if technique.key == "blindspot":
                return (UNAVAILABLE,
                        "needs the target's runtime bytecode and its patched "
                        "twin's: supply --target-code and --control-code, or run "
                        "`blackheart blindspot --source PATH --target-code HEX "
                        "--control-code HEX`")
            return (UNAVAILABLE,
                    "needs a deployed runtime or compiled bytecode, not source "
                    "alone (a build under out/, artifacts/, build/ or "
                    "deployments/ would give it one)")
        if need == "runtime":
            return (UNAVAILABLE, "needs a runtime this host does not provide")
        return (UNAVAILABLE, f"needs {need}, which this tree does not provide")
    return ("", "")
