"""The repository's own documents, audited as claims.

`blackheart ground <file>` grounds one document the operator names. That is the
wrong shape for the failure it exists to stop: the documents an agent writes --
``AGENTS.md``, ``README.md``, ``CHANGELOG.md``, ``docs/``, ``skills/`` -- are
exactly the ones nobody remembers to audit, and a hallucinated path, test or
command in them is read by the next agent as fact.

So this module audits the whole documentation set in one pass. The rule is the
gate's own: a citation that names a file, a ``file:line``, a test or a
``blackheart`` command must resolve, and a claim that names something this
repository does not hold is a hallucination.

One distinction is load-bearing and it is why this is not just a loop over
:func:`blackheart.grounding.audit.audit_text`. A document may legitimately cite a
path in a *third-party* tree (``bughunter/tools/scope_checker.py`` in a target's
repository) or a URL. Those are ``UNVERIFIABLE`` here -- they are not claims about
this repository -- and failing the build on them would teach the operator to
ignore the gate. A **false** claim is the only failure: ``UNGROUNDED`` (the path,
test or command does not exist) or ``CONTRADICTED`` (it exists and says something
else). The exit code carries exactly that, and the unverifiable count is printed
beside it so "nothing false" is never read as "everything checked".
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

from .audit import CONTRADICTED, GROUNDED, UNGROUNDED, ClaimResult, audit_text

#: The documentation an agent writes and the next agent reads. Build output,
#: vendored trees and generated reports are not documentation and are excluded --
#: a generated report is grounded against its record, not against the tree.
DOC_GLOBS: tuple[str, ...] = (
    "README.md",
    "AGENTS.md",
    "CHANGELOG.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "docs/**/*.md",
    "skills/**/*.md",
    "agents/**/*.md",
)

#: Directories that never hold the repository's own documentation.
_EXCLUDED = ("node_modules", "vendor", "lib/", "build/", "out/", "dist/",
             "research/private", ".git")

FAILING = (UNGROUNDED, CONTRADICTED)


@dataclass
class DocAudit:
    """One document's claims and what became of them."""

    path: str
    claims: int = 0
    ungrounded: int = 0
    contradicted: int = 0
    unverifiable: int = 0
    grounded: int = 0
    failures: list[ClaimResult] = field(default_factory=list)

    @property
    def false_claim(self) -> bool:
        return bool(self.ungrounded or self.contradicted)

    def to_dict(self) -> dict:
        return {
            "path": self.path, "claims": self.claims,
            "grounded": self.grounded, "unverifiable": self.unverifiable,
            "ungrounded": self.ungrounded, "contradicted": self.contradicted,
            "failures": [
                {"kind": r.claim.kind, "name": r.claim.path or r.claim.name,
                 "status": r.status, "detail": r.detail}
                for r in self.failures
            ],
        }

    def line(self) -> str:
        state = "FALSE" if self.false_claim else "ok"
        return (f"{state:<5} {self.path}: {self.claims} claim(s), "
                f"{self.grounded} grounded, {self.unverifiable} unverifiable, "
                f"{self.ungrounded} ungrounded, {self.contradicted} contradicted")


@dataclass
class SelfAudit:
    """The whole documentation set."""

    root: str = "."
    documents: list[DocAudit] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def claims(self) -> int:
        return sum(d.claims for d in self.documents)

    @property
    def grounded(self) -> int:
        return sum(d.grounded for d in self.documents)

    @property
    def unverifiable(self) -> int:
        return sum(d.unverifiable for d in self.documents)

    @property
    def ungrounded(self) -> int:
        return sum(d.ungrounded for d in self.documents)

    @property
    def contradicted(self) -> int:
        return sum(d.contradicted for d in self.documents)

    @property
    def ok(self) -> bool:
        """Only a *false* claim fails; an unverifiable one is counted."""
        return not (self.ungrounded or self.contradicted)

    @property
    def exit_code(self) -> int:
        return 0 if self.ok else 2

    @property
    def false_documents(self) -> list[DocAudit]:
        return [d for d in self.documents if d.false_claim]

    def verdict_line(self) -> str:
        state = "GROUNDED" if self.ok else "HALLUCINATED"
        return (f"{state}: {len(self.documents)} document(s), {self.claims} "
                f"claim(s), {self.ungrounded} ungrounded, "
                f"{self.contradicted} contradicted, "
                f"{self.unverifiable} unverifiable (external, not checked here)")

    def to_dict(self) -> dict:
        return {
            "root": self.root, "ok": self.ok, "claims": self.claims,
            "grounded": self.grounded,
            "ungrounded": self.ungrounded, "contradicted": self.contradicted,
            "unverifiable": self.unverifiable,
            "documents": [d.to_dict() for d in self.documents],
            "errors": list(self.errors),
        }

    def render(self) -> str:
        out = [self.verdict_line(), ""]
        for doc in self.documents:
            if doc.claims:
                out.append("  " + doc.line())
            for failure in doc.failures:
                out.append(f"      {failure.status}: {failure.claim.kind} "
                           f"{failure.claim.path or failure.claim.name} "
                           f"-- {failure.detail}")
        for error in self.errors:
            out.append(f"  ! {error}")
        if self.ok and not self.claims:
            out.append("  no citation was found in any document; a set with no "
                       "references cannot be read as grounded")
        return "\n".join(out)


def documentation_paths(root: str | Path = ".",
                        globs: Iterable[str] = DOC_GLOBS) -> list[Path]:
    """Every documentation file under ``root``, sorted, minus excluded trees."""
    base = Path(root)
    found: dict[str, Path] = {}
    for pattern in globs:
        for path in base.glob(pattern):
            if not path.is_file():
                continue
            rel = path.relative_to(base).as_posix()
            if any(part in rel for part in _EXCLUDED):
                continue
            found[rel] = path
    return [found[rel] for rel in sorted(found)]


def audit_repository(root: str | Path = ".", *,
                     paths: Optional[Iterable[Path]] = None) -> SelfAudit:
    """Audit every documentation file's claims against the tree.

    A document with no reference at all is counted and skipped: it makes no
    claim, so it cannot make a false one. That is different from the single-file
    gate, where "no citation" means the operator asked for a grounding that is not
    there.
    """
    base = Path(root)
    report = SelfAudit(root=str(base))
    candidates = list(paths) if paths is not None else documentation_paths(base)
    for path in candidates:
        rel = path.relative_to(base).as_posix() if path.is_absolute() else path.as_posix()
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            report.errors.append(f"cannot read {rel}: {exc}")
            continue
        grounded = audit_text(text, root=str(base), document=rel)
        doc = DocAudit(path=rel, claims=len(grounded.results))
        for result in grounded.results:
            if result.status == GROUNDED:
                doc.grounded += 1
            elif result.status == UNGROUNDED:
                doc.ungrounded += 1
                doc.failures.append(result)
            elif result.status == CONTRADICTED:
                doc.contradicted += 1
                doc.failures.append(result)
            else:
                doc.unverifiable += 1
        report.documents.append(doc)
    return report

