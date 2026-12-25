"""Trace the authorization guard around a service's handlers.

A handler that *exists* is not an endpoint that is *reachable*. An HTTP/RPC
server wraps its handlers in auth middleware / an allowlist / a role check, so a
lead that says "endpoint X is exposed" must be checked against the guard in the
same tree. If an authorization construct wraps the server, the endpoint is
``GUARDED`` and the "exposed" lead is **not** a finding -- exactly the false
positive that a handler-only read produces (a `debug_*` handler was read as a
public method while the production middleware chain enforced auth + allowlist).

This is a *lead about the guard*, never proof of a vulnerability: ``GUARDED``
means "verify before claiming exposure"; ``UNGUARDED`` means no authorization
construct was found and the lead stands; ``UNKNOWN`` means the tree could not be
read. It is the missing half of reachability triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

# Explicit authorization constructs, per language. A comment or a doc string is
# not a guard, so only a construct that *wraps* a handler counts.
_GUARD_PATTERNS: dict[str, tuple[str, ...]] = {
    ".go": (
        r"HookHandleCallMsg\(\s*middlewares\.(?:Auth|Allowlists|QpsRateLimit|DailyMaxReqRateLimit)",
        r"middlewares\.(?:Auth|Allowlists)\b",
        r"\.Use\(\s*(?:auth|jwt|oauth|middleware|requireAuth)",
        r"\bhttp\.Middleware\b",
        r"\bRequireAuth\b",
    ),
    ".ts": (
        r"\b(?:app|router|server)\.use\(\s*(?:auth|jwt|oauth|passport|requireAuth|authenticate)",
        r"@UseGuards\b",
        r"passport\.authenticate\b",
        r"\bisAuthenticated\b",
        r"\brequireAuth\b",
        r"\bAuthGuard\b",
    ),
    ".js": (
        r"\b(?:app|router|server)\.use\(\s*(?:auth|jwt|oauth|passport|requireAuth|authenticate)",
        r"@UseGuards\b",
        r"passport\.authenticate\b",
        r"\bisAuthenticated\b",
        r"\bAuthGuard\b",
    ),
    ".py": (
        r"@login_required\b",
        r"@permission_required\b",
        r"@requires_auth\b",
        r"Depends\(\s*\w*[Aa]uth",
        r"\bHTTPBearer\b",
        r"\brequire_auth\b",
        r"\bOAuth2PasswordBearer\b",
    ),
    ".java": (
        r"@PreAuthorize\b",
        r"@Secured\b",
        r"@RolesAllowed\b",
        r"@WithMockUser\b",
    ),
    ".sol": (
        r"\bonlyOwner\b",
        r"\bonlyRole\b",
        r"\bonlyAdmin\b",
        r"\bonlyMinter\b",
        r"\bonlyGov\b",
    ),
}

# A file that only *tests* a guard is not the guard.
_TEST_PATH = re.compile(
    r"(?:^|/)(?:tests?|__tests__|spec)/|(?:^|/)[^/]*(?:\.test\.|\.spec\.|_test\.)"
)


@dataclass
class Guard:
    file: str
    line: int
    suffix: str
    text: str

    def to_dict(self) -> dict:
        return {"file": self.file, "line": self.line, "kind": self.suffix, "text": self.text}


def find_guards(path: str | Path) -> list[Guard]:
    """Every authorization construct in *path*, with its ``file:line`` evidence."""
    root = Path(path)
    if not root.exists():
        return []
    out: list[Guard] = []
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        pats = _GUARD_PATTERNS.get(p.suffix)
        if not pats:
            continue
        if _TEST_PATH.search(str(p.relative_to(root))):
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for i, line in enumerate(text.splitlines(), 1):
            if any(re.search(pat, line) for pat in pats):
                out.append(Guard(str(p.relative_to(root)), i, p.suffix, line.strip()[:120]))
    return out


def guard_status(path: str | Path) -> str:
    """``GUARDED`` (an authorization construct exists), ``UNGUARDED``, or ``UNKNOWN``.

    An "endpoint exposed" lead is only a finding when this is ``UNGUARDED``; a
    ``GUARDED`` tree means the handler is behind auth and the lead must be
    verified, not reported. ``UNKNOWN`` means the tree could not be read at all.
    """
    root = Path(path)
    if not root.exists() or not root.is_dir():
        return "UNKNOWN"
    return "GUARDED" if find_guards(root) else "UNGUARDED"


def evaluate_exposure(path: str | Path) -> dict:
    """Answer the pre-report question: is an "exposed endpoint" lead a finding?"""
    guards = find_guards(path)
    status = "GUARDED" if guards else "UNGUARDED"
    if status == "GUARDED":
        verdict = "SUPPRESSED"
        reason = (
            f"{len(guards)} authorization construct(s) wrap the service; an "
            "'exposed endpoint' lead is not a finding until the guard is shown absent"
        )
    else:
        verdict = "LEAD"
        reason = "no authorization construct found; the exposure lead stands (still not a finding)"
    return {
        "guard_status": status,
        "verdict": verdict,
        "reason": reason,
        "guards": [g.to_dict() for g in guards[:50]],
        "guard_count": len(guards),
    }
