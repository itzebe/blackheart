"""Static lead triage: reachability, guard dominance and taint for a scan flag.

This is not execution. It answers three questions about a flagged line:

1. Is it inside an **entry point** (a public function, handler or route)?
2. Does an **authorization or validation guard** dominate it in that function?
3. Does the sink or its enclosing body reference an **attacker-controlled**
   identifier?

Dispositions: ``REACHABLE_UNGUARDED`` (entry + tainted + no guard),
``GUARDED`` (a guard dominates), ``NOT_ENTRY`` (not at an entry point; a caller
may still reach it), ``NOT_TAINTED`` (no known attacker-controlled identifier),
``UNKNOWN`` (no enclosing function, or the heuristic does not apply).

The honesty rule is the same as everywhere else: ``GUARDED`` is **not** a proof
of safety, ``NOT_ENTRY`` is **not** unreachable, and ``UNKNOWN`` is **not**
clean. The triage narrows a lead; it does not replace a reproduction.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ..ingest.flags import CandidateFlag

DISPOSITIONS = (
    "REACHABLE_UNGUARDED",
    "GUARDED",
    "NOT_ENTRY",
    "NOT_TAINTED",
    "UNKNOWN",
)

#: The header shape of an entry point, per canonical language.
_ENTRY: dict[str, str] = {
    "Solidity": r"function\s+\w+\s*\([^)]*\)[^{;]*(?:public|external)",
    "Vyper": r"@(?:external|public)\b",
    "Move": r"public\s*(?:\(\s*(?:friend|script)\s*\))?\s*(?:entry\s+)?fun\b",
    "Cairo": r"#\[(?:external|l1_handler)",
    "JavaScript/TypeScript": (
        r"(?:export\s+(?:async\s+)?function|export\s+const\s+\w+\s*=|"
        r"(?:app|router)\.(?:get|post|put|delete|patch|all)\s*\()"
    ),
    "Python": r"(?:def\s+\w+|@(?:app|router|api)\.(?:route|get|post|put|delete|patch))",
    "C/C++": r"(?:^|\s)(?:int|void|char|size_t|ssize_t|long|short|unsigned)\s+\**\w+\s*\(",
    "Java": r"public\s+(?:static\s+)?[\w<>\[\],\s]+\s+\w+\s*\(",
    "PHP": r"function\s+\w+\s*\(|Route::",
    "Ruby": r"def\s+\w+",
    "C#": r"public\s+(?:static\s+)?(?:async\s+)?[\w<>\[\],\s]+\s+\w+\s*\(",
    "Go": r"func\s+(?:\([^)]*\)\s*)?[A-Z]\w*\s*\(|HandleFunc\s*\(",
    "Rust/Substrate": r"pub\s+(?:async\s+)?fn\s+\w+",
    "TON FunC/Tact": r"recv_internal|\breceive\s*\(",
    "Kotlin": r"(?:fun\s+\w+|@(?:Get|Post|Put|Delete|Request)Mapping)",
    "Swift": r"func\s+\w+",
    "Scala": r"def\s+\w+",
    "Dart": r"(?:void\s+main\s*\(|(?:Future|void|String|int|bool|dynamic|var)\s+\w+\s*\()",
    "Elixir": r"def\s+\w+",
    "Perl": r"sub\s+\w+",
    "Lua": r"function\s+[\w.:]+\s*\(",
    "Zig": r"pub\s+fn\s+\w+",
    "Objective-C": r"[-+]\s*\(",
}

#: The function-start shape, per canonical language.
_FUNC: dict[str, str] = {
    "Solidity": r"function\s+\w+\s*\(",
    "Vyper": r"^def\s+\w+\s*\(",
    "Move": r"(?:public\s*(?:\([^)]*\))?\s*)?(?:entry\s+)?fun\s+\w+\s*\(",
    "Cairo": r"fn\s+\w+\s*\(",
    "JavaScript/TypeScript": (
        r"(?:function\s+\w+|(?:const|let|var)\s+\w+\s*=\s*(?:async\s*)?\(|"
        r"(?:app|router)\.\w+\s*\()"
    ),
    "Python": r"def\s+\w+\s*\(",
    "C/C++": r"^[A-Za-z_][\w\s\*]*\s+\w+\s*\([^;]*\)\s*\{?$",
    "Java": r"(?:public|protected|private)\s+[\w<>\[\],\s]+\s+\w+\s*\(",
    "PHP": r"function\s+\w+\s*\(",
    "Ruby": r"def\s+\w+",
    "C#": r"(?:public|protected|private|internal)\s+(?:static\s+)?(?:async\s+)?[\w<>\[\],\s]+\s+\w+\s*\(",
    "Go": r"func\s+(?:\([^)]*\)\s*)?\w+\s*\(",
    "Rust/Substrate": r"(?:pub\s+)?(?:async\s+)?fn\s+\w+\s*\(",
    "TON FunC/Tact": r"recv_internal|receive\s*\(",
    "Kotlin": r"fun\s+\w+\s*\(",
    "Swift": r"func\s+\w+\s*\(",
    "Scala": r"def\s+\w+",
    "Dart": r"\w+\s+\w+\s*\(",
    "Elixir": r"def\s+\w+",
    "Perl": r"sub\s+\w+",
    "Lua": r"function\s+[\w.:]+\s*\(",
    "Zig": r"fn\s+\w+\s*\(",
    "Objective-C": r"[-+]\s*\(",
}

#: Curated authorization/validation guards. Deliberately not a bare ``require(``.
_GUARDS: tuple[str, ...] = (
    r"onlyOwner|onlyRole|onlyAdmin|onlyMinter|onlyManager|onlyOperator",
    r"require\s*\(\s*(?:msg\.sender|_msgSender\(\))\s*==",
    r"require\s*\(\s*(?:isOwner|hasRole|owner\s*==)",
    r"if\s*\(\s*(?:msg\.sender|_msgSender\(\))\s*!=",
    r"if\s*\(\s*!(?:isOwner|hasRole|authorized|allowed)",
    r"assert\s*\(\s*(?:msg\.sender|signer|caller)",
    r"assert!\s*\(",
    r"get_caller_address\s*\(",
    r"signer::address_of\s*\(",
    r"@nonreentrant|nonReentrant",
    r"SafeLoader|safe_load",
    r"shell\s*=\s*False|execFile|execFileSync",
    r"jwt\.verify|verifySignature|checkSignature",
    r"sanitize|escape|validate|allowlist|whitelist|isAuthorized|authorized|"
    r"checkOwner|requireAuth",
    r"require\s*\(\s*.*(?:admin|owner|auth|allowed|role|permission)",
    r"strncpy|snprintf|fgets|strlcpy",
    r"parseInt|parseFloat|isNaN|bounds|clamp",
)

#: Identifiers that usually carry attacker-controlled input.
_TAINT: tuple[str, ...] = (
    r"\breq\.(?:body|query|params|cookies|headers|url)",
    r"\brequest\.(?:body|query|params|args|form|json|data|url)",
    r"\bparams\b|\bquery\b|\bbody\b|\bpayload\b|\buser_input\b",
    r"\$_GET|\$_POST|\$_REQUEST|\$_COOKIE",
    r"\bargv\b|\bargs\b|\bcmd\b|\bcommand\b",
    r"\bmsg\.(?:sender|value|data)",
    r"\btx\.origin\b|\bblock\.(?:timestamp|number|coinbase|difficulty|gaslimit)",
    r"\bsigner\b|\bcaller\b|\bctx\.|\bcontext\.",
    r"\burl\b|\bpath\b|\bfilename\b|\bfile_path\b",
    r"\bdata\b|\bcalldata\b|\binput\b",
)

#: Categories whose input is the caller's identity, so taint is inherent.
_CALLER_IS_THE_INPUT: frozenset[str] = frozenset({
    "access-control", "auth-bypass", "privilege-escalation",
})


@dataclass(frozen=True)
class Triage:
    """The static disposition of one lead, with the evidence that produced it."""

    rule: str
    path: str
    line: int
    disposition: str
    entry: str
    guard: str
    taint: str
    reason: str

    def to_dict(self) -> dict:
        return {
            "rule": self.rule,
            "location": f"{self.path}:{self.line}",
            "disposition": self.disposition,
            "entry": self.entry,
            "guard": self.guard,
            "taint": self.taint,
            "reason": self.reason,
        }


def _enclosing(lines: list[str], index: int, language: str) -> tuple[int, int]:
    """The (start, end) line indices of the enclosing function, or (-1, -1)."""
    func = _FUNC.get(language)
    if not func:
        return -1, -1
    pattern = re.compile(func, re.M)
    start = -1
    for i in range(index, -1, -1):
        if pattern.search(lines[i]):
            start = i
            break
    if start < 0:
        return -1, -1
    end = len(lines)
    for i in range(index + 1, len(lines)):
        if pattern.search(lines[i]):
            end = i
            break
    return start, end


def triage_flag(flag: CandidateFlag, text: str, language: str) -> Triage:
    """Classify one lead statically. A GUARDED lead is not a proof of safety."""
    lines = text.splitlines()
    if not lines:
        return Triage(flag.rule, flag.path, flag.line, "UNKNOWN", "no", "no", "no",
                      "empty file")
    index = max(0, min(flag.line - 1, len(lines) - 1))
    sink = lines[index]
    start, end = _enclosing(lines, index, language)
    entry_re = _ENTRY.get(language, "")
    header = lines[start] if start >= 0 else ""
    body = "\n".join(lines[start:index]) if start >= 0 else ""
    context = f"{body}\n{sink}"

    entry = "yes" if entry_re and re.search(entry_re, header, re.I) else "no"
    guard_match = next((g for g in _GUARDS if re.search(g, body, re.I)), "")
    guard = "yes" if guard_match else "no"
    taint_match = next((t for t in _TAINT if re.search(t, context, re.I)), "")
    # An access-control defect needs no tainted argument: the caller's identity
    # is the input, and it is always attacker-controlled. Treating these as
    # NOT_TAINTED buried the most dangerous leads (an unguarded mint).
    if flag.category in _CALLER_IS_THE_INPUT:
        taint_match = taint_match or "the caller is the input"
    taint = "yes" if taint_match else "no"

    if start < 0:
        return Triage(flag.rule, flag.path, flag.line, "UNKNOWN", "no", "no",
                      taint, "no enclosing function found; the triage is static")
    if entry == "no":
        return Triage(
            flag.rule, flag.path, flag.line, "NOT_ENTRY", entry, guard, taint,
            "the enclosing function is not an entry point; a caller may still reach it",
        )
    if taint == "no":
        return Triage(
            flag.rule, flag.path, flag.line, "NOT_TAINTED", entry, guard, taint,
            "the sink and its body do not reference a known attacker-controlled identifier",
        )
    if guard == "yes":
        return Triage(
            flag.rule, flag.path, flag.line, "GUARDED", entry, guard, taint,
            f"a guard dominates the sink: {guard_match}",
        )
    return Triage(
        flag.rule, flag.path, flag.line, "REACHABLE_UNGUARDED", entry, guard,
        taint, "entry point + attacker-controlled input + no dominating guard",
    )
