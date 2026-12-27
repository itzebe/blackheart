"""Category-linked rules over a C# surface.

The rules ask the same question as the Solidity, Rust, Go, Java and PHP rules,
in the C# / ASP.NET environment: what can an ordinary, unprivileged HTTP caller
do here that it should not? Only a reachable entry point is judged -- a
controller action (``[HttpGet]``/``[HttpPost]``/...), ``Main``, or a public
method on an ``[ApiController]``/``ControllerBase`` type -- because a private
helper no endpoint reaches is not an unprivileged attacker's surface.

A flag is a lead, never a finding. The guarded twin must not fire; that is
pinned by ``tests/test_ingest_csharp.py``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Optional

from ..objectives import _OBJECTIVE_CATALOG
from ..reachability import annotate_flags, callables_from_csharp
from .csharp import CSharpClass, CSharpMethod, CSharpSurfaceReport
from .flags import CandidateFlag


@dataclass(frozen=True)
class CSharpRule:
    name: str
    category: str
    severity: str
    rationale: str
    question: str
    test: Callable[[CSharpMethod], Optional[str]]


def _snippet(method: CSharpMethod, pattern: str, width: int = 160) -> Optional[str]:
    match = re.search(pattern, method.body)
    if not match:
        return None
    start = max(0, match.start() - 40)
    return " ".join(method.body[start:start + width].split())


def _has(method: CSharpMethod, pattern: str) -> bool:
    return re.search(pattern, method.body) is not None


def _param_names(method: CSharpMethod) -> set[str]:
    return {p.name for p in method.params if p.name}


def _uses_param(method: CSharpMethod, text: str) -> bool:
    return any(re.search(rf"\b{re.escape(name)}\b", text)
               for name in _param_names(method))


def _entry(method: CSharpMethod) -> bool:
    return method.is_entry and not method.is_constructor


def _sql_injection(method: CSharpMethod) -> Optional[str]:
    if not _entry(method):
        return None
    # The SQL text is the command's constructor argument, not the Execute*()
    # call's (empty) argument list.
    call = re.search(
        r"new\s+(?:Sql|Npgsql|MySql|Sqlite)Command\s*\(([^;]*)\)", method.body)
    if call is None:
        return None
    argument = call.group(1)
    if "SqlParameter" in method.body or "AddWithValue" in method.body or "@" in argument:
        return None
    if ("+" in argument or "string.Format" in method.body or '$"' in argument
            or _uses_param(method, argument)):
        return _snippet(method, r"new\s+(?:Sql|Npgsql|MySql|Sqlite)Command\s*\(")
    return None


def _command_injection(method: CSharpMethod) -> Optional[str]:
    if not _entry(method):
        return None
    call = re.search(r"Process\.Start\s*\(([^;]*)\)", method.body)
    if call is None:
        return None
    argument = call.group(1)
    if not ("+" in argument or '$"' in argument or _uses_param(method, argument)):
        return None
    return _snippet(method, r"Process\.Start\s*\(")


def _deserialization(method: CSharpMethod) -> Optional[str]:
    if not _entry(method):
        return None
    return _snippet(
        method,
        r"new\s+(?:BinaryFormatter|SoapFormatter|NetDataContractSerializer|"
        r"JavaScriptSerializer|LosFormatter)\b|"
        r"TypeNameHandling\s*=\s*TypeNameHandling\.(?:All|Auto|Objects)|"
        r"\.Deserialize\s*\(")


def _path_traversal(method: CSharpMethod) -> Optional[str]:
    if not _entry(method):
        return None
    # A request-body read (new StreamReader(request.Body)) is not a file path.
    request_body = (r"new\s+StreamReader\s*\(\s*(?:request|Request|httpRequest|"
                    r"HttpRequest|req)\.(?:Body|InputStream)\b")
    has_path_sink = _has(
        method, r"File\.(?:ReadAllText|ReadAllBytes|OpenRead|OpenText|"
                r"ReadAllLines|Open)\s*\(|new\s+FileStream\s*\(") or (
        _has(method, r"new\s+StreamReader\s*\(") and not _has(method, request_body))
    if not has_path_sink:
        return None
    if _has(method, r"Path\.GetFullPath|StartsWith\s*\(|Path\.GetFileName\s*\("):
        return None
    if not _uses_param(method, method.body):
        return None
    return _snippet(method, r"File\.(?:ReadAllText|ReadAllBytes|OpenRead|OpenText)\s*\(|"
                            r"new\s+FileStream\s*\(|new\s+StreamReader\s*\(")


def _weak_crypto(method: CSharpMethod) -> Optional[str]:
    if not _entry(method):
        return None
    return _snippet(
        method,
        r"\b(?:MD5|SHA1|DES|RC2|TripleDES)\.Create\s*\(|"
        r"CipherMode\.ECB|new\s+(?:MD5|SHA1|DES|RC2)CryptoServiceProvider\b")


def _unguarded_state_change(method: CSharpMethod) -> Optional[str]:
    if not _entry(method) or not method.is_state_changing:
        return None
    if method.has_auth_guard:
        return None
    return "entry point writes state without an authorization guard"


def _ssrf(method: CSharpMethod) -> Optional[str]:
    if not _entry(method):
        return None
    if not _has(method, r"HttpClient|WebRequest\.Create|WebClient|new\s+Uri\s*\(|"
                        r"GetAsync\s*\(|GetStringAsync\s*\("):
        return None
    if not _uses_param(method, method.body):
        return None
    if _has(method, r"allowlist|allowedHosts|IsAllowed|StartsWith\s*\(\s*\"https?://"):
        return None
    return _snippet(method, r"HttpClient|WebRequest\.Create|WebClient|new\s+Uri\s*\(|"
                            r"GetAsync\s*\(|GetStringAsync\s*\(")


def _unbounded_read(method: CSharpMethod) -> Optional[str]:
    if not _entry(method):
        return None
    if not _has(method, r"\b(?:[Rr]equest|[Hh]ttpRequest|req)\.(?:Body|InputStream|Form)\b|"
                        r"HttpContext\.Request\.Body"):
        return None
    if not _has(method, r"ReadToEnd\s*\(|ReadAllBytes\s*\(|CopyTo\s*\("):
        return None
    if _has(method, r"ContentLength|MaxRequestBodySize|maxBytes|MAX_SIZE|"
                    r"\.Length\s*[<>]"):
        return None
    return _snippet(method, r"ReadToEnd\s*\(|ReadAllBytes\s*\(|CopyTo\s*\(")


def _open_redirect(method: CSharpMethod) -> Optional[str]:
    if not _entry(method):
        return None
    call = re.search(r"\b(?:Response\.)?Redirect\s*\(([^;]*)\)", method.body)
    if call is None:
        return None
    if not _uses_param(method, call.group(1)):
        return None
    return _snippet(method, r"\b(?:Response\.)?Redirect\s*\(")


CSHARP_RULES: tuple[CSharpRule, ...] = (
    CSharpRule(
        "csharp-sql-injection", "state-inconsistency", "high",
        "A SQL statement built from a request value lets the caller change the "
        "query, which can read or rewrite any row the connection can reach.",
        "Can I change the SQL this endpoint runs by shaping the parameter?",
        _sql_injection,
    ),
    CSharpRule(
        "csharp-command-injection", "state-inconsistency", "high",
        "A process command built from a request value lets the caller run a "
        "program of their choosing with the service's privileges.",
        "Can I choose the command this endpoint executes?",
        _command_injection,
    ),
    CSharpRule(
        "csharp-deserialization", "state-inconsistency", "high",
        "Deserializing request bytes with BinaryFormatter (or TypeNameHandling "
        "auto) instantiates the attacker's type graph, which is remote code "
        "execution.",
        "Can I send a serialized object this endpoint will deserialize?",
        _deserialization,
    ),
    CSharpRule(
        "csharp-path-traversal", "info-disclosure", "high",
        "A file path built from a request value can escape the intended "
        "directory and read or overwrite files the service can reach.",
        "Can I choose the path this endpoint opens?",
        _path_traversal,
    ),
    CSharpRule(
        "csharp-weak-crypto", "info-disclosure", "medium",
        "MD5, SHA-1, DES, RC2, 3DES and ECB are broken primitives; a hash or "
        "cipher built on them does not provide the property it is used for.",
        "Can I forge the value this primitive is supposed to protect?",
        _weak_crypto,
    ),
    CSharpRule(
        "csharp-unguarded-state-change", "access-control", "medium",
        "An entry point that writes state without an authorization guard lets "
        "any caller change data that should be restricted.",
        "Can I reach this state change as an ordinary caller?",
        _unguarded_state_change,
    ),
    CSharpRule(
        "csharp-ssrf", "access-control", "high",
        "Fetching a URL built from a request value lets the caller reach "
        "internal services and cloud metadata through the server.",
        "Can I choose the host this endpoint requests?",
        _ssrf,
    ),
    CSharpRule(
        "csharp-unbounded-read", "denial-of-service", "medium",
        "Reading an unbounded request body lets any caller allocate memory the "
        "service did not budget for, and the call is cheap to repeat.",
        "Can I send a body large enough to exhaust this endpoint's memory?",
        _unbounded_read,
    ),
    CSharpRule(
        "csharp-open-redirect", "auth-bypass", "medium",
        "Redirecting to a value from the request lets an attacker use the "
        "trusted host to send a victim to a site they control.",
        "Can I choose where this endpoint redirects the victim?",
        _open_redirect,
    ),
)

_UNKNOWN = sorted({r.category for r in CSHARP_RULES} - set(_OBJECTIVE_CATALOG))
if _UNKNOWN:  # pragma: no cover - import-time contract violation
    raise RuntimeError(
        f"C# ingest rules reference unknown objective categories: {_UNKNOWN}")

_SECRET_FIELD = re.compile(
    r"(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|"
    r"connectionstring)",
    re.IGNORECASE)
_SECRET_LITERAL = re.compile(r"\"[^\"\s]{6,}\"")


def _hardcoded_secret(klass: CSharpClass) -> tuple[CandidateFlag, ...]:
    flags: list[CandidateFlag] = []
    for fld in klass.fields:
        if not _SECRET_FIELD.search(fld.name):
            continue
        if not _SECRET_LITERAL.search(fld.initializer):
            continue
        flags.append(CandidateFlag(
            rule="csharp-hardcoded-secret",
            category="info-disclosure",
            severity_hint="high",
            contract=klass.name,
            function=fld.name,
            path=klass.path,
            line=fld.line,
            evidence=f"{fld.name} = {fld.initializer[:80]}",
            rationale=("A credential compiled into the source is readable by "
                       "anyone with the artifact and cannot be rotated."),
            question="Can I read this credential from the built artifact?",
        ))
    return tuple(flags)


def evaluate_csharp(report: CSharpSurfaceReport) -> tuple[CandidateFlag, ...]:
    """Run every rule over every reachable C# entry point, most severe first."""
    flags: list[CandidateFlag] = []
    for klass in report.classes:
        flags.extend(_hardcoded_secret(klass))
        for method in klass.methods:
            if method.is_constructor:
                continue
            for rule in CSHARP_RULES:
                evidence = rule.test(method)
                if evidence is None:
                    continue
                flags.append(CandidateFlag(
                    rule=rule.name,
                    category=rule.category,
                    severity_hint=rule.severity,
                    contract=klass.name,
                    function=method.name,
                    path=method.path,
                    line=method.line,
                    evidence=evidence,
                    rationale=rule.rationale,
                    question=rule.question,
                ))
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    flags.sort(key=lambda f: (order.get(f.severity_hint, 9), f.path, f.line, f.rule))
    return annotate_flags(flags, callables_from_csharp(report))
