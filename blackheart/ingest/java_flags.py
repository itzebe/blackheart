"""Category-linked rules over a Java surface.

The rules ask the same question as the Solidity, Rust and Go rules, in the Java
environment: what can an ordinary, unprivileged HTTP caller do here that it
should not? Only a reachable entry point is judged -- a controller mapping, a
servlet method, ``main``, or a public method on an annotated service/component
-- because a private helper no endpoint reaches is not an unprivileged
attacker's surface.

A flag is a lead, never a finding. The guarded twin must not fire; that is
pinned by ``tests/test_ingest_java.py``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Optional

from ..objectives import _OBJECTIVE_CATALOG
from ..reachability import annotate_flags, callables_from_java
from .flags import CandidateFlag
from .java import JavaClass, JavaMethod, JavaSurfaceReport


@dataclass(frozen=True)
class JavaRule:
    name: str
    category: str
    severity: str
    rationale: str
    question: str
    test: Callable[[JavaMethod], Optional[str]]


def _snippet(method: JavaMethod, pattern: str, width: int = 160) -> Optional[str]:
    match = re.search(pattern, method.body)
    if not match:
        return None
    start = max(0, match.start() - 40)
    return " ".join(method.body[start:start + width].split())


def _has(method: JavaMethod, pattern: str) -> bool:
    return re.search(pattern, method.body) is not None


def _param_names(method: JavaMethod) -> set[str]:
    return {p.name for p in method.params if p.name}


def _uses_param(method: JavaMethod, text: str) -> bool:
    return any(re.search(rf"\b{re.escape(name)}\b", text)
               for name in _param_names(method))


def _entry(method: JavaMethod) -> bool:
    return method.is_entry and not method.is_constructor


def _sql_injection(method: JavaMethod) -> Optional[str]:
    if not _entry(method):
        return None
    call = re.search(
        r"\.(?:executeQuery|executeUpdate|execute)\s*\(([^;]*)\)", method.body)
    if call is None:
        return None
    argument = call.group(1)
    if "PreparedStatement" in method.body or "?" in argument:
        return None
    if "+" in argument or "String.format" in argument or "StringBuilder" in method.body:
        if "+" in argument or _uses_param(method, argument):
            return _snippet(method, r"\.(?:executeQuery|executeUpdate|execute)\s*\(")
    return None


def _command_injection(method: JavaMethod) -> Optional[str]:
    if not _entry(method):
        return None
    call = re.search(
        r"(?:Runtime\.getRuntime\(\)\.exec|new\s+ProcessBuilder)\s*\(([^;]*)\)",
        method.body)
    if call is None:
        return None
    argument = call.group(1)
    if not ("+" in argument or _uses_param(method, argument)):
        return None
    return _snippet(method, r"Runtime\.getRuntime\(\)\.exec|new\s+ProcessBuilder")


def _deserialization(method: JavaMethod) -> Optional[str]:
    if not _entry(method):
        return None
    return _snippet(method, r"new\s+ObjectInputStream\s*\(|\.readObject\s*\(")


def _path_traversal(method: JavaMethod) -> Optional[str]:
    if not _entry(method):
        return None
    if not _has(method, r"new\s+File\s*\(|Paths\.get\s*\(|new\s+FileInputStream\s*\(|"
                        r"new\s+FileReader\s*\("):
        return None
    if _has(method, r"getCanonicalPath|toRealPath|\.normalize\s*\(|startsWith\s*\("):
        return None
    if not _uses_param(method, method.body):
        return None
    return _snippet(method, r"new\s+File\s*\(|Paths\.get\s*\(|new\s+FileInputStream\s*\(")


def _weak_crypto(method: JavaMethod) -> Optional[str]:
    if not _entry(method):
        return None
    return _snippet(method, r"getInstance\s*\(\s*\"(?:MD5|SHA-?1|DES|RC4|AES/ECB[^\"]*)\"")


def _unguarded_state_change(method: JavaMethod) -> Optional[str]:
    if not _entry(method) or not method.is_state_changing:
        return None
    if method.has_auth_guard:
        return None
    return "entry point writes state without an authorization guard"


def _ssrf(method: JavaMethod) -> Optional[str]:
    if not _entry(method):
        return None
    if not _has(method, r"new\s+URL\s*\(|openConnection\s*\(|RestTemplate|WebClient|"
                        r"HttpClient"):
        return None
    if not _uses_param(method, method.body):
        return None
    if _has(method, r"allowlist|allowedHosts|isAllowed|startsWith\s*\(\s*\"https?://"):
        return None
    return _snippet(method, r"new\s+URL\s*\(|openConnection\s*\(|RestTemplate|WebClient")


def _unbounded_read(method: JavaMethod) -> Optional[str]:
    if not _entry(method):
        return None
    if not _has(method, r"\b(?:request|req|httpRequest|servletRequest)\s*\.\s*"
                        r"getInputStream\s*\("):
        return None
    if not _has(method, r"readAllBytes\s*\(|readNBytes\s*\("):
        return None
    if _has(method, r"Content-Length|ContentLength|LimitedInputStream|maxBytes|MAX_SIZE|"
                    r"readNBytes\s*\(\s*\w+\s*,"):
        return None
    return _snippet(method, r"readAllBytes\s*\(|readNBytes\s*\(")


def _open_redirect(method: JavaMethod) -> Optional[str]:
    if not _entry(method):
        return None
    call = re.search(r"sendRedirect\s*\(([^;]*)\)", method.body)
    if call is None:
        return None
    if not _uses_param(method, call.group(1)):
        return None
    return _snippet(method, r"sendRedirect\s*\(")


JAVA_RULES: tuple[JavaRule, ...] = (
    JavaRule(
        "java-sql-injection", "state-inconsistency", "high",
        "A SQL statement built from a request value lets the caller change the "
        "query, which can read or rewrite any row the connection can reach.",
        "Can I change the SQL this endpoint runs by shaping the parameter?",
        _sql_injection,
    ),
    JavaRule(
        "java-command-injection", "state-inconsistency", "high",
        "A shell command built from a request value lets the caller run a "
        "program of their choosing with the service's privileges.",
        "Can I choose the command this endpoint executes?",
        _command_injection,
    ),
    JavaRule(
        "java-deserialization", "state-inconsistency", "high",
        "Deserializing request bytes with ObjectInputStream runs readObject on "
        "the attacker's class graph, which is remote code execution.",
        "Can I send a serialized object this endpoint will deserialize?",
        _deserialization,
    ),
    JavaRule(
        "java-path-traversal", "info-disclosure", "high",
        "A file path built from a request value can escape the intended "
        "directory and read or overwrite files the service can reach.",
        "Can I choose the path this endpoint opens?",
        _path_traversal,
    ),
    JavaRule(
        "java-weak-crypto", "info-disclosure", "medium",
        "MD5, SHA-1, DES, RC4 and ECB are broken primitives; a hash or cipher "
        "built on them does not provide the property it is used for.",
        "Can I forge the value this primitive is supposed to protect?",
        _weak_crypto,
    ),
    JavaRule(
        "java-unguarded-state-change", "access-control", "medium",
        "An entry point that writes state without an authorization guard lets "
        "any caller change data that should be restricted.",
        "Can I reach this state change as an ordinary caller?",
        _unguarded_state_change,
    ),
    JavaRule(
        "java-ssrf", "access-control", "high",
        "Fetching a URL built from a request value lets the caller reach "
        "internal services and cloud metadata through the server.",
        "Can I choose the host this endpoint requests?",
        _ssrf,
    ),
    JavaRule(
        "java-unbounded-read", "denial-of-service", "medium",
        "Reading an unbounded request body lets any caller allocate memory the "
        "service did not budget for, and the call is cheap to repeat.",
        "Can I send a body large enough to exhaust this endpoint's memory?",
        _unbounded_read,
    ),
    JavaRule(
        "java-open-redirect", "auth-bypass", "medium",
        "Redirecting to a value from the request lets an attacker use the "
        "trusted host to send a victim to a site they control.",
        "Can I choose where this endpoint redirects the victim?",
        _open_redirect,
    ),
)

_UNKNOWN = sorted({r.category for r in JAVA_RULES} - set(_OBJECTIVE_CATALOG))
if _UNKNOWN:  # pragma: no cover - import-time contract violation
    raise RuntimeError(f"Java ingest rules reference unknown objective categories: {_UNKNOWN}")

_SECRET_FIELD = re.compile(
    r"(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key)",
    re.IGNORECASE)
_SECRET_LITERAL = re.compile(r"\"[^\"\s]{6,}\"")


def _hardcoded_secret(klass: JavaClass) -> tuple[CandidateFlag, ...]:
    flags: list[CandidateFlag] = []
    for field in klass.fields:
        if not _SECRET_FIELD.search(field.name):
            continue
        if not _SECRET_LITERAL.search(field.initializer):
            continue
        flags.append(CandidateFlag(
            rule="java-hardcoded-secret",
            category="info-disclosure",
            severity_hint="high",
            contract=klass.name,
            function=field.name,
            path=klass.path,
            line=field.line,
            evidence=f"{field.name} = {field.initializer[:80]}",
            rationale=("A credential compiled into the source is readable by "
                       "anyone with the artifact and cannot be rotated."),
            question="Can I read this credential from the built artifact?",
        ))
    return tuple(flags)


def evaluate_java(report: JavaSurfaceReport) -> tuple[CandidateFlag, ...]:
    """Run every rule over every reachable Java entry point, most severe first."""
    flags: list[CandidateFlag] = []
    for klass in report.classes:
        flags.extend(_hardcoded_secret(klass))
        for method in klass.methods:
            if method.is_constructor:
                continue
            for rule in JAVA_RULES:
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
    return annotate_flags(flags, callables_from_java(report))
