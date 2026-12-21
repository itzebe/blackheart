"""Category-linked rules over a PHP surface.

The rules ask the same question as the Solidity, Rust, Go, Java and Vyper rules,
in the PHP web-service environment: what can an ordinary, unprivileged HTTP
caller do here that it should not? Only a reachable entry point is judged -- a
public method that is not a PHP magic method -- because a private helper no
endpoint reaches is not an unprivileged attacker's surface.

A flag is a lead, never a finding. The guarded twin must not fire; that is
pinned by ``tests/test_ingest_php.py``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Optional

from ..objectives import _OBJECTIVE_CATALOG
from ..reachability import annotate_flags, callables_from_php
from .flags import CandidateFlag
from .php import PhpClass, PhpMethod, PhpSurfaceReport


@dataclass(frozen=True)
class PhpRule:
    name: str
    category: str
    severity: str
    rationale: str
    question: str
    test: Callable[[PhpMethod], Optional[str]]


def _snippet(method: PhpMethod, pattern: str, width: int = 160) -> Optional[str]:
    match = re.search(pattern, method.body)
    if not match:
        return None
    start = max(0, match.start() - 40)
    return " ".join(method.body[start:start + width].split())


def _has(method: PhpMethod, pattern: str) -> bool:
    return re.search(pattern, method.body) is not None


def _entry(method: PhpMethod) -> bool:
    return method.is_entry


def _param_names(method: PhpMethod) -> set[str]:
    return {p.name for p in method.params if p.name}


def _uses_param(method: PhpMethod, text: str) -> bool:
    return any(re.search(rf"\${re.escape(name)}\b", text)
               for name in _param_names(method))


def _eval(method: PhpMethod) -> Optional[str]:
    if not _entry(method):
        return None
    return _snippet(method, r"\beval\s*\(")


def _command_injection(method: PhpMethod) -> Optional[str]:
    if not _entry(method):
        return None
    if not _has(method, r"\b(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\("
                        r"|`[^`]*\$\w+[^`]*`"):
        return None
    if _has(method, r"escapeshellarg|escapeshellcmd"):
        return None
    if not _has(method, r"\$\w+"):
        return None
    return _snippet(method, r"\b(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\("
                            r"|`[^`]*\$\w+[^`]*`")


def _sql_injection(method: PhpMethod) -> Optional[str]:
    if not _entry(method):
        return None
    call = re.search(r"(?:mysqli_query|->query|->exec|->prepare)\s*\(([^;]*)\)",
                     method.body)
    if call is None:
        return None
    argument = call.group(1)
    if _has(method, r"->prepare\s*\(|bindParam|bindValue"):
        return None
    if '"' not in argument and "'" not in argument:
        return None
    if "+" in argument or "." in argument or _uses_param(method, argument):
        if _uses_param(method, argument) or re.search(r"\$\w+", argument):
            return _snippet(method, r"(?:mysqli_query|->query|->exec)\s*\(")
    return None


def _file_inclusion(method: PhpMethod) -> Optional[str]:
    if not _entry(method):
        return None
    if not _has(method, r"\b(?:include|include_once|require|require_once)\b\s*\(?\s*\$"):
        return None
    if _has(method, r"basename|realpath|in_array|allowlist|allowed"):
        return None
    return _snippet(method, r"\b(?:include|include_once|require|require_once)\b")


def _deserialization(method: PhpMethod) -> Optional[str]:
    if not _entry(method):
        return None
    if not _has(method, r"\bunserialize\s*\("):
        return None
    if _has(method, r"allowed_classes"):
        return None
    return _snippet(method, r"\bunserialize\s*\(")


def _weak_hash(method: PhpMethod) -> Optional[str]:
    if not _entry(method):
        return None
    return _snippet(method, r"\b(?:md5|sha1)\s*\(")


def _upload(method: PhpMethod) -> Optional[str]:
    if not _entry(method):
        return None
    if not _has(method, r"\bmove_uploaded_file\s*\("):
        return None
    if _has(method, r"getimagesize|mime_content_type|finfo_|pathinfo\s*\("):
        return None
    return _snippet(method, r"\bmove_uploaded_file\s*\(")


def _ssrf(method: PhpMethod) -> Optional[str]:
    if not _entry(method):
        return None
    if not _has(method, r"\b(?:curl_init|file_get_contents|fopen)\s*\(\s*\$"):
        return None
    if _has(method, r"allowlist|allowedHosts|filter_var|in_array"):
        return None
    if not _uses_param(method, method.body):
        return None
    return _snippet(method, r"\b(?:curl_init|file_get_contents|fopen)\s*\(")


def _unguarded_state_change(method: PhpMethod) -> Optional[str]:
    if not _entry(method) or not method.is_state_changing:
        return None
    if method.has_auth_guard:
        return None
    return "entry point writes state without an authorization guard"


PHP_RULES: tuple[PhpRule, ...] = (
    PhpRule(
        "php-eval", "state-inconsistency", "high",
        "eval runs attacker-influenced text as PHP code, which is remote code "
        "execution in the service's process.",
        "Can I control the string this endpoint evaluates?",
        _eval,
    ),
    PhpRule(
        "php-command-injection", "state-inconsistency", "high",
        "A shell command built from request input lets the caller run a program "
        "of their choosing with the service's privileges.",
        "Can I choose the command this endpoint executes?",
        _command_injection,
    ),
    PhpRule(
        "php-sql-injection", "state-inconsistency", "high",
        "A SQL statement built by concatenating a request value lets the caller "
        "change the query, reading or rewriting any row the connection can reach.",
        "Can I change the SQL this endpoint runs by shaping the parameter?",
        _sql_injection,
    ),
    PhpRule(
        "php-file-inclusion", "access-control", "high",
        "Including a path built from request input can execute an uploaded or "
        "remote file as PHP code.",
        "Can I choose the path this endpoint includes?",
        _file_inclusion,
    ),
    PhpRule(
        "php-deserialization", "state-inconsistency", "high",
        "unserialize of untrusted data instantiates arbitrary objects and can "
        "run a gadget chain, which is remote code execution.",
        "Can I supply the serialized data this endpoint deserializes?",
        _deserialization,
    ),
    PhpRule(
        "php-weak-hash", "info-disclosure", "medium",
        "MD5 and SHA-1 are broken for security use; a hash built on them does "
        "not provide the property it is used for.",
        "Can I forge the value this hash is supposed to protect?",
        _weak_hash,
    ),
    PhpRule(
        "php-upload", "access-control", "medium",
        "An upload moved without validating its type and name can become an "
        "executable file the caller reaches.",
        "Can I control the filename or content type of the uploaded file?",
        _upload,
    ),
    PhpRule(
        "php-ssrf", "access-control", "high",
        "Fetching a URL built from request input lets the caller reach internal "
        "services and cloud metadata through the server.",
        "Can I choose the host this endpoint requests?",
        _ssrf,
    ),
    PhpRule(
        "php-unguarded-state-change", "access-control", "medium",
        "An entry point that writes state without an authorization guard lets "
        "any caller change data that should be restricted.",
        "Can I reach this state change as an ordinary caller?",
        _unguarded_state_change,
    ),
)

_UNKNOWN = sorted({r.category for r in PHP_RULES} - set(_OBJECTIVE_CATALOG))
if _UNKNOWN:  # pragma: no cover - import-time contract violation
    raise RuntimeError(f"PHP ingest rules reference unknown objective categories: {_UNKNOWN}")

_SECRET_FIELD = re.compile(
    r"(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key)",
    re.IGNORECASE)
_SECRET_LITERAL = re.compile(r"['\"][^'\"\s]{6,}['\"]")


def _hardcoded_secret(klass: PhpClass) -> tuple[CandidateFlag, ...]:
    flags: list[CandidateFlag] = []
    for field in klass.fields:
        if not _SECRET_FIELD.search(field.name):
            continue
        if not _SECRET_LITERAL.search(field.initializer):
            continue
        flags.append(CandidateFlag(
            rule="php-hardcoded-secret",
            category="info-disclosure",
            severity_hint="high",
            contract=klass.name,
            function=field.name,
            path=klass.path,
            line=field.line,
            evidence=f"${field.name} = {field.initializer[:80]}",
            rationale=("A credential compiled into the source is readable by "
                       "anyone with the artifact and cannot be rotated."),
            question="Can I read this credential from the deployed source?",
        ))
    return tuple(flags)


def evaluate_php(report: PhpSurfaceReport) -> tuple[CandidateFlag, ...]:
    """Run every rule over every reachable PHP entry point, most severe first."""
    flags: list[CandidateFlag] = []
    for klass in report.classes:
        flags.extend(_hardcoded_secret(klass))
        for method in klass.methods:
            if method.is_magic:
                continue
            for rule in PHP_RULES:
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
    return annotate_flags(flags, callables_from_php(report))
