"""Web-application rule packs: the bug classes a Google-VRP-style web bounty pays for.

The universal scanner already carries a few web rules inside the per-language
packs (SQLi, SSRF, path traversal, open redirect, CORS wildcard, JWT decode).
This module adds the classes those packs miss -- XSS, CRLF/header injection,
XXE, prototype pollution, mass assignment, reflected CORS origins and
JWT algorithm confusion -- so a web tree is opened for the bugs a web program
actually pays for, not only for its smart-contract shapes.

Each rule is still a ``ScanRule``: a high-signal shape, an optional ``guard``
that suppresses the lead when the safe form is present, an objective category
from ``objectives._OBJECTIVE_CATALOG`` and a question. The pack is *appended* to
the existing language packs (``scan.packs`` merges it), never replacing them.

A flag is a lead, never a finding. Every rule has a guarded twin in
``tests/test_scan_web.py``: the vulnerable shape fires, the safe form stays
clean.
"""

from __future__ import annotations

from .model import ScanRule


def _r(
    name: str,
    category: str,
    severity: str,
    languages: tuple[str, ...],
    pattern: str,
    guard: str = "",
    guard_lines: int = 0,
    body_requires: str = "",
    rationale: str = "",
    question: str = "",
) -> ScanRule:
    return ScanRule(
        name=name,
        category=category,
        severity=severity,
        languages=languages,
        pattern=pattern,
        guard=guard,
        guard_lines=guard_lines,
        body_requires=body_requires,
        rationale=rationale,
        question=question,
    )


_JS = "JavaScript/TypeScript"
_PHP = "PHP"
_PY = "Python"

# ---------------------------------------------------------------------------
# JavaScript / TypeScript -- the browser and Node surfaces.
# ---------------------------------------------------------------------------

_JAVASCRIPT: tuple[ScanRule, ...] = (
    _r("js-xss-innerhtml", "info-disclosure", "high", (_JS,),
       r"\.(?:innerHTML|outerHTML)\s*=\s*[^;\n]*(?:req\.|request\.|params\.|query\.|location\.|document\.URL)",
       guard=r"DOMPurify|sanitize|escapeHtml|escape\(|textContent|innerText",
       rationale="Writing a request- or location-derived value into innerHTML runs "
                 "it as markup: reflected or DOM XSS in the victim's session.",
       question="Can I put my own markup into this innerHTML sink and have it execute?"),
    _r("js-xss-document-write", "info-disclosure", "high", (_JS,),
       r"document\.write(?:ln)?\s*\([^)\n]*(?:req\.|request\.|params\.|query\.|location\.(?:search|hash|href))",
       guard=r"sanitize|escape|encodeURIComponent|DOMPurify",
       rationale="document.write of a request- or location-derived value injects "
                 "markup into the page.",
       question="Can I drive document.write with a value I control?"),
    _r("js-crlf-header", "info-disclosure", "medium", (_JS,),
       r"\.(?:setHeader|writeHead)\s*\(\s*[^,\n]+,\s*[^)\n]*(?:req\.|request\.)(?:headers|query|params|body)",
       guard=r"encodeURIComponent|sanitize|replace\s*\(\s*/[\\\[^\\r\\n]",
       rationale="A response header built from request input lets a CR/LF in the "
                 "value split the response or set arbitrary headers.",
       question="Can a CR/LF in this header value inject a new header or body?"),
    _r("js-prototype-pollution", "state-inconsistency", "high", (_JS,),
       r"(?:_.merge|_.defaultsDeep|deepMerge|merge|Object\.assign)\s*\(\s*[^,)\n]+,\s*(?:req|request)\.(?:body|query|params)",
       guard=r"Object\.create\s*\(\s*null\s*\)|hasOwnProperty|__proto__|allowedKeys|pick\(",
       rationale="Deep-merging a request body into an object can set __proto__ / "
                 "constructor.prototype and pollute every object in the process.",
       question="Can I reach a __proto__ key through this merge and pollute the prototype?"),
    _r("js-mass-assignment", "privilege-escalation", "medium", (_JS,),
       r"(?:Object\.assign|new\s+\w+)\s*\(\s*[^,)\n]*(?:,\s*)?(?:req|request)\.(?:body|query|params)",
       guard=r"pick\(|only\(|allowed|whitelist|schema|fields",
       rationale="Binding the whole request body onto a model lets a caller set "
                 "fields (role, isAdmin, balance) the form never exposed.",
       question="Which privileged field can I set by adding it to the request body?"),
    _r("js-cors-reflected-origin", "cors-credential-leak", "high", (_JS,),
       r"Access-Control-Allow-Origin['\"]?\s*[,:]\s*(?:req\.|request\.)(?:headers|get)\b",
       guard=r"Access-Control-Allow-Credentials['\"]?\s*[,:]\s*['\"]?false",
       rationale="Reflecting the request Origin into Access-Control-Allow-Origin "
                 "lets any site read credentialed responses.",
       question="Does this reflect my Origin while credentials are allowed?"),
    _r("js-jwt-alg-none", "signature-bypass", "critical", (_JS,),
       r"algorithms\s*[:=]\s*\[[^\]\n]*['\"]none['\"]",
       guard=r"",
       rationale="Allowing the 'none' algorithm accepts an unsigned token as valid.",
       question="Can I strip the signature and set alg=none and still be accepted?"),
)

# ---------------------------------------------------------------------------
# PHP
# ---------------------------------------------------------------------------

_PHP_RULES: tuple[ScanRule, ...] = (
    _r("php-xss-echo", "info-disclosure", "high", (_PHP,),
       r"\b(?:echo|print)\b[^;\n]*\$_(?:GET|POST|REQUEST|COOKIE)\b",
       guard=r"htmlspecialchars|htmlentities|esc_html|strip_tags|filter_input|urlencode",
       rationale="Echoing a request variable without HTML-escaping is reflected XSS.",
       question="Can I get my markup echoed back and executed?"),
    _r("php-crlf-header", "info-disclosure", "medium", (_PHP,),
       r"\bheader\s*\(\s*[\"'](?:Location|Set-Cookie|Content-Type)[^\"']*[\"']\s*\.",
       guard=r"urlencode|rawurlencode|filter_var|preg_replace",
       rationale="A header built by concatenating a variable lets a CR/LF inject "
                 "headers or a response body split.",
       question="Can a CR/LF in this concatenated header value inject headers?"),
    _r("php-xxe", "info-disclosure", "high", (_PHP,),
       r"libxml_disable_entity_loader\s*\(\s*false|LIBXML_NOENT|LIBXML_DTDLOAD",
       guard=r"",
       rationale="Re-enabling external entities (or passing LIBXML_NOENT/DLOAD) on "
                 "an XML parser is XXE: file read and SSRF from the parser.",
       question="Can I supply an external entity and read a local file?"),
)

# ---------------------------------------------------------------------------
# Python
# ---------------------------------------------------------------------------

_PYTHON_RULES: tuple[ScanRule, ...] = (
    _r("py-jwt-no-verify", "signature-bypass", "critical", (_PY,),
       r"jwt\.decode\s*\([^)\n]*(?:verify\s*=\s*False|['\"]verify_signature['\"]\s*:\s*False)",
       guard=r"",
       rationale="Decoding a JWT with verification off accepts any token, signed "
                 "or not, as authentic.",
       question="Can I forge a token because the signature is not verified?"),
    _r("py-xxe", "info-disclosure", "high", (_PY,),
       r"(?:etree|ElementTree|minidom|lxml\.etree|xml\.sax)\.\w+\s*\([^)\n]*(?:resolve_entities\s*=\s*True|no_network\s*=\s*False)",
       guard=r"",
       rationale="Parsing XML with entity resolution enabled is XXE.",
       question="Can I supply an external entity and read a local file?"),
)

#: Web rule packs by canonical language name. Appended to the per-language packs.
WEB_RULES: dict[str, tuple[ScanRule, ...]] = {
    _JS: _JAVASCRIPT,
    _PHP: _PHP_RULES,
    _PY: _PYTHON_RULES,
}
