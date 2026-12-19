"""The web-application rule classes a web bounty pays for, per language.

:mod:`blackheart.scan.web_packs` carries the first web pack (XSS, CRLF, XXE,
prototype pollution, mass assignment, reflected CORS, JWT confusion). This module
adds the rest of the surface an application program pays for -- injection into a
shell, SQL, a path or a template; unsafe deserialisation; SSRF; an open redirect;
a disabled certificate check -- and a template pack for the engines that render
markup (Jinja/Django, ERB/Rails, Blade, Razor, Go templates, Angular, Vue,
Handlebars).

Every rule is a high-signal shape with an optional guard, an objective category
from ``objectives._OBJECTIVE_CATALOG`` and the question an operator asks. A flag
is a lead, never a finding; every rule has a guarded twin in
``tests/test_scan_web_app.py``.
"""

from __future__ import annotations

from .model import ScanRule

_JS = "JavaScript/TypeScript"
_PHP = "PHP"
_PY = "Python"
_JAVA = "Java"
_RUBY = "Ruby"
_CS = "C#"
_GO = "Go"
_HTML = "HTML/Templates"


def _r(
    name: str,
    category: str,
    severity: str,
    languages: tuple[str, ...],
    pattern: str,
    guard: str = "",
    guard_lines: int = 0,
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
        rationale=rationale,
        question=question,
    )


# ---------------------------------------------------------------------------
# JavaScript / TypeScript -- the Node and browser surface
# ---------------------------------------------------------------------------

_JAVASCRIPT: tuple[ScanRule, ...] = (
    _r("js-dangerously-set-innerhtml", "info-disclosure", "high", (_JS,),
       r"dangerouslySetInnerHTML",
       guard=r"DOMPurify|sanitize(?:Html)?\s*\(",
       rationale="React's dangerouslySetInnerHTML writes raw markup; an "
                 "unsanitised value is stored or reflected XSS.",
       question="Can I get markup into this element without it being sanitised?"),
    _r("js-ssrf-fetch-user-url", "info-disclosure", "high", (_JS,),
       r"\b(?:fetch|axios\.(?:get|post)|https?\.(?:get|request))\s*\(\s*"
       r"(?:req\.|request\.|ctx\.|params\.|body\.)",
       guard=r"allowlist|allowedHosts|isAllowed|validateUrl|new URL\(",
       rationale="Fetching a URL taken from the request lets the caller reach "
                 "internal services and the metadata endpoint.",
       question="Can I make the server fetch a host of my choosing?"),
    _r("js-path-traversal-fs", "info-disclosure", "high", (_JS,),
       r"\b(?:readFile|readFileSync|createReadStream|sendFile|readdir)\s*\(\s*"
       r"(?:req\.|request\.|ctx\.)",
       guard=r"path\.(?:basename|normalize)|realpath|resolve\([^)]*root",
       rationale="A filesystem path built from the request lets a caller escape "
                 "the intended directory.",
       question="Can I traverse out of the intended directory with ../?"),
    _r("js-nosql-injection", "info-disclosure", "high", (_JS,),
       r"\$where\b|\.find\s*\(\s*\{[^}\n]*\$ne\b",
       guard=r"mongo-sanitize|sanitize\s*\(|typeof\s+\w+\s*===\s*['\"]string",
       rationale="Passing a request object straight into a Mongo query lets a "
                 "caller supply an operator such as $ne or $where.",
       question="Can I supply a query operator instead of a value?"),
    _r("js-open-redirect-res", "info-disclosure", "medium", (_JS,),
       r"\bres\.redirect\s*\(\s*(?:req\.|request\.)",
       guard=r"allowlist|startsWith\(\s*['\"]/|new URL\([^)]*,\s*req",
       rationale="Redirecting to a request-supplied URL is an open redirect.",
       question="Can I make this redirect to my host?"),
    _r("js-eval-user-input", "info-disclosure", "critical", (_JS,),
       r"\beval\s*\(\s*(?:req\.|request\.|location\.|params\.)",
       guard=r"JSON\.parse|allowlist",
       rationale="eval on request input is code execution in the server process.",
       question="Can I make the server evaluate my string?"),
)

# ---------------------------------------------------------------------------
# PHP
# ---------------------------------------------------------------------------

_PHP_RULES: tuple[ScanRule, ...] = (
    _r("php-command-injection", "asset-theft", "critical", (_PHP,),
       r"\b(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\(\s*"
       r"\$_(?:GET|POST|REQUEST|COOKIE)",
       guard=r"escapeshellarg|escapeshellcmd",
       rationale="A shell command built from a request variable is command "
                 "injection on the web host.",
       question="Can I run a command of my choosing on the server?"),
    _r("php-sql-concat", "info-disclosure", "critical", (_PHP,),
       r"(?:mysqli_query|mysql_query|->query)\s*\([^)\n]*?[\"'][^\"'\n]*[\"']\s*\.\s*"
       r"\$_(?:GET|POST|REQUEST|COOKIE)",
       guard=r"prepare\s*\(|mysqli_real_escape_string|PDO::prepare",
       rationale="Concatenating a request variable into SQL is injection.",
       question="Can I change the query with a quote and a boolean?"),
    _r("php-file-include", "info-disclosure", "high", (_PHP,),
       r"\b(?:include|require)(?:_once)?\s*\(?\s*\$_(?:GET|POST|REQUEST)",
       guard=r"basename|realpath|allowlist",
       rationale="Including a request-named file is local or remote file "
                 "inclusion, and often code execution.",
       question="Can I include a file I control?"),
    _r("php-unserialize-request", "asset-theft", "high", (_PHP,),
       r"\bunserialize\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)",
       guard=r"json_decode|allowed_classes",
       rationale="Unserialising request data lets a caller choose the object "
                 "graph and its magic methods.",
       question="Can I supply a serialised object with a gadget chain?"),
    _r("php-ssrf", "info-disclosure", "high", (_PHP,),
       r"\b(?:file_get_contents|curl_init|fopen)\s*\(\s*\$_(?:GET|POST|REQUEST)",
       guard=r"allowlist|filter_var\s*\([^)]*FILTER_VALIDATE_URL",
       rationale="Fetching a request-supplied URL is SSRF.",
       question="Can I make the server fetch an internal address?"),
)

# ---------------------------------------------------------------------------
# Python
# ---------------------------------------------------------------------------

_PYTHON: tuple[ScanRule, ...] = (
    _r("py-command-injection", "asset-theft", "critical", (_PY,),
       r"os\.(?:system|popen)\s*\(\s*(?:request\.|input\s*\()",
       guard=r"shlex\.quote|subprocess\.run\s*\(\s*\[",
       rationale="A shell command built from request input is command injection.",
       question="Can I run a command of my choosing on the server?"),
    _r("py-sql-concat", "info-disclosure", "critical", (_PY,),
       r"\.execute\s*\(\s*f?[\"'][^\"'\n]*(?:SELECT|INSERT|UPDATE|DELETE)[^\"'\n]*"
       r"[\"']\s*(?:%|\+|\.format|f[\"'])",
       guard=r"\.execute\s*\([^)]*,\s*[\(\[]",
       rationale="Interpolating a value into SQL is injection; a parameterised "
                 "query is not.",
       question="Can I change the query with a quote and a boolean?"),
    _r("py-path-from-request", "info-disclosure", "high", (_PY,),
       r"\bopen\s*\(\s*(?:request\.|os\.path\.join\s*\([^)]*request\.)",
       guard=r"secure_filename|realpath|commonpath",
       rationale="Opening a request-supplied path lets a caller read outside the "
                 "intended directory.",
       question="Can I traverse out of the intended directory with ../?"),
    _r("py-pickle-loads", "asset-theft", "high", (_PY,),
       r"\bpickle\.loads?\s*\(",
       guard=r"hmac|signature|restricted|verify",
       rationale="Unpickling untrusted bytes executes code chosen by the writer.",
       question="Can I supply the pickled bytes?"),
    _r("py-yaml-unsafe-load", "asset-theft", "high", (_PY,),
       r"\byaml\.load\s*\(",
       guard=r"SafeLoader|safe_load|CSafeLoader",
       rationale="yaml.load without a safe loader constructs arbitrary Python "
                 "objects.",
       question="Can I supply the YAML document?"),
    _r("py-requests-verify-false", "info-disclosure", "medium", (_PY,),
       r"\bverify\s*=\s*False\b",
       guard=r"verify\s*=\s*True|ca_bundle",
       rationale="Disabling certificate verification accepts any TLS peer, so a "
                 "network attacker can impersonate the service.",
       question="Can I intercept this call with a self-signed certificate?"),
    _r("py-ssti", "asset-theft", "critical", (_PY,),
       r"\brender_template_string\s*\(",
       guard=r"\brender_template\s*\(",
       rationale="Rendering a template built from user input is server-side "
                 "template injection and often code execution.",
       question="Can I get my expression evaluated by the template engine?"),
    _r("py-open-redirect", "info-disclosure", "medium", (_PY,),
       r"\bredirect\s*\(\s*(?:request\.)",
       guard=r"url_has_allowed_host|allowlist|is_safe_url",
       rationale="Redirecting to a request-supplied URL is an open redirect.",
       question="Can I make this redirect to my host?"),
)

# ---------------------------------------------------------------------------
# Java
# ---------------------------------------------------------------------------

_JAVA_RULES: tuple[ScanRule, ...] = (
    _r("java-objectinputstream", "asset-theft", "critical", (_JAVA,),
       r"new\s+ObjectInputStream\s*\(",
       guard=r"ObjectInputFilter|ValidatingObjectInputStream",
       rationale="Deserialising untrusted bytes lets a gadget chain run in the "
                 "application process.",
       question="Can I supply the serialised stream?"),
    _r("java-sql-concat", "info-disclosure", "critical", (_JAVA,),
       r"\.executeQuery\s*\(\s*[\"'][^\"'\n]*[\"']\s*\+",
       guard=r"prepareStatement",
       rationale="Concatenating a value into a statement is SQL injection.",
       question="Can I change the query with a quote and a boolean?"),
    _r("java-xxe", "info-disclosure", "high", (_JAVA,),
       r"DocumentBuilderFactory\.newInstance\s*\(\s*\)",
       guard=r"setFeature|disallow-doctype|setExpandEntityReferences\s*\(\s*false",
       rationale="A default DocumentBuilderFactory resolves external entities: "
                 "XXE file read and SSRF.",
       question="Can I supply an external entity and read a local file?"),
    _r("java-command-injection", "asset-theft", "critical", (_JAVA,),
       r"Runtime\.getRuntime\s*\(\s*\)\.exec\s*\(",
       guard=r"ProcessBuilder\s*\([^)]*List",
       rationale="exec with a request-built command string is command injection.",
       question="Can I run a command of my choosing on the server?"),
    _r("java-path-traversal", "info-disclosure", "high", (_JAVA,),
       r"new\s+File\s*\([^)\n]*getParameter",
       guard=r"normalize|getCanonicalPath|FilenameUtils",
       rationale="A File built from a request parameter lets a caller traverse.",
       question="Can I traverse out of the intended directory with ../?"),
)

# ---------------------------------------------------------------------------
# Ruby
# ---------------------------------------------------------------------------

_RUBY_RULES: tuple[ScanRule, ...] = (
    _r("ruby-command-injection", "asset-theft", "critical", (_RUBY,),
       r"\b(?:system|exec|spawn)\s*\(?\s*[^)\n]*params\s*\[",
       guard=r"Shellwords|shellescape",
       rationale="A shell command built from params is command injection.",
       question="Can I run a command of my choosing on the server?"),
    _r("ruby-sql-interpolation", "info-disclosure", "critical", (_RUBY,),
       r"\bwhere\s*\(\s*[\"'][^\"\n]*#\{",
       guard=r"\bwhere\s*\([^)]*\?",
       rationale="Interpolating a value into a where clause is SQL injection.",
       question="Can I change the query with a quote and a boolean?"),
    _r("ruby-yaml-load", "asset-theft", "high", (_RUBY,),
       r"\bYAML\.load\s*\(",
       guard=r"safe_load|Psych\.safe_load",
       rationale="YAML.load constructs arbitrary Ruby objects from the document.",
       question="Can I supply the YAML document?"),
    _r("ruby-mass-assignment", "auth-bypass", "high", (_RUBY,),
       r"permit!",
       guard=r"\bpermit\s*\(",
       rationale="permit! accepts every parameter, including a privileged one "
                 "such as admin.",
       question="Can I set a field the form never showed me?"),
)

# ---------------------------------------------------------------------------
# C#
# ---------------------------------------------------------------------------

_CSHARP: tuple[ScanRule, ...] = (
    _r("cs-sql-concat", "info-disclosure", "critical", (_CS,),
       r"new\s+SqlCommand\s*\(\s*[\"'][^\"'\n]*[\"']\s*\+",
       guard=r"Parameters\.Add|SqlParameter",
       rationale="Concatenating a value into a command is SQL injection.",
       question="Can I change the query with a quote and a boolean?"),
    _r("cs-deserialization", "asset-theft", "critical", (_CS,),
       r"\b(?:BinaryFormatter|LosFormatter|NetDataContractSerializer|"
       r"ObjectStateFormatter)\b",
       guard=r"JsonSerializer|DataContractSerializer",
       rationale="The binary formatters deserialise arbitrary types from the "
                 "stream.",
       question="Can I supply the serialised stream?"),
    _r("cs-path-traversal", "info-disclosure", "high", (_CS,),
       r"Path\.Combine\s*\([^)\n]*Request",
       guard=r"GetFileName|MapPath|Path\.GetFullPath",
       rationale="Combining a request value into a path lets a caller traverse.",
       question="Can I traverse out of the intended directory with ../?"),
    _r("cs-command-injection", "asset-theft", "critical", (_CS,),
       r"Process\.Start\s*\([^)\n]*Request",
       guard=r"ArgumentList|ProcessStartInfo",
       rationale="Starting a process with a request-built argument string is "
                 "command injection.",
       question="Can I run a command of my choosing on the server?"),
)

# ---------------------------------------------------------------------------
# Go
# ---------------------------------------------------------------------------

_GO_RULES: tuple[ScanRule, ...] = (
    _r("go-sql-concat", "info-disclosure", "critical", (_GO,),
       r"\bdb\.(?:Query|QueryRow|Exec)\s*\(\s*fmt\.Sprintf",
       guard=r"\bdb\.(?:Query|QueryRow|Exec)\s*\([^)\n]*\?",
       rationale="Building a query with fmt.Sprintf is SQL injection.",
       question="Can I change the query with a quote and a boolean?"),
    _r("go-command-injection", "asset-theft", "critical", (_GO,),
       r"\bexec\.Command\s*\(\s*(?:r\.|req\.|c\.)",
       guard=r"\bexec\.Command\s*\(\s*\"",
       rationale="Running a command built from the request is command injection.",
       question="Can I run a command of my choosing on the server?"),
    _r("go-path-traversal", "info-disclosure", "high", (_GO,),
       r"\bos\.(?:Open|ReadFile)\s*\(\s*(?:r\.|req\.)",
       guard=r"filepath\.Base|filepath\.Clean|safejoin",
       rationale="Opening a request-supplied path lets a caller traverse.",
       question="Can I traverse out of the intended directory with ../?"),
    _r("go-ssrf", "info-disclosure", "high", (_GO,),
       r"\bhttp\.(?:Get|Post)\s*\(\s*(?:r\.|req\.)",
       guard=r"allowlist|url\.Parse|net\.ParseIP",
       rationale="Fetching a request-supplied URL is SSRF.",
       question="Can I make the server fetch an internal address?"),
)

# ---------------------------------------------------------------------------
# HTML / template engines
# ---------------------------------------------------------------------------

_HTML_RULES: tuple[ScanRule, ...] = (
    _r("html-template-safe-filter", "info-disclosure", "high", (_HTML,),
       r"\|\s*safe\b",
       guard=r"\|\s*(?:escape|e|safeseq)\b|autoescape",
       rationale="Jinja/Django's safe filter disables escaping for that value.",
       question="Can I get markup into this value and have it rendered raw?"),
    _r("html-jinja-autoescape-off", "info-disclosure", "high", (_HTML,),
       r"autoescape\s*=\s*False",
       guard=r"autoescape\s*=\s*True",
       rationale="Disabling autoescape turns every template variable into a raw "
                 "markup sink.",
       question="Is escaping off for this template environment?"),
    _r("html-blade-unescaped", "info-disclosure", "high", (_HTML,),
       r"\{!!",
       guard=r"\{\{",
       rationale="Blade's {!! !!} renders a value without escaping.",
       question="Can I get markup into this value and have it rendered raw?"),
    _r("html-erb-raw", "info-disclosure", "high", (_HTML,),
       r"<%=\s*raw\b",
       guard=r"<%=\s*(?:h|sanitize)\b",
       rationale="Rails' raw helper skips HTML escaping.",
       question="Can I get markup into this value and have it rendered raw?"),
    _r("html-ruby-html-safe", "info-disclosure", "high", (_HTML,),
       r"\.html_safe\b",
       guard=r"\bsanitize\s*\(|escape_once",
       rationale="html_safe marks a string as trusted markup.",
       question="Can I get markup into this value and have it rendered raw?"),
    _r("html-razor-raw", "info-disclosure", "high", (_HTML,),
       r"@Html\.Raw\s*\(",
       guard=r"Html\.Encode\s*\(",
       rationale="Html.Raw writes a value without encoding it.",
       question="Can I get markup into this value and have it rendered raw?"),
    _r("html-go-template-html", "info-disclosure", "high", (_HTML,),
       r"template\.HTML\s*\(",
       guard=r"template\.HTMLEscapeString\s*\(",
       rationale="template.HTML marks a value as trusted markup.",
       question="Can I get markup into this value and have it rendered raw?"),
    _r("html-django-mark-safe", "info-disclosure", "high", (_HTML,),
       r"\bmark_safe\s*\(",
       guard=r"\bescape\s*\(",
       rationale="mark_safe marks a value as trusted markup.",
       question="Can I get markup into this value and have it rendered raw?"),
    _r("html-angular-bypass", "info-disclosure", "high", (_HTML,),
       r"bypassSecurityTrustHtml\s*\(",
       guard=r"\bsanitize\s*\(",
       rationale="bypassSecurityTrustHtml skips Angular's sanitiser.",
       question="Can I get markup into this binding and have it rendered raw?"),
    _r("html-vue-v-html", "info-disclosure", "high", (_HTML,),
       r"\bv-html\s*=",
       guard=r"\bv-text\b|sanitize",
       rationale="v-html renders a binding as raw HTML.",
       question="Can I get markup into this binding and have it rendered raw?"),
    _r("html-handlebars-triple", "info-disclosure", "high", (_HTML,),
       r"\{\{\{",
       guard=r"(?<!\{)\{\{(?!\{)",
       rationale="Handlebars' triple-stash renders a value without escaping.",
       question="Can I get markup into this value and have it rendered raw?"),
    _r("html-jsp-scriptlet-request", "info-disclosure", "high", (_HTML,),
       r"<%=?\s*request\.getParameter",
       guard=r"escapeXml|fn:escapeXml|c:out",
       rationale="Echoing a request parameter from a JSP scriptlet is XSS.",
       question="Can I get markup into this parameter and have it rendered raw?"),
)

#: Additional web rules by canonical language name.
EXTRA_WEB_RULES: dict[str, tuple[ScanRule, ...]] = {
    _JS: _JAVASCRIPT,
    _PHP: _PHP_RULES,
    _PY: _PYTHON,
    _JAVA: _JAVA_RULES,
    _RUBY: _RUBY_RULES,
    _CS: _CSHARP,
    _GO: _GO_RULES,
    _HTML: _HTML_RULES,
}
