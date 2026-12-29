"""Web3 dApp transaction/signature construction analysis -- a lead, never a finding.

A dApp that builds a transaction or a signature from attacker-influenced state
lets an attacker alter what the user's connected wallet signs: a transfer to the
attacker, an unbounded approval, a signature replayed on another chain or against
another contract. This reads a frontend tree (JS/TS/HTML) and emits *leads* for
the shapes where a security-critical field is not a literal and the file also
reads an untrusted source, or where a signature scheme is used in a replayable
way.

A transaction lead requires a data path: the call must reference a variable that is
(transitively) assigned from an untrusted source, or the untrusted expression must
appear directly in the call. When a file reads an untrusted source but no path to a
call is traced, that is a lower-severity ``tx-construction-coarse`` lead, not a
taint proof. The guarded twin (a dApp that hardcodes the fields, pins the domain,
and approves an exact amount) must produce no lead. A clean read is "no lead in the
read surface", never "safe".

Acceptance bar: ``tests/test_web3.py``.
"""

from __future__ import annotations

import dataclasses
import hashlib
import posixpath
import re
from pathlib import Path

SOURCE_SUFFIXES = (
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".html", ".htm", ".vue", ".svelte",
)
SKIP_DIRS = {
    "node_modules", "dist", "build", "out", ".git", "coverage", ".next",
    "vendor", ".cache", ".turbo",
}

# A source of attacker-influenced input in a browser dApp.
_UNTRUSTED = re.compile(
    r"location\.(?:search|hash|href)\b|URLSearchParams|document\.referrer\b|"
    r"document\.URL\b|document\.cookie\b|window\.location\b|window\.name\b|"
    r"postMessage\b|localStorage|sessionStorage|useSearchParams|"
    r"useParams|searchParams\.get|decodeURIComponent\s*\(|atob\s*\(|new\s+URL\s*\("
)
# A transaction-construction call (viem/ethers/web3/wagmi/metamask).
_TX_CALL = re.compile(
    r"eth_sendTransaction|sendTransaction\s*\(|sendRawTransaction|writeContract\s*\(|"
    r"\.writeContract\b|contract\.methods\.[A-Za-z_]\w*\s*\(|useWriteContract|useSendTransaction"
)
_SIGN_TYPED = re.compile(r"signTypedData(?:_v\d+)?|eth_signTypedData", re.I)
_ETH_SIGN = re.compile(r"\beth_sign\b(?!TypedData)")
_APPROVE = re.compile(r"\b(?:approve|permit)\s*\(")
_UNBOUNDED = re.compile(
    r"MaxUint256|2\s*\*\*\s*256\s*-\s*1|0x[fF]{64}|uint256\s*\(\s*-1\s*\)|"
    r"constants\.MaxUint256|BigNumber\.from\(\s*-1\s*\)|['\"]-1['\"]|"
    r"2n\s*\*\*\s*256n\s*-\s*1n"
)
_CHAIN_ID = re.compile(r"chainId")
_VERIFYING = re.compile(r"verifyingContract")


@dataclasses.dataclass(frozen=True)
class Web3Lead:
    family: str
    severity: str
    file: str
    line: int
    snippet: str
    reason: str
    remediation: str

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class Web3Report:
    root: str
    files_read: int
    files_skipped: int
    leads: list[Web3Lead]
    files_minified: int = 0
    minified_files: list[str] = dataclasses.field(default_factory=list)

    def verdict(self) -> str:
        if self.leads:
            return "LEADS"
        # A rule that read nothing, or read only bundled assets, has not examined a
        # surface. The denominator travels with the verdict.
        if self.files_read == 0:
            return "UNSUPPORTED"
        return "NO_LEADS"

    def reason(self) -> str:
        """Why an ``UNSUPPORTED`` verdict was reached; empty for any other verdict."""
        if self.verdict() != "UNSUPPORTED":
            return ""
        if self.files_minified:
            return (
                f"no analysable source: {self.files_minified} bundled/minified file(s) "
                "cannot be read by source-level rules"
            )
        return "no analysable source file was read"

    def by_family(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for lead in self.leads:
            out[lead.family] = out.get(lead.family, 0) + 1
        return out

    def to_dict(self) -> dict:
        return {
            "root": self.root,
            "files_read": self.files_read,
            "files_skipped": self.files_skipped,
            "files_minified": self.files_minified,
            "minified_files": list(self.minified_files),
            "verdict": self.verdict(),
            "reason": self.reason(),
            "families": self.by_family(),
            "leads": [l.to_dict() for l in self.leads],
            "note": "a lead is never a finding; NO_LEADS means 'no lead in the read "
                    "surface', not 'safe'; UNSUPPORTED means nothing readable was read",
        }


# A bundled asset is not source: the minifier renames identifiers and flattens
# statements, so a source-level rule matches coincidences instead of intent (a React
# dialog read as a signature domain, a library's error text as a transaction, the
# runtime as a raw-hash signer). Two signals, and either is enough:
#
#   * the bundler's own preamble, which survives any formatting -- 88 of the 89 chunks
#     of a real Next.js build carry one, and no hand-written source does;
#   * whitespace density. Measured on that same build: bundled code sits at 0.005-0.079,
#     source at 0.116-0.211, so 0.10 separates them with margin either side. Density,
#     not line length: a minified file re-wrapped with newlines stays dense, while a
#     real source file carrying one long data URI stays sparse.
_BUNDLE_MARKERS = (
    "globalThis.TURBOPACK",
    "__webpack_require__(",
    "webpackChunk",
    "System.register(",
    "__vite__mapDeps",
)
_MINIFIED_WHITESPACE_RATIO = 0.10
_MINIFIED_MIN_BYTES = 400
_MINIFIED_MEAN_LINE = 300
_MINIFIED_LARGE_BYTES = 20_000


def _whitespace_ratio(text: str) -> float:
    if not text:
        return 1.0
    whitespace = sum(text.count(c) for c in " \t\n\r")
    return whitespace / len(text)


def is_minified(text: str) -> bool:
    """True when ``text`` is a bundled/minified asset rather than source."""
    if not text:
        return False
    if any(marker in text for marker in _BUNDLE_MARKERS):
        return True
    if len(text) < _MINIFIED_MIN_BYTES:
        return False
    if _whitespace_ratio(text) < _MINIFIED_WHITESPACE_RATIO:
        return True
    lines = text.count("\n") + 1
    return len(text) >= _MINIFIED_LARGE_BYTES and len(text) / lines > _MINIFIED_MEAN_LINE


def _walk(root: Path) -> tuple[list[Path], int]:
    files: list[Path] = []
    skipped = 0
    for p in root.rglob("*"):
        if p.is_dir():
            continue
        rel = p.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts):
            skipped += 1
            continue
        if p.suffix.lower() in SOURCE_SUFFIXES:
            files.append(p)
    return sorted(files), skipped


def _line_of(text: str, idx: int) -> int:
    return text.count("\n", 0, idx) + 1


def _snippet(text: str, idx: int, width: int = 140) -> str:
    start = text.rfind("\n", 0, idx) + 1
    end = text.find("\n", idx)
    end = len(text) if end == -1 else end
    return text[start:end].strip()[:width]


def _blank_comments(text: str) -> str:
    """Blank comments (positions/newlines preserved), respecting string literals so a
    ``//`` inside ``"https://..."`` is not treated as a comment."""
    out = list(text)
    i, n = 0, len(text)
    quote = ""
    while i < n:
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = ""
            i += 1
            continue
        if ch in ("'", '"', "`"):
            quote = ch
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                out[i] = " "
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            out[i] = out[i + 1] = " "
            i += 2
            while i < n and not (text[i] == "*" and i + 1 < n and text[i + 1] == "/"):
                if text[i] != "\n":
                    out[i] = " "
                i += 1
            while i < n and text[i] != "/":
                out[i] = " "
                i += 1
            if i < n:
                out[i] = " "
                i += 1
            continue
        i += 1
    return "".join(out)


# name = expr / const {a, b} = expr / const [a] = expr / bare reassignment
_ASSIGN = re.compile(
    r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([^;\n]+)"
    r"|(?:const|let|var)\s*\{([^}]*)\}\s*=\s*([^;\n]+)"
    r"|(?:const|let|var)\s*\[([^\]]*)\]\s*=\s*([^;\n]+)"
    r"|(?<![\w$.])([A-Za-z_$][\w$]*)\s*=\s*([^;\n=][^;\n]*)"
)


def _tainted_names(scan: str) -> set[str]:
    """Names whose value is (transitively) derived from an untrusted source.

    A small, bounded def-use pass: an assignment from an untrusted expression, or
    from a name already known tainted, taints the target; destructuring taints every
    bound name. Iterated to a fixpoint over the file's assignments.
    """
    assigns: list[tuple[list[str], str]] = []
    for m in _ASSIGN.finditer(scan):
        if m.group(1):
            assigns.append(([m.group(1)], m.group(2)))
        elif m.group(3) is not None:
            names = [re.sub(r"[^\w$].*", "", part.split(":")[-1].strip())
                     for part in m.group(3).split(",") if part.strip()]
            assigns.append(([x for x in names if x], m.group(4)))
        elif m.group(5) is not None:
            names = [re.sub(r"[^\w$].*", "", part.strip())
                     for part in m.group(5).split(",") if part.strip()]
            assigns.append(([x for x in names if x], m.group(6)))
        elif m.group(7):
            assigns.append(([m.group(7)], m.group(8)))
    tainted: set[str] = set()
    for _ in range(len(assigns) + 1):
        changed = False
        for names, expr in assigns:
            via = any(re.search(rf"(?<![\w$.]){re.escape(n)}(?![\w$])", expr)
                      for n in tainted)
            if via or _UNTRUSTED.search(expr):
                for name in names:
                    if name and name not in tainted:
                        tainted.add(name)
                        changed = True
        if not changed:
            break
    return tainted


def _references(window: str, names: set[str]) -> bool:
    return any(re.search(rf"(?<![\w$.]){re.escape(n)}(?![\w$])", window) for n in names)


def _analyze_file(rel: str, text: str,
                  extra_tainted: set[str] | None = None) -> list[Web3Lead]:
    leads: list[Web3Lead] = []
    scan = _blank_comments(text)
    untrusted = bool(_UNTRUSTED.search(scan)) or bool(extra_tainted)
    tainted = set(_tainted_names(scan)) if untrusted else set()
    if extra_tainted:
        tainted |= extra_tainted

    for m in _TX_CALL.finditer(scan):
        window = scan[m.start(): m.start() + 400]
        direct = bool(_UNTRUSTED.search(window))
        via = _references(window, tainted)
        if direct or via:
            leads.append(Web3Lead(
                family="tx-construction",
                severity="high",
                file=rel,
                line=_line_of(text, m.start()),
                snippet=_snippet(text, m.start()),
                reason="the transaction's to/data/value is derived from an untrusted source "
                       "(URL/hash/referrer/postMessage/localStorage) -- a data path, not a "
                       "file-level coincidence.",
                remediation="build the to/data/value from a validated, typed config (allow-list "
                            "the target and calldata), never from a URL/param/response an "
                            "attacker controls.",
            ))
        elif untrusted:
            leads.append(Web3Lead(
                family="tx-construction-coarse",
                severity="medium",
                file=rel,
                line=_line_of(text, m.start()),
                snippet=_snippet(text, m.start()),
                reason="the file reads an untrusted source but no data path to this call was "
                       "traced; a coarse lead to check by hand, not a taint proof.",
                remediation="confirm by hand whether an attacker-influenced value reaches "
                            "to/data/value; if not, no action.",
            ))

    for m in _ETH_SIGN.finditer(scan):
        leads.append(Web3Lead(
            family="signature-raw-hash",
            severity="medium",
            file=rel,
            line=_line_of(text, m.start()),
            snippet=_snippet(text, m.start()),
            reason="eth_sign signs a raw hash with no human-readable domain; the signature "
                   "is relayable and a phishing page can ask for any digest.",
            remediation="use EIP-712 signTypedData with a domain (name, version, chainId, "
                        "verifyingContract) instead of eth_sign.",
        ))

    for m in _SIGN_TYPED.finditer(scan):
        window = scan[max(0, m.start() - 400): m.start() + 800]
        missing = []
        if not _CHAIN_ID.search(window):
            missing.append("chainId")
        if not _VERIFYING.search(window):
            missing.append("verifyingContract")
        if missing:
            leads.append(Web3Lead(
                family="signature-domain",
                severity="medium",
                file=rel,
                line=_line_of(text, m.start()),
                snippet=_snippet(text, m.start()),
                reason="signTypedData domain near this call omits " + ", ".join(missing) +
                       "; a signature can be replayed on another chain or against another "
                       "contract.",
                remediation="pin domain.chainId and domain.verifyingContract to the intended "
                            "values.",
            ))

    for m in _APPROVE.finditer(scan):
        seg = scan[m.start(): m.start() + 220]
        if _UNBOUNDED.search(seg):
            leads.append(Web3Lead(
                family="approval-unbounded",
                severity="medium",
                file=rel,
                line=_line_of(text, m.start()),
                snippet=_snippet(text, m.start()),
                reason="an approval of an unbounded amount (MaxUint256 / 2**256-1 / -1) lets "
                       "the spender drain the token at any later time.",
                remediation="approve the exact amount needed, or a bounded allowance, and "
                            "reset it.",
            ))
        arg = seg.split("(", 1)[1] if "(" in seg else ""
        spender = arg.split(",", 1)[0].strip() if "," in arg else ""
        literal = (
            not spender
            or spender.startswith("'")
            or spender.startswith('"')
            or (spender.startswith("0x") and len(spender) >= 42)
        )
        if spender and not literal and untrusted:
            leads.append(Web3Lead(
                family="approval-spender-variable",
                severity="high",
                file=rel,
                line=_line_of(text, m.start()),
                snippet=_snippet(text, m.start()),
                reason="the spender of an approval is not a literal and the file reads an "
                       "untrusted source; an attacker may choose who can spend the allowance.",
                remediation="hardcode the spender (an allow-listed router) or validate it "
                            "against a typed allow-list before approving.",
            ))

    return leads


_EXPORT_DECL = re.compile(
    r"export\s+(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([^;\n]+)")
_EXPORT_LIST = re.compile(r"export\s*\{([^}]*)\}")
_IMPORT = re.compile(
    r"import\s+(?:\{([^}]*)\}|([A-Za-z_$][\w$]*))\s+from\s+['\"]([^'\"]+)['\"]")
_IMPORT_NS = re.compile(
    r"import\s+\*\s+as\s+([A-Za-z_$][\w$]*)\s+from\s+['\"]([^'\"]+)['\"]")


def _resolve_module(importer_rel: str, spec: str, files: dict[str, str]) -> str | None:
    if not spec.startswith("."):
        return None
    base = posixpath.normpath(posixpath.join(posixpath.dirname(importer_rel), spec))
    for cand in (base, base + ".js", base + ".ts", base + ".jsx", base + ".tsx",
                 base + "/index.js", base + "/index.ts"):
        if cand in files:
            return cand
    return None


def _file_exports(rel: str, text: str) -> tuple[set[str], set[str]]:
    """(tainted locals, tainted exported names) for one file."""
    scan = _blank_comments(text)
    tainted = _tainted_names(scan)
    exports: set[str] = set()
    for m in _EXPORT_DECL.finditer(scan):
        name, expr = m.group(1), m.group(2)
        if _UNTRUSTED.search(expr) or _references(expr, tainted):
            exports.add(name)
    for m in _EXPORT_LIST.finditer(scan):
        for part in m.group(1).split(","):
            part = part.strip()
            if not part:
                continue
            local = part.split(" as ")[-1].strip()
            src = part.split(" as ")[0].strip()
            if src in tainted:
                exports.add(local)
    return tainted, exports


def _tree_taint(files: dict[str, str]) -> dict[str, set[str]]:
    """Cross-file taint: a file's tainted set includes names imported from a module
    that exports a tainted value (resolved relative to the importer)."""
    per = {rel: _file_exports(rel, text) for rel, text in files.items()}
    imports: dict[str, dict[str, tuple[str, str]]] = {}
    for rel, text in files.items():
        scan = _blank_comments(text)
        for m in _IMPORT.finditer(scan):
            named, default, spec = m.group(1), m.group(2), m.group(3)
            mod = _resolve_module(rel, spec, files)
            if mod is None:
                continue
            if named:
                for part in named.split(","):
                    part = part.strip()
                    if not part:
                        continue
                    if " as " in part:
                        src, local = part.split(" as ")
                    else:
                        src = local = part
                    imports.setdefault(rel, {})[local.strip()] = (mod, src.strip())
            elif default:
                imports.setdefault(rel, {})[default] = (mod, "default")
        for m in _IMPORT_NS.finditer(scan):
            ns, spec = m.group(1), m.group(2)
            mod = _resolve_module(rel, spec, files)
            if mod is not None:
                imports.setdefault(rel, {})[ns] = (mod, "*")
    result: dict[str, set[str]] = {rel: set(per[rel][0]) for rel in files}
    for _ in range(len(files) + 1):
        changed = False
        for rel, imps in imports.items():
            for local, (mod, name) in imps.items():
                mod_exports = per.get(mod, (set(), set()))[1]
                hit = (name == "*" and bool(mod_exports)) or name in mod_exports
                if hit and local not in result[rel]:
                    result[rel].add(local)
                    changed = True
        if not changed:
            break
    return result


def analyze_tree(root: str | Path) -> Web3Report:
    rootp = Path(root)
    if not rootp.exists():
        raise FileNotFoundError(f"web3: no such path: {root}")
    files, skipped = _walk(rootp)
    texts: dict[str, str] = {}
    minified: list[str] = []
    for f in files:
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = str(f.relative_to(rootp))
        # Refused, not read: a bundle cannot be judged by a source-level rule, and
        # reading it produces confident noise. The file is named in the report.
        if is_minified(text):
            minified.append(rel)
            continue
        texts[rel] = text
    tree_taint = _tree_taint(texts)
    leads: list[Web3Lead] = []
    for rel, text in texts.items():
        leads.extend(_analyze_file(rel, text, tree_taint.get(rel)))
    return Web3Report(
        root=str(rootp),
        files_read=len(texts),
        files_skipped=skipped,
        leads=leads,
        files_minified=len(minified),
        minified_files=minified,
    )


def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "-", text).strip("-").upper()[:32] or "LEAD"


def _lead_id(lead: Web3Lead) -> str:
    digest = hashlib.sha256(
        f"{lead.file}|{lead.family}|{lead.line}|{lead.snippet}".encode()
    ).hexdigest()[:10].upper()
    return f"WEB3-{_slug(lead.family)}-{_slug(lead.file)}-{digest}"


def report_to_finding_records(report: Web3Report, *, repository: str = "") -> list:
    """One ``UNCONFIRMED`` findings-repository record per lead.

    A lead is a hypothesis, so every record is ``UNCONFIRMED`` -- it can never read
    back as a confirmed vulnerability. The id is content-derived, so re-recording the
    same lead appends a new state rather than creating a second identity.
    """
    from ..findings import FindingRecord, FindingVerdict

    records = []
    for lead in report.leads:
        records.append(FindingRecord(
            finding_id=_lead_id(lead),
            title=f"Web3 lead: {lead.family} at {lead.file}:{lead.line}",
            target=report.root,
            component=lead.family,
            status=FindingVerdict.UNCONFIRMED.value,
            category="web3-dapp",
            severity=lead.severity,
            security_boundary="unprivileged",
            hypothesis=lead.reason,
            attack_sequence=[lead.snippet],
            source_refs=[f"{lead.file}:{lead.line}"],
            root_cause_file=lead.file,
            root_cause_location=f"{lead.file}:{lead.line}",
            recommended_fix=lead.remediation,
            remaining_uncertainty="a lead is not a finding; confirm by hand against a "
                                  "live dApp before reporting.",
            authorizations=[repository] if repository else [],
        ))
    return records


def write_report_findings(repo, report: Web3Report, *, repository: str = "") -> list:
    """Persist each lead record; returns the records written."""
    records = report_to_finding_records(report, repository=repository)
    for record in records:
        repo.add(record)
    return records


def render_text(report: Web3Report) -> str:
    lines = [
        f"web3: {report.root}",
        f"  files read: {report.files_read}   skipped: {report.files_skipped}   "
        f"minified (refused): {report.files_minified}",
        f"  verdict: {report.verdict()}",
    ]
    if report.leads:
        fam = report.by_family()
        lines.append("  families: " + ", ".join(f"{k}={v}" for k, v in sorted(fam.items())))
        for lead in report.leads:
            lines.append(f"  [{lead.severity}] {lead.family} {lead.file}:{lead.line}")
            lines.append(f"      {lead.snippet}")
            lines.append(f"      reason: {lead.reason}")
            lines.append(f"      fix: {lead.remediation}")
    elif report.verdict() == "UNSUPPORTED":
        lines.append(f"  {report.reason()}")
    else:
        lines.append("  no lead in the read surface -- this is not a safety proof")
    if report.minified_files:
        named = ", ".join(report.minified_files[:5])
        more = "" if len(report.minified_files) <= 5 else f", +{len(report.minified_files) - 5} more"
        lines.append(f"  refused as bundled (not read): {named}{more}")
    lines.append("  note: a lead is never a finding; the guarded twin must stay clean.")
    return "\n".join(lines)


__all__ = ["Web3Lead", "Web3Report", "analyze_tree", "render_text",
           "report_to_finding_records", "write_report_findings"]
