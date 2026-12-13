"""Program engagement workflow: intake -> recon -> surface -> recall -> question ->
candidates -> proof -> report.

This composes the engines that already exist (``ingest``, ``scan``, the findings
store) and adds no new search engine. Two rules are load-bearing:

* a candidate is a lead, never a finding;
* a live finding is never written into a tracked path (the disclosure guard),
  because the repository is public and committing it would be a disclosure.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from ..findings import FindingVerdict
from .pdf import Block, PDF

__all__ = [
    "Program", "EngageStep", "EngagementPlan", "EngageResult",
    "plan", "run", "render_markdown", "render_email", "render_pdf",
    "render_report", "disclosure_guard", "render_plan",
]

SECTION_ORDER: list[tuple[str, list[str]]] = [
    ("Identification", ["finding_id", "title", "target", "component", "affected_version",
                        "discovery_date", "researcher", "status"]),
    ("Technical classification", ["category", "cwe", "cvss_score", "cvss_vector", "severity",
                                  "security_boundary", "attack_prerequisites"]),
    ("Root cause", ["root_cause_file", "root_cause_location", "vulnerable_implementation",
                    "design_mistake", "why_controls_failed"]),
    ("Attack analysis", ["hypothesis", "attacker_assumptions", "attack_preconditions",
                         "attack_sequence", "required_permissions", "exploitability",
                         "consequences", "attack_scenarios"]),
    ("Reproduction", ["repro_environment", "repro_steps", "repro_commands", "poc_code",
                      "expected_behavior", "observed_behavior", "execution_result",
                      "repro_success_rate"]),
    ("Evidence", ["evidence_ids", "logs", "source_refs", "traces", "before_after",
                  "evidence_hashes"]),
    ("Verification", ["verification_methodology", "reviewer", "verification_result",
                      "alternative_explanations", "false_positive_analysis",
                      "remaining_uncertainty"]),
    ("Impact", ["confidentiality_impact", "integrity_impact", "availability_impact",
                "privilege_escalation", "affected_scope", "exploit_prerequisites",
                "severity_justification"]),
    ("Remediation", ["recommended_fix", "affected_implementation", "invariants_to_restore",
                     "regression_tests", "retest_result"]),
    ("Disclosure", ["disclosure_policy", "reporting_channel", "report_status",
                    "submission_status", "submission_reference", "org_response"]),
    ("Relationships", ["related", "duplicate_of", "authorizations"]),
]


def _val(value) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        return "; ".join(str(v) for v in value) if value else ""
    if isinstance(value, dict):
        return json.dumps(value, sort_keys=True) if value else ""
    return str(value)


def _as_dict(record) -> dict:
    return record.to_dict() if hasattr(record, "to_dict") else dict(record)


def _digest(payload: dict) -> str:
    return hashlib.sha256(json.dumps(payload, sort_keys=True, default=str).encode()).hexdigest()


# --------------------------------------------------------------------------- #
# Models
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Program:
    name: str
    repo: str = ""
    contact: str = ""
    scope: str = ""
    disclosure: str = "private"

    def to_dict(self) -> dict:
        return {"name": self.name, "repo": self.repo, "contact": self.contact,
                "scope": self.scope, "disclosure": self.disclosure}

    @classmethod
    def from_dict(cls, d: dict) -> "Program":
        return cls(name=d["name"], repo=d.get("repo", ""), contact=d.get("contact", ""),
                   scope=d.get("scope", ""), disclosure=d.get("disclosure", "private"))


@dataclass(frozen=True)
class EngageStep:
    key: str
    description: str
    command: str

    def to_dict(self) -> dict:
        return {"key": self.key, "description": self.description, "command": self.command}


@dataclass(frozen=True)
class EngagementPlan:
    program: Program
    steps: tuple[EngageStep, ...]
    created_at: str
    digest: str

    def to_dict(self) -> dict:
        return {"program": self.program.to_dict(), "created_at": self.created_at,
                "digest": self.digest, "steps": [s.to_dict() for s in self.steps]}

    @classmethod
    def from_dict(cls, d: dict) -> "EngagementPlan":
        return cls(program=Program.from_dict(d["program"]),
                   steps=tuple(EngageStep(**s) for s in d["steps"]),
                   created_at=d["created_at"], digest=d["digest"])


@dataclass
class EngageResult:
    program: Program
    status: str
    tree_digest: str
    languages: dict[str, int]
    flag_count: int
    flags: tuple[dict, ...] = ()
    surface: dict[str, int] = field(default_factory=dict)
    notes: tuple[str, ...] = ()

    @property
    def residual(self) -> dict:
        """What the run could not see, and what would close it.

        A run that ends with flags has leads, not findings, and a run that ends
        with nothing has neither. The shared reader names the gap (no witness, no
        control, no deployment) so an engagement never reports a bare status.
        """
        from ..pursuit import residual_for_status

        status = self.status if self.status != "COMPLETE" else "LEADS_ONLY"
        return residual_for_status(
            status, notes=[f"{self.flag_count} lead(s), 0 finding(s)"]).to_dict()

    def to_dict(self) -> dict:
        return {"program": self.program.to_dict(), "status": self.status,
                "tree_digest": self.tree_digest, "languages": self.languages,
                "flag_count": self.flag_count, "flags": list(self.flags),
                "surface": self.surface, "residual": self.residual,
                "notes": list(self.notes)}


# --------------------------------------------------------------------------- #
# Plan
# --------------------------------------------------------------------------- #
def plan(program: Program) -> EngagementPlan:
    steps = (
        EngageStep("intake", "Read the program's official scope, contact and disclosure rules; no network.",
                   f"blackheart engage plan --program {program.name} --scope {program.scope} --contact {program.contact}"),
        EngageStep("recon", "Clone the target read-only and record a tree digest.",
                   f"git clone --depth 1 {program.repo} <workdir>"),
        EngageStep("surface", "Recover contracts, functions and state with the ingester.",
                   "blackheart ingest <path>"),
        EngageStep("recall", "Run the dependency-free rule pack and its coverage ledger.",
                   "blackheart scan <path>"),
        EngageStep("question", "Derive the claims the source makes and try to falsify each.",
                   "blackheart interrogate <path>"),
        EngageStep("candidates", "Record every surviving lead as UNCONFIRMED; a lead is never a finding.",
                   "blackheart findings add candidate.json"),
        EngageStep("proof", "For a surviving candidate, write a local PoC and run it under the compatibility gate.",
                   "blackheart poc run <spec>"),
        EngageStep("report", "Render the finding to Markdown, a plain-text email and a PDF.",
                   "blackheart engage report --finding <id> --out report/"),
        EngageStep("submit", "The operator sends the report; submission is never automated.",
                   f"operator action -> {program.contact}"),
    )
    payload = {"program": program.to_dict(), "steps": [s.to_dict() for s in steps]}
    return EngagementPlan(program=program, steps=steps,
                          created_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                          digest=_digest(payload))


def render_plan(p: EngagementPlan) -> str:
    out = [f"Program: {p.program.name}",
           f"Repository: {p.program.repo or '(none)'}",
           f"Contact: {p.program.contact or '(none)'}",
           f"Scope: {p.program.scope or '(none)'}",
           f"Disclosure: {p.program.disclosure}",
           f"Digest: {p.digest}",
           f"Created: {p.created_at}",
           "",
           "Steps:"]
    for i, step in enumerate(p.steps, 1):
        out.append(f"  {i}. [{step.key}] {step.description}")
        out.append(f"       $ {step.command}")
    out.append("")
    out.append("A candidate is a lead, never a finding. Submission is the operator's action.")
    return "\n".join(out)


# --------------------------------------------------------------------------- #
# Run (read-only recon)
# --------------------------------------------------------------------------- #
def _tree_digest(root: Path) -> str:
    h = hashlib.sha256()
    for path in sorted(root.rglob("*")):
        if path.is_file():
            h.update(str(path.relative_to(root)).encode())
            h.update(str(path.stat().st_size).encode())
    return h.hexdigest()


def run(program: Program, workdir: str | Path = ".agent_tmp/engage", *, keep: bool = False) -> EngageResult:
    workdir = Path(workdir)
    if not program.repo:
        return EngageResult(program, "BLOCKED", "", {}, 0, notes=("no repository given",))
    if not shutil.which("git"):
        return EngageResult(program, "BLOCKED", "", {}, 0, notes=("git is not installed",))
    target = workdir / program.name
    try:
        workdir.mkdir(parents=True, exist_ok=True)
        if target.exists():
            shutil.rmtree(target)
        proc = subprocess.run(["git", "clone", "--depth", "1", program.repo, str(target)],
                              capture_output=True, text=True)
    except Exception as exc:  # pragma: no cover - defensive
        return EngageResult(program, "BLOCKED", "", {}, 0, notes=(f"clone failed: {exc}",))
    if proc.returncode != 0:
        return EngageResult(program, "BLOCKED", "", {}, 0,
                            notes=(f"clone failed: {proc.stderr.strip()[:240]}",))

    digest = _tree_digest(target)
    try:
        from ..scan.engine import scan_tree
        report = scan_tree(target)
    except Exception as exc:
        return EngageResult(program, "BLOCKED", digest, {}, 0, notes=(f"scan failed: {exc}",))

    languages = {c.language: c.files for c in report.coverage}
    flags = tuple(f.as_dict() for f in report.flags)
    surface: dict[str, int] = {}
    ingest_error = ""
    if any(k.lower() == "solidity" for k in languages):
        try:
            from ..ingest.solidity import ingest
            surface_report = ingest(target)
            surface = {"contracts": len(surface_report.contracts),
                       "functions": sum(len(c.functions) for c in surface_report.contracts)}
        except Exception as exc:
            ingest_error = f"ingest failed: {str(exc)[:120]}"
    status = "BLOCKED" if report.blocked else ("EMPTY" if not report.scanned_languages else "SCANNED")
    notes = ["a flag is a lead, never a finding"]
    if ingest_error:
        notes.append(ingest_error)
    if report.blocked:
        notes.append("a production language has no rule pack; this is BLOCKED, not clean")
    if not report.scanned_languages:
        notes.append("no supported language was opened")
    if not keep and target.exists():
        shutil.rmtree(target, ignore_errors=True)
    return EngageResult(program, status, digest, languages, len(flags), flags, surface, tuple(notes))


# --------------------------------------------------------------------------- #
# Report rendering
# --------------------------------------------------------------------------- #
def disclosure_guard(out: str | Path, *, force: bool = False) -> tuple[bool, str]:
    """Refuse to write a live finding into a tracked, non-ignored path."""
    if force:
        return True, "forced by the operator"
    out = Path(out).resolve()
    anchor = out
    while not anchor.exists() and anchor != anchor.parent:
        anchor = anchor.parent
    try:
        top = subprocess.run(["git", "-C", str(anchor), "rev-parse", "--show-toplevel"],
                             capture_output=True, text=True)
    except FileNotFoundError:
        return True, "git is not installed"
    if top.returncode != 0:
        return True, "not inside a git repository"
    repo = Path(top.stdout.strip()).resolve()
    try:
        out.relative_to(repo)
    except ValueError:
        return True, "outside the repository"
    probes = [out / "report.md", out / "email.txt", out / "report.pdf"]
    results = [
        subprocess.run(["git", "-C", str(repo), "check-ignore", "-q", str(p)],
                       capture_output=True).returncode
        for p in probes
    ]
    if all(r == 0 for r in results):
        return True, "output files are gitignored"
    missing = [str(p) for p, r in zip(probes, results) if r != 0]
    return False, (f"{', '.join(missing)} is inside the tracked repository and is not ignored; "
                   f"a live finding must not be committed. Add it to .gitignore or pass --force.")


def _liveness(record) -> tuple[str, str]:
    """The deployment liveness and reason, from a record or a plain dict."""
    getter = getattr(record, "deployment_liveness", None)
    if callable(getter):
        return getter()
    d = _as_dict(record)
    return str(d.get("deployment_status") or "UNKNOWN"), "no liveness record"


def render_markdown(record) -> str:
    d = _as_dict(record)
    out = [f"# {d.get('title', 'Untitled finding')}", ""]
    out.append(f"**{d.get('finding_id', '')}** | severity: **{d.get('severity', '')}** | "
               f"status: **{d.get('status', '')}**")
    liveness, reason = _liveness(record)
    out.append(f"**deployment**: {liveness} ({reason})")
    out.append("")
    for heading, keys in SECTION_ORDER:
        rows = [(k, _val(d.get(k))) for k in keys if _val(d.get(k))]
        if not rows:
            continue
        out.append(f"## {heading}")
        for k, v in rows:
            out.append(f"- **{k}**: {v}")
        out.append("")
    return "\n".join(out)


def render_email(record) -> str:
    d = _as_dict(record)
    summary = _val(d.get("hypothesis") or d.get("consequences") or d.get("title"))
    root = _val(d.get("root_cause_location"))
    impl = _val(d.get("vulnerable_implementation"))
    root_line = f"{root} - {impl}" if root and impl else (root or impl)
    impact = _val(d.get("consequences") or d.get("severity_justification"))
    poc = _val(d.get("execution_result") or d.get("repro_commands") or d.get("repro_steps"))
    fix = _val(d.get("recommended_fix"))
    liveness, reason = _liveness(record)
    lines = [
        f"Subject: [Security Report] {d.get('title', 'Security finding')}",
        "",
        f"To: {d.get('reporting_channel', '')}",
        "",
        "Hello,",
        "",
        f"I am reporting a security issue in {d.get('target', 'the target')}.",
        "",
        "LIVENESS",
        f"{liveness} ({reason})",
        "",
        "SUMMARY",
        summary,
        "",
        "ROOT CAUSE",
        root_line,
        "",
        "IMPACT",
        impact,
        "",
        "PROOF OF CONCEPT",
        poc,
        "",
        "FIX",
        fix,
        "",
        "DISCLOSURE",
        "Sent privately. I will not disclose publicly until you have had time to fix and deploy.",
        "",
        "Regards,",
        "[Your name]",
        "[Your contact]",
    ]
    return "\n".join(lines)


def render_pdf(record) -> bytes:
    d = _as_dict(record)
    blocks = [Block("title", d.get("title", "Security finding")),
              Block("subtitle", f"{d.get('finding_id', '')} | severity: {d.get('severity', '')} | "
                                f"status: {d.get('status', '')}")]
    liveness, reason = _liveness(record)
    blocks.append(Block("body", f"deployment: {liveness} ({reason})"))
    for heading, keys in SECTION_ORDER:
        rows = [(k, _val(d.get(k))) for k in keys if _val(d.get(k))]
        if not rows:
            continue
        blocks.append(Block("h1", heading))
        for k, v in rows:
            blocks.append(Block("body", f"{k}: {v}"))
    pdf = PDF(footer=f"{d.get('finding_id', '')} - {d.get('title', '')}",
              title=d.get("title", ""), author=d.get("researcher", "blackheart"))
    return pdf.render(blocks)


def render_report(record, out_dir: str | Path = "report", *, force: bool = False) -> dict[str, str]:
    verdict = str(_as_dict(record).get("status") or "")
    if verdict != FindingVerdict.CONFIRMED.value:
        raise PermissionError(
            f"report refused: verdict is {verdict or 'missing'}, not CONFIRMED; the "
            "triage gate reports only a confirmed, evidence-gated finding")
    liveness, reason = _liveness(record)
    if liveness != "LIVE" and not getattr(record, "source_only_authorized", False):
        raise PermissionError(
            f"report refused: deployment liveness is {liveness} ({reason}); "
            "a source-only finding is not submittable")
    # The status flag alone is not the gate: re-apply the evidence check so a
    # hand-edited record cannot render a submission package.
    missing = getattr(record, "missing_confirmation_fields", None)
    if callable(missing):
        absent = missing()
        if absent:
            raise PermissionError(
                "report refused: the evidence gate is unsatisfied (missing "
                + ", ".join(absent) + ")")
    out = Path(out_dir)
    ok, why = disclosure_guard(out, force=force)
    if not ok:
        raise PermissionError(why)
    out.mkdir(parents=True, exist_ok=True)
    paths = {"markdown": out / "report.md", "email": out / "email.txt", "pdf": out / "report.pdf"}
    paths["markdown"].write_text(render_markdown(record), encoding="utf-8")
    paths["email"].write_text(render_email(record), encoding="utf-8")
    paths["pdf"].write_bytes(render_pdf(record))
    return {k: str(v) for k, v in paths.items()}
