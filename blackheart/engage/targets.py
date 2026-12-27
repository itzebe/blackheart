"""A durable target ledger: register a target in any form, model what can be
modelled, and resume where the last run stopped.

The operator supplies a target one of two ways, and both land here:

* **details** -- ``--repo``/``--path``/``--address`` plus the program and scope;
* **a name to find** -- :func:`discover` searches the early-discovery sources
  (DeFiLlama, GitHub, an operator feed) and returns candidates to register.

The layer adds no search engine. It composes the existing ones in the order the
doctrine requires and records, per step, what was *actually* modelled:

``intake`` -> ``scan`` (code **and** infrastructure) -> ``surface`` (ingest) ->
``policy`` -> ``deployment``

A step that could not run is ``UNMODELLED``/``BLOCKED`` with its reason; a
language with no pack stays a named gap, never a clean result. The run is
appended to ``target.json`` so the next session continues from it instead of
re-learning the target, and ``next_action`` names the command that moves the
work forward. Nothing is submitted from here: submission is the operator's.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path

from .. import languages

KINDS = ("tree", "repository", "address", "service", "discovered")

MODELLED = "MODELLED"
PARTIAL = "PARTIAL"
UNMODELLED = "UNMODELLED"
BLOCKED = "BLOCKED"
NOT_APPLICABLE = "NOT_APPLICABLE"
#: The language tiers that are *not* an executable model, kept verbatim from
#: :mod:`blackheart.languages` so a ledger line cannot soften one into MODELLED.
REPRO_ONLY = "REPRO_ONLY"
LEADS_ONLY = "LEADS_ONLY"
INFRA_ONLY = "INFRA"

DEFAULT_TARGET_ROOT = "research/private/targets"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def slugify(value: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", value.casefold()).strip("-")
    return slug or "target"


@dataclass(frozen=True)
class TargetSpec:
    """One target, however the operator described it."""

    target_id: str
    name: str
    kind: str
    locator: str
    program: str = ""
    policy: str = ""
    scope: tuple[str, ...] = ()
    authorized: bool = False
    #: Path to the operator's verified AuthorizationRecord (JSON). The central
    #: gate reads it; this layer never invents one.
    authorization: str = ""
    notes: str = ""
    created_at: str = ""
    updated_at: str = ""
    state: dict = field(default_factory=dict)
    runs: tuple[dict, ...] = ()

    def __post_init__(self) -> None:
        if self.kind not in KINDS:
            raise ValueError(f"unknown target kind {self.kind!r}; expected one of {KINDS}")

    @property
    def tree(self) -> bool:
        return self.kind in ("tree", "repository")

    def to_dict(self) -> dict:
        return {
            "target_id": self.target_id, "name": self.name, "kind": self.kind,
            "locator": self.locator, "program": self.program, "policy": self.policy,
            "scope": list(self.scope), "authorized": self.authorized,
            "authorization": self.authorization,
            "notes": self.notes, "created_at": self.created_at,
            "updated_at": self.updated_at, "state": dict(self.state),
            "runs": [dict(run) for run in self.runs],
        }

    @classmethod
    def from_dict(cls, payload: dict) -> "TargetSpec":
        return cls(
            target_id=payload["target_id"], name=payload.get("name", ""),
            kind=payload.get("kind", "tree"), locator=payload.get("locator", ""),
            program=payload.get("program", ""), policy=payload.get("policy", ""),
            scope=tuple(payload.get("scope") or ()),
            authorized=bool(payload.get("authorized", False)),
            authorization=payload.get("authorization", ""),
            notes=payload.get("notes", ""),
            created_at=payload.get("created_at", ""),
            updated_at=payload.get("updated_at", ""),
            state=dict(payload.get("state") or {}),
            runs=tuple(payload.get("runs") or ()),
        )


class TargetLedger:
    """The on-disk register. One directory per target, one JSON per target."""

    def __init__(self, root: str | Path = DEFAULT_TARGET_ROOT) -> None:
        self.root = Path(root)

    def path(self, target_id: str) -> Path:
        return self.root / target_id / "target.json"

    def add(self, name: str, kind: str, locator: str, **kwargs) -> TargetSpec:
        locator = str(locator)
        # A locator is handed to git and to a URL parser; one that starts with a
        # dash is an option, not a target.
        if locator.startswith("-") or any(ord(ch) < 32 for ch in locator):
            raise ValueError(f"refusing a locator that is not a plain path or URL: {locator!r}")
        target_id = kwargs.pop("target_id", "") or slugify(name)
        existing = self.get(target_id)
        if existing is not None:
            raise ValueError(f"target {target_id!r} is already registered")
        now = _now()
        spec = TargetSpec(target_id=target_id, name=name, kind=kind,
                          locator=str(locator), created_at=now, updated_at=now,
                          **kwargs)
        self.save(spec)
        return spec

    def get(self, target_id: str) -> TargetSpec | None:
        path = self.path(target_id)
        if not path.exists():
            return None
        return TargetSpec.from_dict(json.loads(path.read_text(encoding="utf-8")))

    def all(self) -> tuple[TargetSpec, ...]:
        if not self.root.is_dir():
            return ()
        specs = []
        for path in sorted(self.root.glob("*/target.json")):
            try:
                specs.append(TargetSpec.from_dict(
                    json.loads(path.read_text(encoding="utf-8"))))
            except (OSError, json.JSONDecodeError, KeyError, ValueError):
                continue
        return tuple(specs)

    def save(self, spec: TargetSpec) -> Path:
        path = self.path(spec.target_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(spec.to_dict(), indent=2), encoding="utf-8")
        return path

    def record(self, spec: TargetSpec, run: "TargetRun") -> TargetSpec:
        """Append a run and fold its outcome into the target's state."""
        payload = run.to_dict()
        updated = replace(
            spec, runs=spec.runs + (payload,), updated_at=_now(),
            state={
                "verdict": run.verdict,
                "next_action": run.next_action,
                "languages": dict(run.languages),
                "leads": run.leads,
                "last_run": payload["finished_at"],
                "runs": len(spec.runs) + 1,
            },
        )
        self.save(updated)
        run_dir = self.path(spec.target_id).parent / "runs"
        run_dir.mkdir(parents=True, exist_ok=True)
        stamp = re.sub(r"[^0-9T]", "", payload["finished_at"])[:20]
        (run_dir / f"{stamp}.json").write_text(json.dumps(payload, indent=2),
                                               encoding="utf-8")
        return updated


@dataclass(frozen=True)
class ModelStep:
    key: str
    engine: str
    status: str
    detail: str
    evidence: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"key": self.key, "engine": self.engine, "status": self.status,
                "detail": self.detail, "evidence": dict(self.evidence)}


@dataclass(frozen=True)
class TargetRun:
    target_id: str
    started_at: str
    finished_at: str
    steps: tuple[ModelStep, ...]
    verdict: str
    next_action: str
    languages: dict = field(default_factory=dict)
    leads: int = 0
    notes: tuple[str, ...] = ()

    def step(self, key: str) -> ModelStep | None:
        return next((s for s in self.steps if s.key == key), None)

    def to_dict(self) -> dict:
        return {
            "target_id": self.target_id, "started_at": self.started_at,
            "finished_at": self.finished_at,
            "steps": [s.to_dict() for s in self.steps],
            "verdict": self.verdict, "next_action": self.next_action,
            "languages": dict(sorted(self.languages.items())),
            "leads": self.leads, "notes": list(self.notes),
        }


# --------------------------------------------------------------------------- #
# Resolving the tree
# --------------------------------------------------------------------------- #
def _resolve_tree(spec: TargetSpec, workdir: Path, *, keep: bool) -> tuple[Path | None, str]:
    if spec.kind == "tree":
        path = Path(spec.locator).expanduser()
        if path.is_dir():
            return path, ""
        if path.is_file():
            # A single file is staged alone so the model reads exactly what the
            # operator named, not an unrelated sibling tree.
            staged = workdir / spec.target_id / "src"
            staged.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, staged / path.name)
            return staged, ""
        return None, f"not a file or directory: {path}"
    if spec.kind != "repository":
        return None, f"{spec.kind} target has no source tree"
    if not shutil.which("git"):
        return None, "git is not installed"
    target = workdir / spec.target_id
    if target.exists():
        shutil.rmtree(target)
    workdir.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(["git", "clone", "--depth", "1", spec.locator, str(target)],
                          capture_output=True, text=True)
    if proc.returncode != 0:
        return None, f"clone failed: {proc.stderr.strip()[:240]}"
    return target, ""


# --------------------------------------------------------------------------- #
# The model
# --------------------------------------------------------------------------- #
#: Language -> the module that opens it, read from the one registry. A language
#: with a model but no dedicated scanner (JS/TS, Python) is opened by the rule
#: pack and its model module.
_SURFACE_ENGINES = {
    language.name: (language.scanner_module and f"ingest.{language.scanner_module}"
                    or (f"ingest.{language.scanner}" if language.scanner
                        else (language.model_module or "scan")))
    for language in languages.all_languages()
    if language.scanner or language.models
}


def _surface_step(root: Path, found: dict, infra: dict | None = None) -> ModelStep:
    """Recover the surface of the strongest language present, and state its tier.

    The tier is not decided here: it is read from the language registry, so the
    ledger can never call a lead-only language modelled (or the reverse).
    """
    from .. import languages as registry

    normalized = {name.casefold(): count for name, count in found.items()}
    entries = [entry for entry in registry.all_languages()
               if normalized.get(entry.name.casefold())]
    if not entries:
        if infra:
            return ModelStep(
                "surface", "scan/infra", INFRA_ONLY,
                "no code language; infrastructure opened by the scan step: "
                + ", ".join(sorted(infra)),
                {"languages": {}, "kinds": dict(infra)},
            )
        detail = ("no registry language found in this tree: "
                  + ", ".join(sorted(found))) if found else "no production language found"
        return ModelStep("surface", "registry", UNMODELLED, detail)

    entries.sort(key=lambda e: (e.tier != registry.TIER_EXECUTABLE,
                                -normalized.get(e.name.casefold(), 0)))
    entry = entries[0]
    coiled = ", ".join(f"{e.name}={e.tier}" for e in entries)
    if entry.tier == registry.TIER_INFRA:
        return ModelStep(
            "surface", "scan/infra", INFRA_ONLY,
            f"infrastructure only ({coiled}); a manifest is scanned, never executed",
            {"languages": {e.name: e.tier for e in entries}},
        )
    if entry.tier == registry.TIER_LEADS_ONLY:
        return ModelStep(
            "surface", "scan", LEADS_ONLY,
            f"{entry.name} has a rule pack but no executable model ({coiled}); "
            + entry.limitation,
            {"language": entry.name, "languages": {e.name: e.tier for e in entries}},
        )
    if entry.tier == registry.TIER_REPRO_ONLY:
        return ModelStep(
            "surface", entry.repro_module or "repro", REPRO_ONLY,
            f"{entry.name} has no in-engine model; a spec can be replayed: "
            f"{entry.command}",
            {"language": entry.name, "languages": {e.name: e.tier for e in entries}},
        )
    language = entry.name
    engine = _SURFACE_ENGINES.get(language, "scan")
    if not entry.scanner:
        # The rule pack opens it; the model is derived from the surface by the
        # model family in `continue`. The surface step says PARTIAL rather than
        # MODELLED because no structural scanner recovered functions here.
        return ModelStep(
            "surface", "scan", PARTIAL,
            f"{language}: no dedicated surface scanner; the rule pack opens it and "
            f"{', '.join(entry.models)} derive a model in `continue` (tier "
            f"{entry.tier}). " + entry.limitation,
            {"language": language, "tier": entry.tier,
             "model_module": entry.model_module},
        )
    try:
        if language == "Solidity":
            from ..ingest.solidity import ingest as ingest_solidity
            report = ingest_solidity(root)
            contracts = len(report.contracts)
            functions = sum(len(c.functions) for c in report.contracts)
        elif language == "Vyper":
            from ..ingest.vyper import scan_vyper
            files = sorted(root.rglob("*.vy"))
            functions = 0
            for path in files:
                functions += len(scan_vyper(
                    path.read_text(encoding="utf-8", errors="replace"), str(path)
                ).functions)
            contracts = len(files)
        elif language == "Rust/Substrate":
            from ..ingest.rust import ingest_rust
            rust = ingest_rust(root)
            contracts = len(rust.modules)
            functions = len(rust.functions)
        elif language == "Go":
            from ..ingest.golang import ingest_go
            go = ingest_go(root)
            contracts = len(go.packages)
            functions = sum(len(package.functions) for package in go.packages)
        elif language == "Java":
            from ..ingest.java import ingest_java
            java = ingest_java(root)
            contracts = len(java.classes)
            functions = sum(len(cls.methods) for cls in java.classes)
        else:
            return ModelStep(
                "surface", engine, UNMODELLED,
                f"{language} is tier {entry.tier} but no surface scanner is wired "
                "into the target ledger; the registry and this step disagree",
                {"language": language, "tier": entry.tier})
    except Exception as exc:  # noqa: BLE001 -- a scanner failure is a gap, not a clean
        return ModelStep("surface", engine, UNMODELLED,
                         f"{engine} failed on this tree: {type(exc).__name__}: {exc}",
                         {"language": language})
    status = MODELLED if contracts else UNMODELLED
    detail = (f"{engine}: {contracts} contract(s), {functions} function(s); "
              f"tier {entry.tier} ({', '.join(entry.models)})"
              if contracts else f"{engine} recovered no surface")
    return ModelStep("surface", engine, status, detail,
                     {"language": language, "contracts": contracts,
                      "functions": functions,
                      "scanner": languages.SCANNERS.get(language, "")})


def _policy_step(spec: TargetSpec, policy_text: str) -> ModelStep:
    if not spec.policy and not policy_text:
        return ModelStep("policy", "program_intel", NOT_APPLICABLE,
                         "no program policy given; eligibility cannot be assessed")
    text = policy_text
    source_url = spec.policy
    if not text and spec.policy:
        path = Path(spec.policy).expanduser()
        if path.exists():
            text = path.read_text(encoding="utf-8", errors="replace")
        else:
            # A policy is published as a URL as often as a file; reading it here
            # keeps the reference honest instead of failing on a missing path.
            from ..mission import program_from_policy_source

            record = program_from_policy_source(spec.policy, program=spec.program)
            if record.get("retrieval_error") or not record.get("policy_text"):
                return ModelStep("policy", "program_intel", UNMODELLED,
                                 f"policy could not be read: "
                                 f"{record.get('retrieval_error') or spec.policy}")
            text = str(record["policy_text"])
            source_url = str(record.get("policy_url") or spec.policy)
    try:
        from ..program_intel import PolicyNormalizer
        policy = PolicyNormalizer().normalize(
            text, program=spec.program, source_url=source_url or "")
    except Exception as exc:  # noqa: BLE001
        return ModelStep("policy", "program_intel", UNMODELLED,
                         f"policy could not be normalised: {type(exc).__name__}: {exc}")
    scope = [entry.asset for entry in policy.scope]
    return ModelStep("policy", "program_intel", MODELLED,
                     f"scope: {len(scope)} asset(s), "
                     f"{len(policy.uncertainties)} uncertainty(ies)",
                     {"in_scope": scope, "uncertainties": list(policy.uncertainties),
                      "minimum_severity": str(policy.minimum_severity)})


def _deployment_step(spec: TargetSpec, rpc: str) -> ModelStep:
    if spec.kind != "address":
        return ModelStep("deployment", "deployment.check", NOT_APPLICABLE,
                         "target is not a deployed address")
    try:
        from ..liveness import check_deployment_liveness
        record = check_deployment_liveness(spec.locator, rpc,
                                           chain_id=_chain_hint(spec) or None)
    except Exception as exc:  # noqa: BLE001
        return ModelStep("deployment", "deployment.check", UNMODELLED,
                         f"deployment read failed: {type(exc).__name__}: {exc}")
    status = getattr(record, "status", "") or "UNKNOWN"
    mapped = {"LIVE": MODELLED, "NOT_DEPLOYED": MODELLED,
              "STALE_SOURCE": PARTIAL}.get(status, UNMODELLED)
    return ModelStep("deployment", "deployment.check", mapped,
                     f"deployment status: {status}"
                     + (f" ({getattr(record, 'reason', '')})" if getattr(record, "reason", "") else ""),
                     {"status": status, "address": spec.locator})


def _service_step(spec: TargetSpec, *, allow_private: bool,
                  timeout: float = 10.0) -> ModelStep:
    """Inspect an authorized HTTP endpoint, read-only, through the central gate."""
    if spec.kind != "service":
        return ModelStep("service", "environments.http-service", NOT_APPLICABLE,
                         "target is not a service")
    from urllib.parse import urlsplit

    from ..environments.adapter import ProbeRequest
    from ..environments.destination import DestinationPolicy
    from ..environments.http_service import HttpServiceAdapter

    asset = spec.scope[0] if spec.scope else (urlsplit(spec.locator).netloc or spec.locator)
    record = _authorization_record(spec)
    if record is None:
        return ModelStep(
            "service", "environments.http-service", UNMODELLED,
            "service not inspected: no verified authorization record; pass the "
            "record that names this asset in scope with --authorization (the "
            "central gate refuses a synthesised one)",
        )
    adapter = HttpServiceAdapter(
        timeout_s=timeout,
        policy=DestinationPolicy(allow_private=allow_private),
        follow_redirects=False,
    )
    try:
        observation = adapter.execute(ProbeRequest(
            target=spec.locator, target_type="http-service", operation="inspect",
            authorization=record, asset=asset,
        ))
    except Exception as exc:  # noqa: BLE001 -- a refused probe is a gap, not clean
        return ModelStep("service", "environments.http-service", UNMODELLED,
                         f"service not inspected: {type(exc).__name__}: {exc}")
    if not observation.ok:
        return ModelStep("service", "environments.http-service", UNMODELLED,
                         "service not inspected: "
                         + (observation.limitation or observation.raw[:200]
                            or observation.evidence_tier))
    facts = observation.facts or {}
    headers = facts.get("headers") or {}
    missing = [name for name in ("strict-transport-security", "content-security-policy",
                                 "x-frame-options") if name not in
               {str(key).casefold() for key in headers}]
    return ModelStep(
        "service", "environments.http-service", MODELLED,
        f"HTTP {facts.get('status')} from {facts.get('peer_address')}; "
        f"security headers absent: {', '.join(missing) or 'none'}",
        {"status": facts.get("status"), "tls_verified": facts.get("tls_verified", False),
         "server": next((value for key, value in headers.items()
                         if str(key).casefold() == "server"), ""),
         "missing_security_headers": missing},
    )


def _authorization_record(spec: TargetSpec):
    """The operator's own record, loaded from disk. Never synthesised."""
    from ..models import AuthorizationRecord

    if not spec.authorization:
        return None
    path = Path(spec.authorization).expanduser()
    if not path.is_file():
        return None
    try:
        return AuthorizationRecord.from_dict(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError, TypeError):
        return None


def _chain_hint(spec: TargetSpec) -> int:
    try:
        return int(spec.state.get("chain_id", 0) or 0)
    except (TypeError, ValueError):
        return 0


def model_target(spec: TargetSpec, *, workdir: str | Path = ".agent_tmp/targets",
                 keep: bool = False, rpc: str = "", policy_text: str = "",
                 allow_private: bool = False) -> TargetRun:
    """Run every model step that applies and record what was actually modelled."""
    started = _now()
    workdir_path = Path(workdir)
    steps: list[ModelStep] = []
    notes: list[str] = []
    languages: dict[str, int] = {}
    leads = 0
    tree, tree_error = _resolve_tree(spec, workdir_path, keep=keep)

    if tree is None:
        steps.append(ModelStep("intake", "intake", BLOCKED, tree_error))
    else:
        from ..intake import intake
        report = intake(tree)
        languages = dict(report.languages)
        steps.append(ModelStep(
            "intake", "intake", PARTIAL if report.status == "PARTIAL" else
            (MODELLED if report.status == "COMPLETE" else BLOCKED),
            f"intake {report.status}: {len(languages)} language(s)",
            {"status": report.status, "languages": languages,
             "reasons": list(report.reasons)},
        ))
        from ..scan import scan_tree
        scan = scan_tree(tree)
        infra = {c.language: c.files for c in scan.coverage
                 if c.language in _INFRA_NAMES()}
        leads = len(scan.flags)
        steps.append(ModelStep(
            "scan", "scan",
            BLOCKED if scan.blocked else MODELLED,
            f"scan {scan.verdict}: {leads} lead(s), "
            f"{len(scan.scanned_languages)} pack(s) opened",
            {"verdict": scan.verdict,
             "categories": _categories(scan.flags),
             "scanned": list(scan.scanned_languages),
             "blocked": [c.language for c in scan.coverage if c.blocked]},
        ))
        steps.append(ModelStep(
            "infra", "scan.infra", MODELLED if infra else NOT_APPLICABLE,
            ("infrastructure opened: " + ", ".join(sorted(infra)))
            if infra else "no infrastructure file (container, manifest, IaC, CI) found",
            {"kinds": infra},
        ))
        steps.append(_surface_step(tree, languages, infra))

    steps.append(_service_step(spec, allow_private=allow_private))
    steps.append(_policy_step(spec, policy_text))
    steps.append(_deployment_step(spec, rpc))

    verdict = _verdict(steps)
    next_action = _next_action(spec, steps, verdict)
    if scan_note := _blocked_note(steps):
        notes.append(scan_note)
    notes.append("a lead is never a finding; submission is the operator's")

    if spec.kind == "repository" and not keep and tree is not None and tree.exists():
        shutil.rmtree(tree, ignore_errors=True)

    return TargetRun(target_id=spec.target_id, started_at=started, finished_at=_now(),
                     steps=tuple(steps), verdict=verdict, next_action=next_action,
                     languages=languages, leads=leads, notes=tuple(notes))


def _INFRA_NAMES() -> frozenset[str]:
    from ..scan.infra import INFRA_LANGUAGES
    return frozenset(INFRA_LANGUAGES)


def _categories(flags) -> dict[str, int]:
    counts: dict[str, int] = {}
    for flag in flags:
        counts[flag.category] = counts.get(flag.category, 0) + 1
    return dict(sorted(counts.items()))


def _blocked_note(steps: list[ModelStep]) -> str:
    blocked = [s for s in steps if s.status == BLOCKED]
    if not blocked:
        return ""
    return "blocked: " + "; ".join(f"{s.key}: {s.detail}" for s in blocked)


def _verdict(steps: list[ModelStep]) -> str:
    statuses = {s.status for s in steps if s.status != NOT_APPLICABLE}
    if BLOCKED in statuses:
        return BLOCKED
    if statuses == {MODELLED}:
        return MODELLED
    if UNMODELLED in statuses:
        return PARTIAL if MODELLED in statuses else UNMODELLED
    return PARTIAL


def _next_action(spec: TargetSpec, steps: list[ModelStep], verdict: str) -> str:
    by_key = {s.key: s for s in steps}
    scan = by_key.get("scan")
    if scan is not None and scan.status == BLOCKED:
        blocked = ", ".join(scan.evidence.get("blocked") or []) or "a language"
        return (f"a production language has no rule pack ({blocked}); "
                "add a pack or record an explicit --allow-unscanned exception")
    surface = by_key.get("surface")
    if spec.kind == "service":
        service = by_key.get("service")
        if service is not None and service.status == MODELLED:
            return ("read-only inspection only: review the missing security headers "
                    "and the exposed surface, then decide whether a deeper "
                    "engagement is in scope")
        return ("the service was not inspected: confirm the asset is in the "
                "authorization record and, for a local engagement only, pass "
                "--allow-private")
    if spec.kind == "address":
        deployment = by_key.get("deployment")
        if deployment is not None and deployment.status != MODELLED:
            return ("read the deployment and bind its verified source: "
                    f"blackheart deployment bind {spec.locator} --chain <id> --rpc <url> "
                    "--repository <owner/repo> --commit <sha>")
        return (f"blackheart deployment check --chain <id> --address {spec.locator} --rpc <url>, "
                "then bind it and run mission --deployment-address")
    if surface is not None and surface.status == MODELLED:
        return (f"blackheart mission --source {spec.locator} --contract <NAME> --poc "
                "--control-source <patched tree> --policy-url <policy document> "
                "--known-issues <corpus.json> --review")
    if surface is not None and surface.status == PARTIAL:
        return (f"blackheart scan {spec.locator} --sarif out.sarif; the rule pack is the "
                "only model for this language, so every result stays a lead")
    return ("no executable model is derivable from this target; record the gap and "
            "keep the leads, never call it clean")


def render_markdown(spec: TargetSpec, run: TargetRun) -> str:
    lines = [f"# Target: {spec.name}", ""]
    lines.append(f"- id: `{spec.target_id}`")
    lines.append(f"- kind: {spec.kind}")
    lines.append(f"- locator: `{spec.locator}`")
    if spec.program:
        lines.append(f"- program: {spec.program}")
    if spec.scope:
        lines.append(f"- scope: {', '.join(spec.scope)}")
    lines.append(f"- verdict: **{run.verdict}**")
    lines.append(f"- runs recorded: {len(spec.runs)}")
    lines.append("")
    lines.append("## Steps")
    lines.append("")
    lines.append("| step | engine | status | detail |")
    lines.append("|---|---|---|---|")
    for step in run.steps:
        lines.append(f"| {step.key} | {step.engine} | {step.status} | {step.detail} |")
    lines.append("")
    lines.append("## Next action")
    lines.append("")
    lines.append(run.next_action)
    if run.notes:
        lines.append("")
        for note in run.notes:
            lines.append(f"- {note}")
    lines.append("")
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Continuing
# --------------------------------------------------------------------------- #
def continue_target(spec: TargetSpec, *, workdir: str | Path = ".agent_tmp/targets",
                    depth: int = 4, poc: bool = False, rpc: str = "",
                    policy_text: str = "", keep: bool = False,
                    allow_private: bool = False) -> tuple[TargetRun, dict]:
    """Model the target again, then run the deepest engine the model supports.

    Returns the run and the engine result (empty when no engine applies). The
    result is the engine's own verdict -- this layer never upgrades it.
    """
    run = model_target(spec, workdir=workdir, keep=keep, rpc=rpc,
                       policy_text=policy_text, allow_private=allow_private)
    result: dict = {}
    surface = run.step("surface")
    if surface is None or surface.status != MODELLED:
        return run, result
    tree, error = _resolve_tree(spec, Path(workdir), keep=keep)
    if tree is None:
        return run, {"status": BLOCKED, "reason": error}
    contract = _first_contract(tree, surface.evidence.get("language", ""))
    if not contract:
        return run, {"status": UNMODELLED, "reason": "no contract to certify"}
    try:
        from ..pipeline import PipelineConfig, run_source_pipeline
        result_obj = run_source_pipeline(PipelineConfig(
            source_path=str(tree), contract_name=contract, max_depth=depth,
            run_poc=poc, write_finding=False,
            evidence_root=str(Path(workdir) / spec.target_id / "evidence"),
        ))
        result = {"status": result_obj.status, "contract": contract,
                  "invariant": getattr(result_obj, "invariant_id", ""),
                  "finding_status": getattr(result_obj, "finding_status", ""),
                  "verdict_line": getattr(result_obj, "verdict_line", "")}
    except Exception as exc:  # noqa: BLE001 -- an engine failure is a gap, not clean
        result = {"status": UNMODELLED, "contract": contract,
                  "reason": f"{type(exc).__name__}: {exc}"}
    finally:
        if spec.kind == "repository" and not keep and tree.exists():
            shutil.rmtree(tree, ignore_errors=True)
    return run, result


def _first_contract(root: Path, language: str) -> str:
    if language == "Solidity":
        from ..ingest.solidity import ingest as ingest_solidity
        report = ingest_solidity(root)
        return report.contracts[0].name if report.contracts else ""
    return ""


# --------------------------------------------------------------------------- #
# Discovery: "find me the target"
# --------------------------------------------------------------------------- #
def specs_from_candidates(candidates, *, program: str = "") -> list[dict]:
    """Turn early-discovery candidates into target specs the operator can register.

    A candidate is a lead about a target, never an authorization: every spec is
    registered with ``authorized=False`` and the operator must confirm scope.
    """
    specs = []
    for candidate in candidates:
        payload = candidate.to_dict() if hasattr(candidate, "to_dict") else dict(candidate)
        repo = payload.get("repo_url") or payload.get("url") or ""
        name = payload.get("name") or repo or "candidate"
        specs.append({
            "name": name,
            "kind": "repository" if repo else "discovered",
            "locator": repo,
            "program": program,
            "authorized": False,
            "notes": (f"discovered from {payload.get('source', 'unknown')}; "
                      "confirm scope and authorization before any run"),
            "discovery": payload,
        })
    return specs


@dataclass(frozen=True)
class DiscoveryOutcome:
    """What the search actually returned, and where it failed.

    ``searched`` is the number of candidates the sources produced. A search that
    ran and matched nothing is not a failed search, and neither is "no target
    exists" -- the three answers are kept apart.
    """

    query: str
    searched: int
    specs: tuple[dict, ...]
    gaps: tuple[dict, ...] = ()
    warnings: tuple[str, ...] = ()

    @property
    def status(self) -> str:
        if self.gaps:
            return "GAP"
        return "MATCH" if self.specs else "NO_MATCH"

    def to_dict(self) -> dict:
        return {"query": self.query, "status": self.status,
                "searched": self.searched, "specs": [dict(s) for s in self.specs],
                "gaps": [dict(g) for g in self.gaps],
                "warnings": list(self.warnings)}


def discover(name: str, *, limit: int = 10, sources=(), timeout: int = 20,
             out_dir: str = ".agent_tmp/targets/discovery") -> DiscoveryOutcome:
    """Search the early-discovery sources for a target the operator named."""
    from ..watch.discover import DiscoveryConfig, run_discovery

    config = DiscoveryConfig(
        only_sources=tuple(sources) if sources else ("github",),
        timeout=timeout,
        out_dir=out_dir,
        ledger_path=str(Path(out_dir) / "ledger.jsonl"),
    )
    report = run_discovery(config)
    wanted = slugify(name)
    matches = [record.candidate for record in report.records
               if wanted in slugify(record.candidate.name)
               or wanted in slugify(record.candidate.repo_url)]
    return DiscoveryOutcome(
        query=name, searched=len(report.records),
        specs=tuple(specs_from_candidates(matches[:limit])),
        gaps=tuple(report.gaps), warnings=tuple(report.warnings),
    )
