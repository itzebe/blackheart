"""One resumable mission artifact around the source pipeline.

The engines are individually callable, but an operator should not have to
reconstruct which stage ran, what it concluded, and where the evidence lives.
This module runs the existing source pipeline and writes two artifacts:

* ``mission.json`` -- the complete :class:`PipelineResult` payload;
* ``MISSION.md`` -- a short human report with every stage's own status.

It adds no engine and upgrades nothing: a lead stays a lead, a bounded negative
stays a bounded negative, and only the pipeline's own verdict is printed.

With an official policy supplied (``program=``), the same run is carried one
step further: the certified witness becomes a :class:`CandidateRecord`, the
live duplicate check and the program's known-issue corpus are applied, and the
bounty gate decides. The mission then stops at that determination -- it does not
render a submission package and it never upgrades a lead to a finding.
"""

from __future__ import annotations

from .jsonio import dumps as _json_dumps
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from .pipeline import PipelineConfig, PipelineResult, run_source_pipeline


@dataclass
class PayableAssessment:
    """The gate's determination for one mission witness, with its evidence."""

    determination: str
    disposition: str
    reasons: list[str] = field(default_factory=list)
    blockers: list[str] = field(default_factory=list)
    duplicate_check: str = ""
    known_issues: Optional[dict] = None
    dedupe: Optional[dict] = None
    deployment: Optional[dict] = None
    pricing: Optional[dict] = None
    #: The gate record itself, so the submission package renders from exactly
    #: what the gate read. It is not copied into ``to_dict`` (the artifact carries
    #: its own ``candidate.json``).
    record: Optional[Any] = field(default=None, repr=False, compare=False)

    @property
    def stops_here(self) -> bool:
        """True when the gate reached PAYABLE or POTENTIALLY PAYABLE."""
        return self.determination in ("PAYABLE", "POTENTIALLY PAYABLE")

    @property
    def residual(self) -> dict:
        """What the determination still lacks, in the shared vocabulary."""
        from .pursuit import residual_for_status

        return residual_for_status(self.determination,
                                   self.blockers[0] if self.blockers else "").to_dict()

    def to_dict(self) -> dict:
        return {
            "determination": self.determination,
            "residual": self.residual,
            "disposition": self.disposition,
            "reasons": list(self.reasons),
            "blockers": list(self.blockers),
            "duplicate_check": self.duplicate_check,
            "known_issues": dict(self.known_issues or {}) or None,
            "dedupe": dict(self.dedupe or {}) or None,
            "deployment": dict(self.deployment or {}) or None,
            "pricing": dict(self.pricing or {}) or None,
        }


@dataclass
class MissionArtifacts:
    result: PipelineResult
    directory: Path
    json_path: Path
    markdown_path: Path
    payable: Optional[PayableAssessment] = None

    def to_dict(self) -> dict:
        payload = {
            "result": self.result.to_dict(),
            "artifacts": {
                "directory": str(self.directory),
                "json": str(self.json_path),
                "markdown": str(self.markdown_path),
            },
        }
        if self.payable is not None:
            payload["payable"] = self.payable.to_dict()
        return payload


def _slug(text: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "-", text.strip()).strip(".-")
    return cleaned or "mission"


def render_markdown(result: PipelineResult,
                    payable: Optional[PayableAssessment] = None) -> str:
    lines = [
        f"# Mission: {result.target or result.address}",
        "",
        f"- Status: `{result.status}`",
        f"- Confirmed: `{result.confirmed}`",
        f"- Verdict: {result.verdict_line()}",
        f"- Invariant: `{result.invariant_id or 'none'}`",
        f"- Finding: `{result.finding_id or 'none'}` "
        f"(`{result.finding_status or 'none'}`)",
    ]
    if result.deployment:
        truth = result.deployment.get("truth") or {}
        lines.append(
            f"- Deployment: `{truth.get('status', '')}` "
            f"{truth.get('address', '')} (bound={result.deployment.get('bound')}, "
            f"source_bound={truth.get('source_bound')})")
    lines += [
        "",
        "## Stages",
        "",
    ]
    for stage in result.stages:
        lines.append(f"- `{stage.stage}` — **{stage.status}** — {stage.summary}")
    if payable is not None:
        lines += ["", "## Bounty determination", "",
                  f"- Determination: **{payable.determination}**",
                  f"- Disposition: `{payable.disposition}`",
                  f"- Duplicate check: {payable.duplicate_check or '(none recorded)'}"]
        for reason in payable.reasons:
            lines.append(f"- reason: {reason}")
        for blocker in payable.blockers:
            lines.append(f"- blocker: {blocker}")
        if payable.known_issues:
            lines.append(f"- known issues: `{payable.known_issues.get('verdict', '')}`")
        if payable.dedupe:
            lines.append(f"- dedupe: `{payable.dedupe.get('status', '')}` "
                         f"(searched={payable.dedupe.get('searched')})")
        if payable.deployment:
            lines.append(f"- deployment: `{payable.deployment.get('status', '')}` "
                         f"{payable.deployment.get('address', '')}")
        if payable.pricing:
            lines.append(f"- severity priced from the program's table: "
                         f"`{payable.pricing.get('severity', '')}` -> "
                         f"{payable.pricing.get('reward_available')} "
                         f"({payable.pricing.get('evidence', '') or 'no line'})")
        lines += ["", "> The mission stops at the determination. It does not render a "
                      "submission package."]
    if result.reasons:
        lines += ["", "## Reasons and limits", ""]
        lines += [f"- {reason}" for reason in result.reasons]
    if result.economic:
        lines += ["", "## Economic result", "", "```json",
                  _json_dumps(result.economic, indent=2), "```"]
    attempt = (result.verification or {}).get("review_attempt") or {}
    if attempt:
        lines += ["", "## Independent review", "",
                  f"- Verdict: **{attempt.get('verdict') or 'none'}** "
                  f"({attempt.get('status', '')}, "
                  f"{attempt.get('provider', '')}:{attempt.get('model', '')})",
                  f"- Evidence: `{attempt.get('evidence_id', '') or 'none'}`"]
        if attempt.get("excerpt"):
            lines += ["", "```", str(attempt["excerpt"]), "```"]
        if attempt.get("verdict") == "REJECT":
            lines += ["",
                      "> The independent reviewer rejected this claim. The record "
                      "keeps the verification the pipeline established and PAYABLE "
                      "stays blocked; the rejection is a reason to weaken the "
                      "claim, not to submit it."]
    if result.verification:
        lines += ["", "## Independent verification", "", "```json",
                  _json_dumps({k: v for k, v in result.verification.items()
                              if k != "review_attempt"}, indent=2), "```"]
    lines += ["", "> A local source model is not a deployment claim. A lead is not a finding."]
    return "\n".join(lines) + "\n"


def _target_names(result: PipelineResult, config: PipelineConfig) -> set[str]:
    names = {str(result.target or ""), str(config.contract_name or "")}
    if config.source_path:
        names.add(Path(config.source_path).stem)
    return {n for n in names if n}


_REPO_HOST = re.compile(r"^(?:https?://)?(?:www\.)?(?:github\.com|gitlab\.com|"
                        r"bitbucket\.org)/", re.I)
_SCOPE_TOKEN = re.compile(r"[a-z0-9_.$/-]+")
_SCOPE_HEAD = re.compile(r"\s+(?:[\u2014\u2013-]|at|in|on|\(|:|,)\s*")


def _repository_slug(value: str) -> str:
    """``https://github.com/Acme/Vault.git`` -> ``acme/vault``; anything else -> ""."""
    text = (value or "").strip()
    if not text:
        return ""
    text = _REPO_HOST.sub("", text)
    text = text.split("?", 1)[0].split("#", 1)[0]
    # A published scope line annotates the link ("... — the Vault contracts",
    # "... (contracts in src/)"). The repository is the leading token; taking
    # the whole line made every annotated entry unparseable.
    text = text.split()[0].strip("/") if text.split() else ""
    if text.endswith(".git"):
        text = text[:-4]
    parts = [p for p in text.split("/") if p]
    if len(parts) != 2 or not all(re.fullmatch(r"[\w.-]+", p) for p in parts):
        return ""
    return "/".join(parts).lower()


def _scope_identities(result: PipelineResult, config: PipelineConfig,
                      deployment: Optional[dict]) -> set[str]:
    """What this target *is*, as a policy can name it: names, repo slug, address."""
    identities = {n.lower() for n in _target_names(result, config)}
    records = [deployment or {}, result.deployment or {}]
    for record in records:
        for key in ("repository", "repo", "source_repository"):
            slug = _repository_slug(str(record.get(key) or ""))
            if slug:
                identities.add(slug)
        for key in ("address", "deployed_address"):
            address = str(record.get(key) or "").strip().lower()
            if address.startswith("0x") and len(address) == 42:
                identities.add(address)
    address = str(config.address or "").strip().lower()
    if address.startswith("0x") and len(address) == 42:
        identities.add(address)
    return {i for i in identities if i}


def _policy_names_target(policy, identities: set[str]) -> str:
    """The policy line that puts this target in scope, or "" when none does.

    A published scope is often a repository URL rather than a contract name, so
    the comparison is on the repo slug -- ``github.com/Acme/Vault`` is the same
    asset as a target whose repository is ``acme/vault`` -- and on the deployed
    address verbatim. A line that does not resolve is not a match; the gate must
    not read "the policy mentioned a URL" as "this contract is in scope".
    """
    for asset in policy.in_scope_assets():
        slug = _repository_slug(asset)
        if slug and (slug in identities or any(i.endswith("/" + slug) for i in identities)):
            return asset
        lowered = asset.strip().lower()
        if lowered in identities:
            return asset
        # Scope lines name the asset and then annotate it -- "Vault at 0x...",
        # "… — the Vault contracts", "Vault (Solidity)". Only the asset head is
        # the scope: prose in the annotation mentions other names, and reading
        # them as scope would grant scope the policy never gave.
        head = _SCOPE_HEAD.split(lowered, maxsplit=1)[0]
        if identities & set(_SCOPE_TOKEN.findall(head)):
            return asset
    return ""


def _demonstrated_impact(result: PipelineResult) -> str:
    """The priced witness's impact, honestly -- a lead is named as a lead.

    An unbacked gain (value created from nothing -- a mint) or a bare state change
    is not a demonstrated financial impact; the text says so rather than dressing
    it as a theft, so the gate and a reviewer cannot mistake it for a Critical.
    """
    economic = getattr(result, "economic", None) or {}
    if not economic:
        return str(result.invariant_id or result.status)
    if not economic.get("financial_impact_established"):
        reason = ("unbacked value creation from minting"
                  if economic.get("value_created") else "state change only")
        return f"no demonstrated financial impact: {reason}"
    return (f"{result.invariant_id}: attacker +{economic.get('attacker_profit', 0)}, "
            f"victim -{economic.get('victim_loss', 0)}, "
            f"protocol -{economic.get('protocol_loss', 0)}, "
            f"unbacked {economic.get('unbacked_liability', 0)}")


def _reproduction_status(result: PipelineResult) -> str:
    """Map the pipeline's own outcome onto the gate's reproduction vocabulary.

    A run that produced no witness has no reproduction to describe: an empty
    status says so, where a default of ``MODEL`` would claim a model-level
    reproduction the run never made.
    """
    if not result.invariant_id and not (result.poc or {}).get("status"):
        return ""
    # A record the evidence gate has CONFIRMED is reproduced, whatever the run's
    # pipeline status was. A source run that produced a witness is REPRODUCED
    # (model-level), not VERIFIED, so ``result.confirmed`` (which also requires
    # VERIFIED) was False even after ``_bind_record_to_deployment``/``_apply_review``
    # confirmed the record -- and the gate never reached PAYABLE. The record's own
    # evidence-gated status is the authoritative signal.
    from .findings import FindingVerdict
    if result.finding_status == FindingVerdict.CONFIRMED.value:
        return "CONFIRMED"
    status = str((result.poc or {}).get("status") or "").strip().upper()
    return {
        "PASS": "POC_PASS", "FAIL": "POC_FAIL",
        "BLOCKED": "POC_BLOCKED", "INCOMPLETE": "POC_INCOMPLETE",
    }.get(status, "MODEL")


def _evidence_refs(result: PipelineResult, evidence_root: str) -> list[str]:
    """Store what the pipeline produced as evidence and return the ids."""
    if not evidence_root:
        return []
    from .evidence import EvidenceStore

    store = EvidenceStore(evidence_root)
    refs: list[str] = []
    for payload, kind, description in (
        (result.certificate, "certificate", "certifier certificate"),
        (result.poc, "poc-outcome", "pipeline PoC outcome"),
    ):
        if not payload:
            continue
        try:
            refs.append(store.put_json(payload, kind=kind, description=description).evidence_id)
        except OSError:
            continue
    poc = result.poc or {}
    solidity = str(poc.get("solidity") or "")
    if solidity:
        try:
            refs.append(store.put_text(solidity, kind="poc-source",
                                       description="rendered Foundry PoC").evidence_id)
        except OSError:
            pass
    sources = poc.get("sources") or {}
    if solidity and isinstance(sources, dict) and sources:
        # A multi-contract PoC is only runnable with the files it imports, so
        # the bundle keeps the test, its sources and the command together.
        try:
            refs.append(store.put_json(
                {"solidity": solidity, "sources": sources,
                 "run_command": str(poc.get("run_command") or "")},
                kind="poc-bundle",
                description="rendered Foundry PoC with its source files").evidence_id)
        except OSError:
            pass
    return refs


def _resolve_deployment(result: PipelineResult, config: PipelineConfig,
                        supplied: Optional[dict], program: dict) -> tuple[
                            Optional[bool], dict, list[str], dict]:
    """Decide which deployment truth the record may claim, and say why.

    The pipeline's own binding always wins: it was established by the run. A
    binding the operator supplied is used only when the run bound none, only when
    it is genuinely bound, and only when it names the same component and source --
    a record for another contract is refused rather than credited to this one.
    """
    from .ingest.truth import validate_deployment_truth

    if result.deployment:
        bound = bool(result.deployment.get("bound"))
        truth = dict(result.deployment.get("truth") or {})
        if bound:
            ok, why = validate_deployment_truth(truth)
            if ok:
                return True, truth, [], dict(result.deployment)
            return None, {}, [
                f"the run's deployment is bound but its truth record is invalid: {why}"
            ], dict(result.deployment)
        if result.deployment.get("bound") is False:
            return False, {}, [], dict(result.deployment)
        return None, {}, [], dict(result.deployment)

    if not supplied:
        return None, {}, [], {}

    status = str(supplied.get("status") or ("BOUND" if supplied.get("bound") else ""))
    notes: list[str] = []
    if not supplied.get("bound"):
        missing = ", ".join(str(m) for m in supplied.get("missing") or [])
        notes.append(
            f"deployment binding is {status or 'unbound'}: "
            f"{supplied.get('reason') or 'no reason recorded'}"
            + (f" (missing: {missing})" if missing else ""))
        return None, {}, notes, dict(supplied)

    truth = dict(supplied.get("truth") or {})
    ok, why = validate_deployment_truth(truth)
    if not ok:
        notes.append(f"deployment binding is not backed by a valid truth record: {why}")
        return None, {}, notes, dict(supplied)

    component = str(supplied.get("component") or "").strip()
    wanted = {n for n in (str(program.get("component") or "").strip(),
                          str(config.contract_name or "").strip()) if n}
    if component and wanted and component not in wanted:
        notes.append(
            f"deployment binding is for component {component!r}, not "
            + " or ".join(sorted(wanted)))
        return None, {}, notes, dict(supplied)

    bound_files = {Path(str(f)).name for f in supplied.get("source_files") or []}
    if bound_files and config.source_path:
        source = Path(config.source_path)
        local = ({source.name} if source.is_file() else
                 {item.name for item in source.rglob("*.sol")})
        if local and not (bound_files & local):
            notes.append(
                "deployment binding names source files that are not in this "
                f"mission's tree ({', '.join(sorted(bound_files))})")
            return None, {}, notes, dict(supplied)
    return True, truth, [], dict(supplied)


def program_from_policy_source(source: str, *, program: str = "", severity: str = "",
                               timeout: float = 25.0) -> dict:
    """Build the gate's program record from the official policy itself.

    The text, its retrieval time and a revision naming its content hash come from
    the document, so the record names what it read instead of restating it. A
    source that cannot be read returns an empty record, which the gate refuses as
    ``BLOCKED -- OFFICIAL BOUNTY POLICY NOT VERIFIED``; it never guesses a policy.
    """
    from .program_intel.preflight import read_policy

    document, text = read_policy(source, timeout=timeout)
    if not text.strip():
        return {
            "program": program,
            "policy_url": source,
            "policy_text": "",
            "retrieval_error": document.error or "the document was empty",
        }
    return {
        "program": program or source,
        "policy_url": source,
        "policy_text": text,
        "retrieved_at": document.retrieved_at,
        "policy_revision": f"sha256:{document.sha256[:16]}",
        "severity": severity,
    }


REVIEW_INSTRUCTIONS = """You are an independent adversarial reviewer. Your job is to \
falsify the finding below, not to agree with it. Decide only from the material.

Answer with a first line of exactly `VERDICT: CONFIRM` when the material shows an
unprivileged attacker gaining value, bypassing a restriction, or shifting a loss,
and it also shows the guarded control rejecting the same sequence -- the control's
own run, on the guarded twin, with its invariant holding. A statement that the
control check passed is not that evidence; name the line that shows the control's
run and its outcome. Answer `VERDICT: REJECT` otherwise, naming the missing
evidence. Then give at most 12 lines of reasoning.
"""


def review_prompt(record: Any, result: PipelineResult,
                  policy_text: str = "") -> str:
    """The material an independent reviewer needs to confirm or reject a finding.

    ``policy_text`` is the program's own published policy, included verbatim (as
    data) so the reviewer judges the impact against the program's requirements
    instead of a bar of its own invention. A reviewer that asks for a kind of
    impact the program never required rejects a payable finding for the wrong
    reason.
    """
    verification = result.verification or {}
    checks = verification.get("checks") or {}
    lines = [
        f"FINDING: {record.title}",
        f"INVARIANT VIOLATED: {record.invariants_to_restore}",
        f"ATTACK SEQUENCE: {record.attack_sequence}",
        f"OBSERVED: {record.observed_behavior}",
        f"EXPECTED: {record.expected_behavior}",
        f"CONSEQUENCES: {record.consequences}",
        f"EXECUTION: {record.execution_result}",
        f"DEPLOYMENT STATUS: {record.effective_deployment_status()}",
        "",
        "VERIFIER CHECKS:",
    ]
    for name, check in checks.items():
        lines.append(f"- {name}: passed={check.get('passed')} {check.get('detail', '')}")
    economic = result.economic or {}
    if economic:
        lines += [
            "",
            "VALUE LEDGER (universal engine):",
            f"- attacker profit {economic.get('attacker_profit')} "
            f"(initial capital {economic.get('attacker_initial_capital')}, "
            f"final {economic.get('attacker_final_capital')})",
            f"- victim loss {economic.get('victim_loss')}, "
            f"protocol loss {economic.get('protocol_loss')}, "
            f"unbacked liability {economic.get('unbacked_liability')}, "
            f"value created {economic.get('value_created')}",
            f"- repeatable {economic.get('repeatable')}, "
            f"max extraction {economic.get('max_extraction')}",
        ]
        for note in economic.get("notes") or []:
            lines.append(f"- note: {note}")
    poc = result.poc or {}
    control = result.poc_control or {}
    if control:
        lines.append(
            f"- Guarded control: `{control.get('status')}` "
            f"({control.get('detail', '')})")
    if poc:
        lines += ["", f"FOUNDRY POC (target): {poc.get('status')} ({poc.get('detail', '')})",
                  f"  test: {poc.get('test_name', '')}"]
    control = result.poc_control or {}
    if control:
        lines += ["", f"GUARDED CONTROL RUN: {control.get('status')} "
                  f"({control.get('detail', '')})",
                  f"  test: {control.get('test_name', '')}",
                  "  The control executes the same attack test against the guarded "
                  "twin with the same invariant assertion. Its status is FAIL when "
                  "the assertion did not hold, i.e. the control rejects the witness."]
    else:
        lines += ["", "GUARDED CONTROL RUN: none — no guarded twin was executed, so "
                  "the sequence is not shown to be specific to the target."]
    if policy_text.strip():
        lines += ["", "PROGRAM POLICY (the program's own words; judge the impact "
                  "against these requirements, not an invented bar):",
                  policy_text.strip()[:4000]]
    return "\n".join(lines)


#: The reviewer's verdict vocabulary. A word outside it is not a verdict.
_VERDICT_WORDS = {
    "CONFIRM": "CONFIRM", "CONFIRMED": "CONFIRM",
    "REJECT": "REJECT", "REJECTED": "REJECT",
    "UNCLEAR": "UNCLEAR", "INCONCLUSIVE": "UNCLEAR", "UNVERIFIED": "UNCLEAR",
}


def _review_verdict(text: str) -> str:
    """The reviewer's verdict *token* -- ``CONFIRM``, ``REJECT`` or ``UNCLEAR``.

    A real reviewer writes its verdict and then explains it
    (``VERDICT: CONFIRM -- the guarded control rejects the same sequence``). Only
    the leading word is the decision; treating the whole line as the verdict
    rejected every annotated confirmation. An unrecognised word is no verdict,
    never a confirmation.
    """
    for line in text.splitlines():
        cleaned = line.strip().lstrip("*#>-\u2013 ").strip().upper()
        if cleaned.startswith("VERDICT:"):
            answer = cleaned.split(":", 1)[1].strip().strip("*# ").strip()
            word = re.split(r"[^A-Z]+", answer, maxsplit=1)[0] if answer else ""
            return _VERDICT_WORDS.get(word, "")
    return ""


def _apply_review(result: PipelineResult, config: PipelineConfig,
                  review: Optional[Callable[[Any, PipelineResult], Any]]) -> list[str]:
    """Record an independent review, and only when it actively confirms.

    A reviewer that is unavailable, errors, or answers REJECT never upgrades the
    record: the finding keeps its ``UNRECORDED`` review and the bounty gate keeps
    refusing PAYABLE. The review text is stored as evidence and its id is added
    to the record, so the claim is backed by an artifact.
    """
    if review is None or not result.finding_id:
        return []
    from .evidence import EvidenceStore
    from .findings import FindingRepository
    from .models import ReviewIndependence

    repo = FindingRepository(config.findings_root)
    record = next((r for r in repo.all() if r.finding_id == result.finding_id), None)
    if record is None:
        return [f"finding {result.finding_id} is not in the findings repository"]
    outcome = review(record, result)
    status = str(getattr(outcome, "status", ""))
    text = str(getattr(outcome, "text", "") or "")
    provider = str(getattr(outcome, "provider", "") or "")
    model = str(getattr(outcome, "model", "") or "")
    if status != "INDEPENDENT":
        result.verification["review_attempt"] = {
            "status": status, "provider": provider, "model": model,
            "verdict": "", "reason": str(getattr(outcome, "reason", "") or "")}
        return [f"independent review {status or 'unavailable'}: "
                + str(getattr(outcome, "reason", "") or "no reason recorded")]
    verdict = _review_verdict(text)
    evidence = EvidenceStore(config.evidence_root).put_text(
        text, kind="independent-review",
        description=f"independent review of {record.finding_id}",
        command="blackheart mission --review",
        metadata={"provider": getattr(outcome, "provider", ""),
                  "model": getattr(outcome, "model", ""), "verdict": verdict})
    record.evidence_ids = list(record.evidence_ids) + [evidence.evidence_id]
    # Record *who* reviewed and *what they answered* even when the answer is no.
    # ``review_independence`` stays reserved for a confirmed review -- the bounty
    # gate reads it -- so an attempt is kept under its own key, and its text is
    # kept as evidence so a rejection can be read rather than inferred.
    result.verification["review_attempt"] = {
        "status": status, "provider": provider, "model": model,
        "independence": getattr(getattr(outcome, "independence", None),
                                "value", ""),
        "verdict": verdict,
        "reason": str(getattr(outcome, "reason", "") or ""),
        "evidence_id": evidence.evidence_id,
        "excerpt": "\n".join(text.strip().splitlines()[:14])[:1600],
    }
    if verdict != "CONFIRM":
        repo.save(record)
        return [f"independent review answered {verdict or 'no verdict'}; the finding "
                "keeps its unrecorded review and PAYABLE stays blocked"]
    record.reviewer = f"{getattr(outcome, 'provider', '')}:{getattr(outcome, 'model', '')}"
    record.review_independence = ReviewIndependence.INDEPENDENT_MODEL.value
    confirmed = record.confirm()
    repo.save(record)
    if not confirmed:
        return ["the independent review confirmed, but the record still fails its "
                "evidence gate: " + ", ".join(record.missing_confirmation_fields())]
    result.verification["review_independence"] = ReviewIndependence.INDEPENDENT_MODEL.value
    result.verification["reviewer"] = record.reviewer
    result.verification["review"] = outcome.to_dict() if hasattr(outcome, "to_dict") else {
        "status": status, "text": text}
    return []


def _refresh_finding_stage(result: PipelineResult, status: str) -> None:
    """Rewrite the ``finding`` stage so the artifact reports the final status.

    The pipeline records the stage before a deployment binding or a review can
    re-confirm the record. Leaving the pre-binding text made MISSION.md state
    ``STRONGLY_SUPPORTED`` beside a ``CONFIRMED`` header -- an artifact that
    contradicts itself about the one thing it exists to report.
    """
    for stage in result.stages:
        if stage.stage == "finding":
            stage.status = status
            stage.summary = f"{result.finding_id} recorded as {status}"
            return


def _bind_record_to_deployment(result: PipelineResult, config: PipelineConfig,
                               deployment: Optional[dict],
                               program: dict) -> list[str]:
    """Attach a validated deployment truth to the finding and re-apply the gate.

    A source run records ``SOURCE_ONLY``: its model is real but it names no
    deployment, so ``FindingRecord.confirm()`` refuses it. When the mission was
    given a binding that proves this tree is the deployed runtime (same
    component, same source files, runtime comparison passed), the record may
    carry that truth and ``confirm()`` is re-run -- the evidence gate still
    decides, so a missing evidence id, reviewer or verification result keeps the
    finding unconfirmed. Nothing is set by hand.
    """
    from .findings import FindingRepository

    if not result.finding_id:
        return []
    verified, truth, notes, _ = _resolve_deployment(result, config, deployment, program)
    if verified is not True or not truth:
        return notes
    repo = FindingRepository(config.findings_root)
    record = next((r for r in repo.all() if r.finding_id == result.finding_id), None)
    if record is None:
        return [f"finding {result.finding_id} is not in the findings repository"]
    record.deployment_truth = truth
    record.deployment_status = "LIVE"
    confirmed = record.confirm()
    repo.save(record)
    if not confirmed:
        return ["deployment bound, but the evidence gate still refuses CONFIRMED: "
                + ", ".join(record.missing_confirmation_fields())]
    result.finding_status = record.status
    _refresh_finding_stage(result, record.status)
    return []


def load_known_corpus(reference: Any, root: str = ""):
    """Resolve ``--known-issues``: a corpus JSON path or a program name.

    The driver documents the same reference the mission accepts, but passed the
    raw string straight into the gate, which raised ``AttributeError`` and was
    swallowed as a failed mission stage -- so ``driver --known-issues`` could
    never reach a determination. One resolver, used by both entry points.
    """
    from .program_intel import load_corpus
    from .program_intel.preflight import DEFAULT_ROOT

    if not reference:
        return None
    if not isinstance(reference, str):
        # Already resolved (the CLI loads it to fail with a clear message).
        return reference
    if reference.endswith(".json") or Path(reference).is_file():
        return load_corpus(path=reference)
    return load_corpus(reference, root=root or DEFAULT_ROOT)


def assess_payability(result: PipelineResult, config: PipelineConfig, *,
                      program: dict, corpus: Any = None,
                      dedupe: bool = False, searcher: Any = None,
                      cache: Any = None, allow_fallback: bool = False,
                      assume_known: bool = False,
                      evidence_root: str = "",
                      deployment: Optional[dict] = None,
                      severity: str = "") -> PayableAssessment:
    """Carry a certified witness through the official bounty gate.

    The record is built only from what the run actually produced: the witness
    status, the verification independence, a bound deployment truth when there is
    one, and the policy text the operator supplied. Anything the run did not
    establish stays empty and is treated as unverified downstream.
    """
    from .bounty import CandidateRecord
    from .bounty.gate import gate as run_gate
    from .bounty.known_gate import apply_known_issues
    from .bounty.pricing import price_severity
    from .program_intel.normalize import PolicyNormalizer

    text = str(program.get("policy_text") or program.get("text") or "")
    if not text:
        return PayableAssessment(
            determination="UNRESOLVED", disposition="F_NOT_ASSESSED",
            blockers=["no official policy text supplied: nothing can be gated"])

    policy = PolicyNormalizer().normalize(
        text,
        program=str(program.get("program") or ""),
        source_url=str(program.get("policy_url") or ""),
        version=str(program.get("policy_revision") or ""),
        retrieved_at=str(program.get("retrieved_at") or "") or None,
    )

    in_scope = list(policy.in_scope_assets())
    names = _target_names(result, config)
    identities = _scope_identities(result, config, deployment)
    matched = _policy_names_target(policy, identities) if in_scope else ""
    if not in_scope:
        asset_scope = ""
    elif names & set(in_scope) or matched:
        asset_scope = "in_scope"
    else:
        asset_scope = "out_of_scope"

    deployment_verified, deployment_truth, deployment_notes, deployment_used = (
        _resolve_deployment(result, config, deployment, program))
    program_severity = str(severity or program.get("severity") or "")
    pricing = price_severity(policy, program_severity)

    record = CandidateRecord(
        candidate_id=str(result.finding_id or result.invariant_id
                         or config.contract_name or "candidate"),
        target=str(config.contract_name or result.target or ""),
        component=str(program.get("component") or ""),
        program=str(policy.program),
        policy_url=str(policy.source_url),
        policy_verified_at=str(policy.retrieved_at),
        policy_revision=str(policy.version),
        policy_sha256=str(policy.source_sha256),
        policy_text=str(policy.source_text),
        in_scope_assets=in_scope,
        out_of_scope_assets=list(policy.out_of_scope_assets()),
        exclusions=list(policy.known_issues) + list(policy.testing_restrictions),
        severity_criteria=dict(policy.severity_definitions),
        required_impact=str(policy.poc_standard),
        reward_conditions=str(policy.payouts),
        demonstrated_impact=_demonstrated_impact(result),
        unbacked_value_creation=(
            (getattr(result, "economic", None) or {}).get("unbacked_value_creation")
            if getattr(result, "economic", None) else None),
        attacker_profit=(
            (getattr(result, "economic", None) or {}).get("attacker_profit")
            if getattr(result, "economic", None) else None),
        victim_loss=(
            (getattr(result, "economic", None) or {}).get("victim_loss")
            if getattr(result, "economic", None) else None),
        attacker_prerequisites=["unprivileged caller"],
        reproduction_status=_reproduction_status(result),
        evidence_refs=_evidence_refs(result, evidence_root),
        review_independence=str((result.verification or {}).get("review_independence", "")),
        reviewer=str((result.verification or {}).get("reviewer", "")),
        root_cause=str(result.invariant_id or ""),
        affected_deployment=str(
            (deployment_used.get("address") if deployment_verified else "")
            or result.address or result.target or ""),
        deployment_verified=deployment_verified,
        deployment_truth=deployment_truth,
        asset_scope=asset_scope,
        component_status=str(program.get("component_status") or ""),
        vulnerability_class=str(result.invariant_id or ""),
        program_severity=program_severity,
        policy_pricing=pricing.to_dict(),
        impact_meets_policy=program.get("impact_meets_policy"),
        known_or_fixed=None,
        duplicate_check=str(program.get("duplicate_check") or ""),
        reward_available=(
            program.get("reward_available")
            if program.get("reward_available") is not None
            else pricing.reward_available),
        expected_payout=str(program.get("expected_payout") or pricing.payout or ""),
        # A citation must name a clause the official text carries. When the
        # operator supplied none, cite the headings the normalizer actually read;
        # a policy with no recognised heading still has no sections, and the gate
        # refuses it rather than inventing a citation.
        policy_sections=list(program.get("policy_sections") or policy.sections),
    )

    # The program's own known-issue screen is mandatory. With no corpus the
    # check is recorded UNVERIFIED and the gate cannot reach a payable
    # determination -- an unread corpus is never "novel".
    known_payload = apply_known_issues(record, corpus).to_dict()
    dedupe_payload = None
    if dedupe:
        from .bounty.dedupe import dedupe_candidate

        dedupe_payload = dedupe_candidate(
            record, searcher=searcher, cache=cache,
            allow_fallback=allow_fallback, assume_known=assume_known).to_dict()

    outcome = run_gate(record)
    reasons = list(outcome.reasons) + deployment_notes
    if pricing.severity:
        reasons.append(f"severity priced from the program's own table: {pricing.reason}")
    return PayableAssessment(
        determination=outcome.determination,
        disposition=outcome.disposition,
        reasons=reasons,
        blockers=list(outcome.blockers),
        duplicate_check=record.duplicate_check,
        known_issues=known_payload,
        dedupe=dedupe_payload,
        deployment=deployment_used or None,
        pricing=pricing.to_dict(),
        record=record,
    )


def _policy_provenance(program: dict) -> dict:
    """The policy document the determination rests on, without its full text.

    A payout decision is only as good as the policy it cites, so the artifact
    names the document (URL, retrieval time, content hash) and the headings the
    gate cited. The text itself stays out of the artifact; ``policy_text_sha256``
    proves which version was read.
    """
    text = str(program.get("policy_text") or program.get("text") or "")
    if not text:
        return {"verified": False,
                "retrieval_error": str(program.get("retrieval_error") or "")}
    from hashlib import sha256

    from .program_intel.normalize import PolicyNormalizer

    policy = PolicyNormalizer().normalize(
        text, program=str(program.get("program") or ""),
        source_url=str(program.get("policy_url") or ""),
        version=str(program.get("policy_revision") or ""),
        retrieved_at=str(program.get("retrieved_at") or "") or None)
    return {
        "program": policy.program,
        "policy_url": policy.source_url,
        "retrieved_at": policy.retrieved_at,
        "policy_revision": str(program.get("policy_revision") or ""),
        "policy_text_sha256": sha256(text.encode("utf-8")).hexdigest(),
        "cited_sections": list(program.get("policy_sections") or policy.sections),
        "verified": policy.is_verified(),
    }


def run_mission(config: PipelineConfig, *, directory: str | Path | None = None,
                program: Optional[dict] = None, corpus: Any = None,
                dedupe: bool = False, searcher: Any = None, cache: Any = None,
                allow_fallback: bool = False,
                assume_known: bool = False,
                deployment: Optional[dict] = None,
                severity: str = "",
                review: Optional[Callable[[Any, PipelineResult], Any]] = None
                ) -> MissionArtifacts:
    """Run the source pipeline, gate the witness when a policy is supplied."""
    result = run_source_pipeline(config)
    # The binding is evidence even when the run produced no finding: record it
    # on the result so mission.json shows the deployment the model was measured
    # against, and never present a local source model as a deployment claim.
    if not result.deployment and deployment:
        verified, truth, notes, used = _resolve_deployment(
            result, config, deployment, program or {})
        if used:
            result.deployment = used
    deployment_notes = _bind_record_to_deployment(result, config, deployment, program or {})
    deployment_notes += _apply_review(result, config, review)
    payable = None
    if program is not None:
        payable = assess_payability(
            result, config, program=program, corpus=corpus, dedupe=dedupe,
            searcher=searcher, cache=cache, allow_fallback=allow_fallback,
            assume_known=assume_known, evidence_root=config.evidence_root,
            deployment=deployment, severity=severity)
    root = Path(directory) if directory else (
        Path("research/private/missions") / _slug(
            config.contract_name or Path(config.source_path).stem or "mission"))
    if root.exists() and not root.is_dir():
        # ``--out`` takes a directory; a file path here made ``mkdir`` raise a
        # bare ``FileExistsError``, which reads as a permissions problem.
        raise ValueError(
            f"the mission artifact path {str(root)!r} is a file; --out takes a "
            "directory, and the run writes mission.json and MISSION.md into it")
    root.mkdir(parents=True, exist_ok=True)
    json_path = root / "mission.json"
    markdown_path = root / "MISSION.md"
    payload = result.to_dict()
    if deployment_notes:
        payload["deployment_notes"] = list(deployment_notes)
    if program is not None:
        payload["program"] = _policy_provenance(program)
    if payable is not None:
        payload["payable"] = payable.to_dict()
        if payable.record is not None:
            # The candidate the gate judged, beside the determination. A
            # submission package renders from this file, so what it renders is
            # exactly what was gated -- never a rebuilt record.
            candidate_path = root / "candidate.json"
            candidate_path.write_text(
                _json_dumps(payable.record.to_dict(), indent=2), encoding="utf-8")
            payload["candidate_path"] = str(candidate_path)
    markdown = render_markdown(result, payable)
    # A narrative may not outrun the record it renders: every outcome word in
    # MISSION.md must be one mission.json decided, and every artifact it cites must
    # resolve. A sentence the record cannot support is named in the artifact
    # rather than written as though the run had produced it.
    from .grounding import ground_narrative, render_section

    narrative = ground_narrative(markdown, payload, root=str(Path.cwd()))
    payload["narrative_grounding"] = narrative.to_dict()
    markdown += render_section(narrative)
    json_path.write_text(_json_dumps(payload, indent=2), encoding="utf-8")
    markdown_path.write_text(markdown, encoding="utf-8")
    return MissionArtifacts(result, root, json_path, markdown_path, payable)
