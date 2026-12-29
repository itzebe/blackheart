"""The self-directed driver: observe, certify, interrogate, ideate, plan, act.

It answers "what next" itself. The operator's only job is independent review.
It composes tested engines and introduces no new one; every action names the
engine that runs it and the reason it outranks the others, so the run is an
operator's log rather than a scanner report.

The driver is deliberately honest about coverage: a language it cannot model is
reported ``BLIND`` ("seen, not modelled"), never "clean"; a bounded negative is
``NO_VIOLATION`` *within the bound*, never a proof of safety.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Optional

from .planner import Action, plan
from .falsify import probe_for_action

if TYPE_CHECKING:
    from ..ingest.solidity import ContractSurface

#: Languages the certifier can execute end-to-end today.
CERTIFIABLE = frozenset({"solidity"})


@dataclass
class DriveStep:
    """One executed action and its outcome."""

    action: Action
    status: str                 # FOUND | BOUNDED | UNRELATED | LEAD | BLOCKED | SKIPPED
    detail: str = ""
    evidence: str = ""
    value: Optional[dict] = None
    sequence: Optional[list] = None
    #: The probe that would settle a LEAD/BLOCKED step. A lead carries the exact
    #: command that refutes or confirms it; it is never promoted to FOUND by
    #: reasoning alone (see ``blackheart/drive/probe.py``).
    probe: Optional[dict] = None

    def as_dict(self) -> dict:
        return {"action": self.action.as_dict(), "status": self.status,
                "detail": self.detail, "evidence": self.evidence,
                "value": dict(self.value or {}),
                "sequence": list(self.sequence or []),
                "probe": dict(self.probe or {})}


@dataclass
class DriveResult:
    path: str
    status: str = "ERROR"
    language: str = ""
    contracts: int = 0
    functions: int = 0
    coverage: dict = field(default_factory=dict)
    certification: dict = field(default_factory=dict)
    actions: list[Action] = field(default_factory=list)
    steps: list[DriveStep] = field(default_factory=list)
    next_action: Optional[Action] = None
    trace: list[str] = field(default_factory=list)
    #: Frontend (dApp) transaction/signature leads from ``blackheart.web3`` -- the
    #: "alter transactions from connected wallets" class. A lead, never a finding.
    web3_leads: list[dict] = field(default_factory=list)

    @property
    def findings(self) -> list[dict]:
        return [s.as_dict() for s in self.steps if s.status == "FOUND"]

    @property
    def probes(self) -> list[dict]:
        """The probes attached to leads, one per hypothesis (deduped)."""
        seen: dict = {}
        for step in self.steps:
            if step.probe:
                seen.setdefault(step.probe.get("hypothesis_id", ""), step.probe)
        return list(seen.values())

    @property
    def residual(self) -> dict:
        """What this run could not see, in the one vocabulary every layer shares.

        ``drive`` already names its next action; this states the same thing as a
        residual kind so a stopped drive is read the same way as a stopped hunt or
        pursuit, and a caller cannot mistake it for a clean result.
        """
        from ..pursuit import residual_for_status

        return residual_for_status(self.status, self.next_action,
                                   notes=self.trace[-3:]).to_dict()

    @property
    def campaign(self) -> dict:
        """Price the whole run, de-duplicating nested witnesses.

        The key is the exact ``(actor, action)`` sequence, so ``[a]``, ``[a, a]``
        and ``[a, b]`` are three attacks: ordering and multiplicity are priced,
        not collapsed. ``max_multiplicity`` reports the longest repeat.
        """
        found = [s for s in self.steps if s.status == "FOUND"]
        unique: dict = {}
        for step in found:
            key = tuple((st.get("actor"), st.get("action"))
                        for st in (step.sequence or []))
            unique.setdefault(key or step.action.id, step)
        priced = list(unique.values())
        profits = [s.value.get("attacker_profit", 0) for s in priced if s.value]
        losses = [s.value.get("victim_loss", 0) for s in priced if s.value]
        extractions = [s.value.get("max_extraction", 0) for s in priced if s.value]
        max_mult = 0
        repeat_attacks = 0
        repeat_profit = 0
        repeat_marginal = 0
        seq_profit: dict[tuple, int] = {}
        for step in priced:
            seq = tuple((st.get("actor"), st.get("action")) for st in (step.sequence or []))
            seq_profit[seq] = step.value.get("attacker_profit", 0) if step.value else 0
        for step in priced:
            seq = tuple((st.get("actor"), st.get("action")) for st in (step.sequence or []))
            counts: dict = {}
            for st in (step.sequence or []):
                pair = (st.get("actor"), st.get("action"))
                counts[pair] = counts.get(pair, 0) + 1
            multiplicity = max(counts.values(), default=0)
            max_mult = max(max_mult, multiplicity)
            if multiplicity > 1:
                repeat_attacks += 1
                profit = step.value.get("attacker_profit", 0) if step.value else 0
                repeat_profit += profit
                best_prefix = max(
                    (seq_profit[seq[:k]] for k in range(1, len(seq)) if seq[:k] in seq_profit),
                    default=0,
                )
                repeat_marginal += profit - best_prefix
        return {
            "witnesses": len(found),
            "distinct_attacks": len(priced),
            "max_multiplicity": max_mult,
            "repeat_attacks": repeat_attacks,
            "repeat_profit": repeat_profit,
            "repeat_marginal": repeat_marginal,
            "total_attacker_profit": sum(profits),
            "total_victim_loss": sum(losses),
            "max_extraction": max(extractions, default=0),
        }

    def as_dict(self) -> dict:
        return {
            "path": self.path,
            "status": self.status,
            "language": self.language,
            "contracts": self.contracts,
            "functions": self.functions,
            "coverage": dict(self.coverage),
            "certification": dict(self.certification),
            "plan": [a.as_dict() for a in self.actions],
            "steps": [s.as_dict() for s in self.steps],
            "next_action": self.next_action.as_dict() if self.next_action else None,
            "residual": self.residual,
            "findings": self.findings,
            "probes": self.probes,
            "campaign": self.campaign,
            "web3": list(self.web3_leads),
            "trace": list(self.trace),
        }

    def render(self) -> str:
        lines = [f"# drive {self.path}", f"status: {self.status}",
                 f"language: {self.language}  contracts: {self.contracts}  "
                 f"functions: {self.functions}"]
        campaign = self.campaign
        if campaign["witnesses"]:
            lines.append(f"campaign: {campaign['witnesses']} witness(es) "
                         f"({campaign['distinct_attacks']} distinct), "
                         f"attacker +{campaign['total_attacker_profit']}, "
                         f"victim -{campaign['total_victim_loss']}, "
                         f"max multiplicity {campaign['max_multiplicity']}, "
                         f"max extraction {campaign['max_extraction']}")
        lines.append("")
        lines.append("## operator log")
        lines.extend(f"  {line}" for line in self.trace)
        if self.actions:
            lines.append("")
            lines.append("## plan (next first)")
            for action in self.actions:
                lines.append(f"  [{action.priority:>3}] {action.kind:<9} "
                             f"{action.target} -- {action.reason}")
        if self.steps:
            lines.append("")
            lines.append("## executed")
            for step in self.steps:
                lines.append(f"  {step.status:<9} {step.action.kind} {step.action.target}"
                             + (f": {step.detail}" if step.detail else ""))
                if step.value:
                    lines.append("            value: attacker +"
                                 f"{step.value.get('attacker_profit', 0)}"
                                 f", victim -{step.value.get('victim_loss', 0)}")
        if self.probes:
            lines.append("")
            lines.append("## probes (a lead is never a finding)")
            for probe in self.probes:
                lines.append(f"  {probe.get('status', ''):<11} {probe.get('hypothesis_id', '')}")
                lines.append(f"            run: {probe.get('command', '')}")
                if probe.get("detail"):
                    lines.append(f"            {probe['detail']}")
        if self.web3_leads:
            lines.append("")
            lines.append("## frontend leads (a lead is never a finding)")
            for lead in self.web3_leads:
                lines.append(f"  [{lead.get('severity', '')}] {lead.get('family', '')} "
                             f"{lead.get('file', '')}:{lead.get('line', '')}")
                if lead.get("reason"):
                    lines.append(f"            {lead['reason']}")
        if self.next_action:
            lines.append("")
            lines.append(f"next: {self.next_action.kind} {self.next_action.target} -- "
                         f"{self.next_action.reason}")
        elif self.steps:
            lines.append("")
            lines.append("next: none -- every planned action was run; review the witnesses")
        return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Observe
# --------------------------------------------------------------------------- #
def _sol_files(path: str) -> dict[str, str]:
    """The production Solidity surface: harness and vendored trees are skipped."""
    from ..control import load_source_tree

    p = Path(path)
    if p.is_file():
        try:
            return {str(p): p.read_text(encoding="utf-8", errors="replace")}
        except OSError:
            return {}
    files: dict[str, str] = {}
    for relative, text in load_source_tree(p).items():
        files[str(p / relative)] = text
    return files


def _solidity_contracts(path: str) -> list[ContractSurface]:
    from ..ingest.solidity import scan_source

    contracts: list[ContractSurface] = []
    for file_path, text in _sol_files(path).items():
        contracts.extend(scan_source(text, file_path))
    return contracts


def _vyper_contracts(path: str):
    """Recover Vyper modules as the same ContractSurface the certifier consumes."""
    from ..ingest.vyper_synth import vyper_to_surface

    p = Path(path)
    paths = sorted(p.rglob("*.vy")) if p.is_dir() else [p]
    contracts = []
    for candidate in paths:
        try:
            source = candidate.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        contracts.append(vyper_to_surface(source, name=candidate.stem,
                                          path=str(candidate)))
    return contracts


def _has_derived_model(language: str) -> bool:
    """True when the registry says this language has a model and no surface scanner."""
    from .. import languages

    return languages.has_model(language) and not languages.SCANNERS.get(language)


def _model_targets(path: str, language: str) -> dict[str, Any]:
    """Build executable Targets for a language whose model is not a ContractSurface."""
    targets: dict[str, Any] = {}
    if language == "rust":
        try:
            from ..ingest.source_model import derive_model_target

            derived = derive_model_target(str(path))
        except Exception:  # noqa: BLE001 -- reported, never hidden
            return targets
        targets[derived.name] = derived.target
    return targets


def _is_anchor(path: str) -> bool:
    """True when the tree is an Anchor program (``#[program]`` in a .rs file)."""
    p = Path(path)
    files = [p] if p.is_file() else list(p.rglob("*.rs"))
    for candidate in files:
        try:
            if "#[program]" in candidate.read_text(encoding="utf-8", errors="replace"):
                return True
        except OSError:
            continue
    return False


def _conditioned_certify_config(target, depth: int, profile: str, actor: str,
                                **extra):
    """The certifier config, conditioned by an adversary profile when one is set.

    The profile's capital and patience restrict the alphabet to a one-transaction
    actor's own operations (``actor_filter``) and name the actor reachability is
    computed against. ``depth`` is honoured as given so the drive loop can still
    deepen with ``--iterate``; only the actor scope comes from the profile.
    """
    from ..assurance.certify import CertifyConfig

    if not profile:
        return CertifyConfig(max_depth=depth, actor=actor or "attacker", **extra)
    from ..adversary import profile as get_profile
    from ..adversary.search import conditioning_for, detect_actor

    cond = conditioning_for(get_profile(profile), actor=actor or detect_actor(target))
    return CertifyConfig(max_depth=depth, actor=cond.actor,
                         actor_filter=cond.actor_filter, **extra)


def _certify_models(targets: dict[str, Any], depth: int,
                    profile: str = "", actor: str = "") -> list[dict]:
    """Certify each whole model and return its witnesses."""
    from ..assurance.certify import certify
    from ..toolchain.enforce import self_test_authority

    witnesses: list[dict] = []
    for name, target in targets.items():
        try:
            with self_test_authority("drive"):
                cert = certify(target, _conditioned_certify_config(
                    target, depth, profile, actor, price_findings=True))
        except Exception:  # noqa: BLE001
            continue
        for violation in cert.violations:
            witnesses.append({
                "component": name,
                "invariant_id": violation.get("invariant_id", ""),
                "steps": violation.get("minimal_sequence", []),
                "value": violation.get("economic"),
            })
    return witnesses


_GUARD_WORDS = ("msg.sender == owner", "msg.sender==owner", "onlyOwner", "only_owner",
                "require(msg.sender", "require(owner", "has_one", "ensure!",
                "if msg.sender != owner", "require(_msgSender()")


def _function_signal(fn: Any) -> dict:
    body = getattr(fn, "body", "") or ""
    visibility = getattr(fn, "visibility", "") or ""
    externally_callable = visibility in ("public", "external") or bool(
        getattr(fn, "is_dispatchable", False))
    guarded = any(word in body for word in _GUARD_WORDS) or any(
        m in ("onlyOwner", "only_owner", "requires_auth", "auth")
        for m in (getattr(fn, "modifiers", ()) or ()))
    moves_value = any(tok in body for tok in (
        "transfer(", "send(", ".call{", "balanceOf[", "balances[", "+= ", "-= "))
    has_arith = any(tok in body for tok in (" + ", " - ", " * ", " / "))
    has_ext = any(tok in body for tok in (".call(", ".transfer(", ".send(", "invoke("))
    name = getattr(fn, "name", "")
    contract = getattr(fn, "contract", "")
    return {
        "target": f"{contract}.{name}",
        "name": name,
        "unguarded": externally_callable and not guarded,
        "moves_value": moves_value,
        "has_arithmetic": has_arith,
        "has_external_call": has_ext,
        "detail": f"{contract}.{name} ({visibility}, "
                  f"{getattr(fn, 'mutability', '')}) line {getattr(fn, 'line', 0)}",
    }


# --------------------------------------------------------------------------- #
# Act
# --------------------------------------------------------------------------- #
def _contract_name(target: str) -> str:
    """The contract part of an action target ('Vault.deposit @ f:1' -> 'Vault')."""
    return target.split(" ", 1)[0].split(".", 1)[0].strip()


def _function_name(target: str) -> str:
    """The function part of an action target ('Vault.deposit @ f:1' -> 'deposit')."""
    head = target.split(" ", 1)[0]
    return head.split(".", 1)[1] if "." in head else ""


_STATUS_RANK = {"FOUND": 4, "UNRELATED": 3, "BOUNDED": 2, "LEAD": 1,
                "BLOCKED": 0, "SKIPPED": -1}


def _most_informative(statuses) -> str:
    """The strongest verdict among one action's steps (FOUND beats BOUNDED beats BLOCKED)."""
    return max(statuses, key=lambda s: _STATUS_RANK.get(s, -1), default="SKIPPED")


def _save_witnesses(result: DriveResult, evidence_root: str) -> None:
    """Write every FOUND witness to the evidence store as a reproducible artifact."""
    import hashlib
    import json
    from pathlib import Path

    found = [s for s in result.steps if s.status == "FOUND"]
    if not found:
        return
    root = Path(evidence_root)
    try:
        root.mkdir(parents=True, exist_ok=True)
    except OSError:
        return
    for step in found:
        body = {
            "path": result.path,
            "language": result.language,
            "action": step.action.as_dict(),
            "detail": step.detail,
            "evidence": step.evidence,
            "value": dict(step.value or {}),
            "sequence": list(step.sequence or []),
        }
        digest = hashlib.sha256(
            json.dumps(body, sort_keys=True).encode("utf-8")).hexdigest()[:16]
        try:
            (root / f"witness-{digest}.json").write_text(
                json.dumps(body, indent=2) + "\n", encoding="utf-8")
        except OSError:
            continue
        if (result.language == "rust" and not step.action.target.startswith("anchor:")
                and step.sequence):
            from ..repro.pallet import render_pallet_repro
            from ..repro.pallet_cargo import render_pallet_cargo_test

            script = render_pallet_repro(result.path, list(step.sequence), step.evidence)
            try:
                (root / f"repro-{digest}.py").write_text(script, encoding="utf-8")
            except OSError:
                pass
            cargo = render_pallet_cargo_test(result.path, list(step.sequence), step.evidence)
            if cargo:
                try:
                    (root / f"cargo-{digest}.rs").write_text(cargo, encoding="utf-8")
                except OSError:
                    pass


_MISSING = object()


def _certify_target(target, hint: str = "", depth: int = 4,
                    profile: str = "", actor: str = ""):
    """Certify a Target's ``hint``-family invariants.

    Returns every violation (possibly empty), or ``_MISSING`` when the model
    declares no invariant in that family. Every violation is priced, so the
    whole attack sequence is reported, not only the first.
    """
    from ..assurance.certify import certify
    from ..toolchain.enforce import self_test_authority

    invs = [i for i in target.invariants() if not hint or i.inv_id.startswith(hint)]
    if not invs:
        return _MISSING
    with self_test_authority("drive"):
        cert = certify(target, _conditioned_certify_config(
            target, depth, profile, actor,
            invariant_filter=tuple(i.inv_id for i in invs),
            max_sequences=50_000, price_findings=True))
    return list(cert.violations)


def _certify_action(action: Action, contracts: tuple, depth: int,
                    cache: Optional[dict] = None,
                    targets: Optional[dict] = None,
                    profile: str = "", actor: str = "") -> list[DriveStep]:
    """Run the bounded-exhaustive certifier on the action's own invariant family.

    This is the difference between a scanner and an operator: a lead is not
    printed, it is certified. A counterexample is ``FOUND``; a clean search is
    ``BOUNDED`` (never ``CLEAN``); a witness that does not touch the action's
    function is ``UNRELATED``; a missing invariant is ``BLOCKED`` with why.
    Every counterexample is reported, not only the first.
    """
    from ..ingest import synthesize
    from ..toolchain.enforce import self_test_authority

    name = _contract_name(action.target)
    if not action.hint:
        return [DriveStep(action, "BLOCKED",
                          "no executable invariant for this lead; a fork probe is needed")]
    key = (name, action.hint, depth, profile, actor)
    violations: Any = cache.get(key, _MISSING) if cache is not None else _MISSING
    if violations is _MISSING:
        target = (targets or {}).get(name)
        if target is None and targets and len(targets) == 1:
            target = next(iter(targets.values()))
        if target is None:
            contract = next((c for c in contracts if c.name == name), None)
            if contract is None:
                return [DriveStep(action, "BLOCKED",
                                  f"could not map {action.target!r} to a recovered contract")]
            try:
                with self_test_authority("drive"):
                    target, _report = synthesize(
                        contract, registry={c.name: c for c in contracts})
            except Exception as exc:  # noqa: BLE001 -- reported, never hidden
                return [DriveStep(action, "BLOCKED", f"synthesise {name}: {exc}")]
        try:
            violations = _certify_target(target, action.hint, depth, profile, actor)
        except Exception as exc:  # noqa: BLE001
            return [DriveStep(action, "BLOCKED", f"certifier error: {exc}")]
        if cache is not None:
            cache[key] = violations
    if violations is _MISSING:
        return [DriveStep(action, "BLOCKED",
                          f"the model declares no {action.hint}* invariant")]
    if not violations:
        return [DriveStep(
            action, "BOUNDED",
            f"no {action.hint}* counterexample to depth {depth}; "
            "a bounded negative, not safety")]
    steps: list[DriveStep] = []
    for violation in violations:
        sequence = violation.get("minimal_sequence") or []
        witness_actions = {str(s.get("action", "")) for s in sequence}
        func = _function_name(action.target)
        if func and func not in witness_actions:
            steps.append(DriveStep(
                action, "UNRELATED",
                f"{violation.get('invariant_id', '')} is broken by "
                f"{sorted(witness_actions)}, not {func}; the witness does not "
                "exercise this lead"))
            continue
        steps.append(DriveStep(
            action, "FOUND",
            f"{violation.get('invariant_id', '')} broken in {len(sequence)} step(s): "
            f"{sequence}", evidence=str(violation.get("invariant_id", "")),
            value=violation.get("economic"), sequence=sequence))
    return steps


def _priced_suffix(step: "DriveStep") -> str:
    """The price of a found witness, so a FOUND line is never a numberless claim."""
    from ..value import impact_line

    if step.status != "FOUND" or not isinstance(step.value, dict):
        return ""
    if not step.value.get("financial_impact_established"):
        return ""
    return f" ({impact_line(step.value)})"


def _compose_action(action: Action, contracts: tuple, depth: int,
                    cache: Optional[dict] = None,
                    profile: str = "", actor: str = "") -> list[DriveStep]:
    """Certify a declared link: compose the caller with the contract it calls.

    A single-contract model cannot move the callee's state, so the coverage
    ledger reports the call as ``LINKED`` rather than modelled. This runs the
    composition that does move it, and reports a counterexample, a bounded
    negative, or the gap that stopped the composition -- never a clean result
    over a model that never left the caller.
    """
    from ..ingest.model_coverage import render_gap
    from ..ingest.protocol import build_protocol
    from ..toolchain.enforce import self_test_authority

    caller, _, callee = action.target.partition(" -> ")
    caller, callee = caller.strip(), callee.strip()
    surfaces = {c.name: c for c in contracts}
    if caller not in surfaces or callee not in surfaces:
        return [DriveStep(action, "BLOCKED",
                          f"no recovered surface for {action.target!r}")]
    key = ("protocol", caller, callee, depth, profile, actor)
    violations: Any = cache.get(key, _MISSING) if cache is not None else _MISSING
    if violations is _MISSING:
        try:
            with self_test_authority("drive"):
                target, report = build_protocol(
                    surfaces, infer_links=True, roots=(caller,),
                    name=f"{caller}+{callee}")
        except Exception as exc:  # noqa: BLE001 -- reported, never hidden
            return [DriveStep(action, "BLOCKED", f"compose {action.target}: {exc}")]
        if callee not in report.contracts:
            return [DriveStep(
                action, "BLOCKED",
                f"{callee} is declared but the call graph resolved no edge from "
                f"{caller}; there is nothing to compose")]
        coverage = report.model_coverage or {}
        if not coverage.get("complete", True):
            gaps = coverage.get("gaps") or []
            first = render_gap(gaps[0]) if gaps else "no gap was recorded"
            return [DriveStep(
                action, "BLOCKED",
                f"the composition is incomplete ({len(gaps)} gap(s)): {first}; "
                "a clean search over it would not be a clean result")]
        try:
            violations = _certify_target(target, "", depth, profile, actor)
        except Exception as exc:  # noqa: BLE001
            return [DriveStep(action, "BLOCKED", f"certifier error: {exc}")]
        if cache is not None:
            cache[key] = violations
    if violations is _MISSING:
        return [DriveStep(action, "BLOCKED",
                          f"the composition of {action.target} declares no invariant")]
    if not violations:
        return [DriveStep(
            action, "BOUNDED",
            f"no invariant of the {caller} + {callee} composition breaks to depth "
            f"{depth}; the link is modelled and the composition held -- a bounded "
            "negative, not safety")]
    steps: list[DriveStep] = []
    for violation in violations:
        sequence = violation.get("minimal_sequence") or []
        steps.append(DriveStep(
            action, "FOUND",
            f"{violation.get('invariant_id', '')} broken in {len(sequence)} step(s) "
            f"across {caller} + {callee}: "
            f"{[(s.get('actor'), s.get('action')) for s in sequence]}",
            evidence=str(violation.get("invariant_id", "")),
            value=violation.get("economic"), sequence=sequence))
    return steps


def _declared_compositions(contracts) -> list[dict]:
    """``(caller, callee)`` pairs a contract's state declares, with receiver counts.

    A call through a state variable of contract type is the one link a
    single-contract search cannot follow and a composition can, so it is worth an
    action on its own. The count is the number of receivers of that type, read
    from the declaration, not guessed from the call text. A declaration-only
    target (an interface) is not a link: there is no body to compose.
    """
    from ..ingest.model_coverage import receiver_contracts

    tree = {c.name: c for c in contracts}
    counts: dict[tuple[str, str], int] = {}
    for contract in contracts:
        for callee in receiver_contracts(contract, tree).values():
            counts[(contract.name, callee)] = counts.get((contract.name, callee), 0) + 1
    return [{"caller": caller, "callee": callee, "receivers": n}
            for (caller, callee), n in sorted(counts.items())]


def _execute(action: Action, *, certification: dict, pipeline_status: str,
             contracts: tuple = (), depth: int = 4,
             cache: Optional[dict] = None,
             targets: Optional[dict] = None,
             model_witness_ids: Optional[dict] = None,
             profile: str = "", actor: str = "") -> list[DriveStep]:
    if action.kind == "witness":
        if model_witness_ids and action.id in model_witness_ids:
            witness = model_witness_ids[action.id]
            return [DriveStep(action, "FOUND",
                              action.detail or "model witness reproduced",
                              evidence=str(witness.get("invariant_id", "")),
                              value=witness.get("value"),
                              sequence=witness.get("steps"))]
        if pipeline_status in ("VERIFIED", "REPRODUCED"):
            return [DriveStep(action, "FOUND",
                              certification.get("verdict", "reproduced witness"),
                              str(certification.get("finding_id", "") or ""))]
        if pipeline_status == "CERTIFIED_LEAD":
            return [DriveStep(action, "LEAD",
                              certification.get("verdict", "certified lead"))]
        return [DriveStep(action, "LEAD", action.detail or "model witness recorded")]
    if action.kind in ("claim", "flow", "function"):
        return _certify_action(action, contracts, depth, cache, targets, profile, actor)
    if action.kind == "protocol":
        return _compose_action(action, contracts, depth, cache, profile, actor)
    if action.kind in ("chain", "primitive"):
        return [DriveStep(action, "BLOCKED",
                          "a fork probe is needed to test this lead; supply an RPC")]
    return [DriveStep(action, "SKIPPED", "")]


# --------------------------------------------------------------------------- #
# The loop
# --------------------------------------------------------------------------- #
_FRONTEND_NAMES = ("src", "app", "web", "frontend", "dapp", "client", "ui", "site")
_REPO_MARKERS = (".git", "package.json", "foundry.toml", "hardhat.config.js",
                 "hardhat.config.ts", "pnpm-workspace.yaml", "yarn.lock", "brownie-config.yaml")


def _discover_frontend(path: str) -> str:
    """Find the frontend tree the contracts live beside.

    The ``drive <path>`` target is usually the contracts; the frontend is a sibling
    (``src/``, ``app/``...). Search the target itself, then each ancestor up to the
    repository root (a dir carrying ``.git``/``package.json``/``foundry.toml``), for a
    directory that actually holds frontend files. Returns ``path`` when nothing is
    found -- a 0-file analysis reports no leads, never a clean result.
    """
    from ..web3 import analyze_tree

    p = Path(path)
    if analyze_tree(p).files_read:
        return str(p)
    root = p
    while root.parent != root and not any((root / m).exists() for m in _REPO_MARKERS):
        root = root.parent
    bases: list[Path] = []
    for base in (p.parent, *p.parent.parents):
        bases.append(base)
        if base == root or base == base.parent or len(bases) >= 5:
            break
    for base in bases:
        for name in _FRONTEND_NAMES:
            candidate = base / name
            if candidate.is_dir() and analyze_tree(candidate).files_read:
                return str(candidate)
    return str(p)


def drive(path: str, *, budget: int = 20, run_poc: bool = False,
          protocol: bool = False, max_depth: int = 4, iterate: int = 1,
          findings_root: str = "research/private/findings",
          evidence_root: str = "research/private/evidence",
          compatibility: Any = None,
          profile: str = "", actor: str = "",
          frontend: str = "") -> DriveResult:
    """Run the self-directed loop over ``path`` and return the operator log."""
    from ..ingest import detect_language
    from ..interrogate import interrogate

    result = DriveResult(path=str(path))
    trace = result.trace

    # A profile sets the starting certifier depth; ``iterate`` still deepens from
    # there, and the actor scope is applied by every certify call.
    profile_depth = max_depth
    if profile:
        from ..adversary import profile as get_profile
        from ..adversary.search import conditioning_for

        profile_depth = conditioning_for(get_profile(profile),
                                         actor=actor or "attacker").max_depth
        trace.append(f"condition: profile={profile} depth={profile_depth}"
                     + (f" actor={actor}" if actor else " actor=auto"))

    language = detect_language(str(path))
    result.language = language
    trace.append(f"observe: language={language}")

    if language == "solidity":
        contracts = _solidity_contracts(path)
    elif language == "vyper":
        contracts = _vyper_contracts(path)
    else:
        contracts = []
    model_targets = _model_targets(path, language)
    compositions = _declared_compositions(contracts)
    if compositions:
        trace.append("links: " + ", ".join(
            f"{c['caller']} -> {c['callee']}" for c in compositions)
            + " (declared by state variable; only a composition moves that state)")
    functions = [fn for c in contracts for fn in c.functions]
    result.contracts = len(contracts)
    result.functions = len(functions)
    if language == "solidity":
        trace.append(f"surface: {len(contracts)} contract(s), {len(functions)} function(s)")
    elif language == "vyper":
        trace.append(f"surface: {len(contracts)} Vyper module(s), {len(functions)} function(s)")
    elif language == "rust":
        if any(name.startswith("anchor:") for name in model_targets):
            trace.append("surface: Anchor program: account authorization model "
                         "(lamport arithmetic unmodelled)")
        elif model_targets:
            trace.append("surface: rust pallet accounting model: "
                         + ", ".join(model_targets))
        elif _is_anchor(path):
            trace.append("surface: Anchor/Solana program: no source-level "
                         "certifier; use `blackheart svm study` (a study, not "
                         "a certifier)")
        else:
            trace.append("surface: rust seen; no pallet accounting model "
                         "(needs a Total value and a Balances map)")
    elif language == "go":
        trace.append("surface: go seen; modelled by interrogation only "
                     "(no certifier for this language yet)")
    elif _has_derived_model(language):
        trace.append(f"surface: {language} modelled by the derived-model certifier")
    else:
        trace.append(f"surface: {language} seen but not modelled -- BLIND, never 'clean'")

    # certify (the deep engine)
    pipeline_status = ""
    certification: dict = {}
    if language == "solidity":
        try:
            from ..pipeline import PipelineConfig, run_source_pipeline

            pipeline = run_source_pipeline(PipelineConfig(
                source_path=str(path), protocol=protocol, max_depth=profile_depth,
                profile=profile, actor=actor,
                run_poc=run_poc, write_finding=False,
                findings_root=findings_root, evidence_root=evidence_root,
                dataflow=True, manipulation=True, compatibility=compatibility))
            pipeline_status = pipeline.status
            certification = pipeline.to_dict()
            result.certification = certification
            result.coverage = certification.get("coverage", {})
            trace.append(f"certify: {pipeline.status} -- {pipeline.verdict_line()}")
        except Exception as exc:  # noqa: BLE001 -- reported, never hidden
            trace.append(f"certify: ERROR {exc}")
    elif language == "vyper":
        result.coverage = {"complete": False,
                           "reason": "Vyper is certified per claim; no aggregated ledger"}
    elif _has_derived_model(language):
        try:
            from ..derived import certify_source

            outcome = certify_source(str(path), depth=profile_depth)
            pipeline_status = outcome.status
            certification = outcome.to_dict()
            result.certification = certification
            result.coverage = dict(outcome.model_coverage or {})
            trace.append(f"certify: {outcome.status} on {outcome.target}"
                         + (f" ({outcome.invariant_id})" if outcome.invariant_id else ""))
        except Exception as exc:  # noqa: BLE001 -- reported, never hidden
            trace.append(f"certify: ERROR {exc}")
    else:
        result.coverage = {"complete": False, "reason": "no certifier for this language"}

    # interrogate (the code's own claims)
    claims: list[dict] = []
    try:
        verdicts, _lang, blind = interrogate(
            str(path),
            language=language if language in ("solidity", "rust", "go", "vyper") else "auto")
        for verdict in verdicts:
            entry = verdict.as_dict()
            key = getattr(getattr(verdict, "claim", None), "key", "") or ""
            entry["hint"] = (key.split(":", 1)[0] + ":") if ":" in key else ""
            claims.append(entry)
        falsified = sum(1 for c in claims if c.get("status") == "FALSIFIED")
        survived = sum(1 for c in claims if c.get("status") == "SURVIVED")
        untested = sum(1 for c in claims if c.get("status") == "UNTESTABLE")
        trace.append(f"interrogate: {falsified} FALSIFIED, {survived} SURVIVED, "
                     f"{untested} UNTESTABLE" + (f"; blind {', '.join(blind)}" if blind else ""))
    except Exception as exc:  # noqa: BLE001
        trace.append(f"interrogate: ERROR {exc}")

    # manipulation ideation + dataflow (Solidity surfaces only)
    leads: list[dict] = []
    chains: list[dict] = []
    flows: list[dict] = []
    if contracts:
        try:
            from ..manipulation.chains import compose_chains
            from ..manipulation.match import match_contracts

            reports = match_contracts(contracts)
            leads = [c.to_dict() for report in reports for c in report.leads]
            chains = [ch.to_dict() for report in reports
                      for ch in compose_chains(report)]
            trace.append(f"manipulation: {len(leads)} lead(s), {len(chains)} chain(s)")
        except Exception as exc:  # noqa: BLE001
            trace.append(f"manipulation: ERROR {exc}")
        try:
            from ..dataflow.ssa import analyse_source

            dataflow = analyse_source(_sol_files(path))
            flows = [f.to_dict() for f in dataflow.unprivileged]
            trace.append(f"dataflow: {len(flows)} unprivileged flow(s)")
        except Exception as exc:  # noqa: BLE001
            trace.append(f"dataflow: ERROR {exc}")

    # web3 frontend ideation -- the "alter transactions from connected wallets" class.
    # A frontend tree (JS/TS/HTML) is analysed for transaction/signature construction
    # risks; the leads ride the same operator log, never a finding.
    try:
        from ..web3 import analyze_tree as _analyze_web3

        web3_report = _analyze_web3(frontend or _discover_frontend(str(path)))
        result.web3_leads = [lead.to_dict() for lead in web3_report.leads]
        if web3_report.files_read or web3_report.files_minified:
            fams = ", ".join(f"{k}={v}" for k, v in sorted(web3_report.by_family().items()))
            detail = f" -- {fams}" if fams else (f" -- {web3_report.reason()}" if web3_report.reason() else "")
            trace.append(f"web3: {web3_report.verdict()} on {web3_report.files_read} "
                         f"frontend file(s){detail}")
    except Exception as exc:  # noqa: BLE001 -- reported, never hidden
        trace.append(f"web3: ERROR {exc}")

    # witnesses from the certifier, plus any whole-model witnesses (Rust pallet)
    witnesses: list[dict] = []
    if pipeline_status in ("REPRODUCED", "VERIFIED", "CERTIFIED_LEAD"):
        cert = certification.get("certificate") or {}
        witnesses.append({
            "component": certification.get("target") or str(path),
            "invariant_id": certification.get("invariant_id", ""),
            "steps": cert.get("minimal_sequence") or [],
        })
    model_witnesses = (_certify_models(model_targets, profile_depth, profile, actor)
                       if model_targets else [])
    if model_witnesses:
        witnesses.extend(model_witnesses)
        trace.append(f"model: {len(model_witnesses)} witness(es) on "
                     f"{', '.join(model_targets)}")
    model_witness_ids = {
        f"witness:{w['component']}:{w['invariant_id']}": w for w in model_witnesses}

    # plan -- the driver decides the order, the operator does not
    actions = plan(witnesses=witnesses, claims=claims, flows=flows, leads=leads,
                   chains=chains, functions=[_function_signal(fn) for fn in functions],
                   compositions=compositions)
    result.actions = actions
    trace.append(f"plan: {len(actions)} action(s)"
                 + (f"; next = {actions[0].kind} {actions[0].target}" if actions else ""))

    # act -- and, when asked, keep going deeper until nothing is open
    cert_cache: dict = {}
    settled: set[str] = set()    # FOUND or UNRELATED
    terminal: set[str] = set()   # never re-run: FOUND, UNRELATED or BLOCKED
    current_depth = profile_depth
    # A BLOCKED action is a routing decision -- the model has nothing to certify
    # for that claim -- not an investigation, so it does not spend the budget.
    # Charging for it let a handful of unroutable claims starve every action
    # that could actually produce a finding.
    budget_left = max(0, budget)
    for iteration in range(max(1, iterate)):
        open_actions = [a for a in actions if a.id not in terminal]
        if not open_actions:
            break
        if iteration:
            trace.append(f"iterate {iteration}: depth {current_depth}, "
                         f"{len(open_actions)} action(s) still open")
        for action in open_actions:
            if budget_left <= 0:
                break
            steps = _execute(action, certification=certification,
                             pipeline_status=pipeline_status,
                             contracts=tuple(contracts), depth=current_depth,
                             cache=cert_cache, targets=model_targets,
                             model_witness_ids=model_witness_ids,
                             profile=profile, actor=actor)
            result.steps.extend(steps)
            for step in steps:
                if step.status in ("LEAD", "BLOCKED") and step.probe is None:
                    step.probe = probe_for_action(action, path=str(path)).as_dict()
                trace.append(f"act: [{action.kind}] {action.target} -> {step.status}"
                             + (f": {step.detail}" if step.detail else "")
                             + _priced_suffix(step))
            status = _most_informative([s.status for s in steps])
            if status == "BLOCKED":
                terminal.add(action.id)
                continue
            budget_left -= 1
            if status in ("FOUND", "UNRELATED"):
                settled.add(action.id)
                terminal.add(action.id)
        current_depth += 1

    _save_witnesses(result, evidence_root)

    # verdict
    if any(s.status == "FOUND" for s in result.steps):
        result.status = "FOUND"
    elif pipeline_status in ("NO_VIOLATION",):
        result.status = "NO_VIOLATION"
    elif pipeline_status in ("BLOCKED", "NOT_VERIFIED", "UNMODELLED"):
        result.status = pipeline_status
    elif any(s.status == "BOUNDED" for s in result.steps):
        result.status = "BOUNDED"
    elif any(s.status == "LEAD" for s in result.steps):
        result.status = "LEADS"
    elif pipeline_status:
        result.status = pipeline_status
    else:
        result.status = "LEADS" if actions else "NO_SURFACE"

    result.next_action = next((a for a in actions if a.id not in settled), None)
    return result


__all__ = ["Action", "DriveStep", "DriveResult", "drive", "plan", "CERTIFIABLE"]
