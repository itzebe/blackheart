"""The leads a recovered summary supports -- and the limits that keep them leads.

Each rule here is a shape the bytecode can prove *exists*, paired with the
question an operator has to answer before it means anything. That pairing is the
whole point: "there is an unguarded SSTORE" is not a vulnerability, it is the
reason to read the function.

The rules mirror what the public bytecode tools surface as detectors, with two
differences that matter:

  * a rule fires only when its evidence is in the *reachable* code of a dispatch
    entry, so a stray opcode in dead data is not a lead;
  * every finding carries its own ``limit`` and a ``question``, and the report's
    verdict is ``LEADS ONLY`` -- never a finding, never a clean result.

An unresolved jump makes the whole report ``INCOMPLETE``, because code behind a
jump table was not read.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Sequence

from ..deployed_selectors import analyse_selectors
from .abi import resolve_signature
from .behaviour import FunctionBehaviour, summarise
from .disasm import ControlFlowGraph, build_cfg
from .proxy import detect_proxy

LEADS_ONLY = "LEADS ONLY"
NO_LEADS = "NO LEADS"
INCOMPLETE = "INCOMPLETE"

#: A rule id -> the objective category it feeds, so the taxonomy cannot drift.
RULE_CATEGORIES = {
    "delegatecall-controlled": "auth-bypass",
    "unguarded-sibling-write": "access-control",
    "selfdestruct-reachable": "denial-of-service",
    "unguarded-state-write": "access-control",
    "unchecked-call-value": "silent-transfer-failure",
    "proxy-write-unprotected": "privilege-escalation",
    "unprotected-initializer": "access-control",
}


@dataclass(frozen=True)
class ReverseFinding:
    rule: str
    category: str
    severity_hint: str
    selector: str
    signature: str
    offset: int
    evidence: str
    question: str
    limit: str

    @property
    def is_finding(self) -> bool:
        return False  # a bytecode lead is never a finding

    def to_dict(self) -> dict:
        return {
            "rule": self.rule,
            "category": self.category,
            "severity_hint": self.severity_hint,
            "selector": self.selector,
            "signature": self.signature,
            "offset": self.offset,
            "evidence": self.evidence,
            "question": self.question,
            "limit": self.limit,
            "is_finding": self.is_finding,
        }


@dataclass
class ReverseReport:
    code_size: int
    proxy: dict = field(default_factory=dict)
    functions: list[FunctionBehaviour] = field(default_factory=list)
    findings: list[ReverseFinding] = field(default_factory=list)
    unresolved_selectors: list[str] = field(default_factory=list)
    #: Reasons the analysis is not a complete account of the component.
    incomplete: list[str] = field(default_factory=list)
    #: Documented approximations that do not make the analysis incomplete.
    limits: list[str] = field(default_factory=list)
    #: The CFG, when the caller wants it.
    cfg: ControlFlowGraph | None = None

    @property
    def verdict(self) -> str:
        if self.incomplete:
            return INCOMPLETE
        return LEADS_ONLY if self.findings else NO_LEADS

    @property
    def clean(self) -> bool:
        """Never true: a closed component is not a secure component."""
        return False

    def to_dict(self) -> dict:
        return {
            "code_size": self.code_size,
            "verdict": self.verdict,
            "clean": self.clean,
            "proxy": self.proxy,
            "functions": [f.to_dict() for f in self.functions],
            "findings": [f.to_dict() for f in self.findings],
            "unresolved_selectors": list(self.unresolved_selectors),
            "incomplete": list(self.incomplete),
            "limits": list(self.limits),
        }


def _is_initializer(behaviour: FunctionBehaviour) -> bool:
    name = behaviour.signature.split("(")[0] if behaviour.signature else ""
    return name in ("initialize", "init", "initialise")


def _findings_for(behaviour: FunctionBehaviour, proxy_kind: str,
                  proxy_slots: set[int]) -> list[ReverseFinding]:
    if behaviour.summary_unknown:
        # The reachable effects belong to more than one function, so a rule that
        # fired here would be a lead about code this selector may never run.
        return []
    out: list[ReverseFinding] = []
    base = dict(selector=behaviour.selector, signature=behaviour.signature)

    for call in behaviour.calls:
        if call.kind == "DELEGATECALL" and call.calldata_fed \
                and not behaviour.caller_checked:
            out.append(ReverseFinding(
                rule="delegatecall-controlled", category=RULE_CATEGORIES[
                    "delegatecall-controlled"], severity_hint="high",
                offset=call.offset, evidence=(
                    f"{behaviour.selector} {behaviour.signature or '?'}: "
                    f"DELEGATECALL at {call.offset:#06x} whose target/calldata is "
                    f"read from calldata, no caller check seen"),
                question="Can any caller supply the delegatecall target and reach "
                         "code of its choosing in this contract's storage?",
                limit="the target's meaning is unmodelled; this proves the shape, "
                      "not that the target is attacker-chosen at run time",
                **base))

    if behaviour.selfdestruct and not behaviour.caller_checked:
        out.append(ReverseFinding(
            rule="selfdestruct-reachable", category=RULE_CATEGORIES[
                "selfdestruct-reachable"], severity_hint="high",
            offset=behaviour.entry, evidence=(
                f"{behaviour.selector} {behaviour.signature or '?'}: SELFDESTRUCT "
                f"reachable with no caller check seen"),
            question="Can an unprivileged caller destroy this contract or freeze "
                     "everything that depends on it?",
            limit="reachability is over the recovered CFG; a dynamic jump hides code",
            **base))

    if behaviour.storage_writes and not behaviour.caller_seen:
        out.append(ReverseFinding(
            rule="unguarded-state-write", category=RULE_CATEGORIES[
                "unguarded-state-write"], severity_hint="medium",
            offset=behaviour.entry, evidence=(
                f"{behaviour.selector} {behaviour.signature or '?'}: writes slots "
                f"{[hex(s) for s in behaviour.storage_writes if s is not None]} "
                f"with no CALLER read at all"),
            question="Can any caller write this state, and does that state gate "
                     "value, ownership or accounting?",
            limit="a guard can be enforced elsewhere (a modifier in another "
                  "function, a proxy admin); this says only that no CALLER check "
                  "is in this function",
            **base))

    if any(c.kind == "CALL" and c.value_possible for c in behaviour.calls) \
            and not behaviour.caller_checked:
        out.append(ReverseFinding(
            rule="unchecked-call-value", category=RULE_CATEGORIES[
                "unchecked-call-value"], severity_hint="medium",
            offset=behaviour.entry, evidence=(
                f"{behaviour.selector} {behaviour.signature or '?'}: value-carrying "
                f"CALL with no caller check seen"),
            question="Does the recipient get control before this contract's state "
                     "settles, and is the return value checked?",
            limit="the recipient's behaviour is unmodelled; the re-entry needs the "
                  "model engine",
            **base))

    if proxy_kind not in ("NONE", "UNKNOWN") and behaviour.storage_writes \
            and any(s in proxy_slots for s in behaviour.storage_writes
                    if s is not None) and not behaviour.caller_checked:
        out.append(ReverseFinding(
            rule="proxy-write-unprotected", category=RULE_CATEGORIES[
                "proxy-write-unprotected"], severity_hint="high",
            offset=behaviour.entry, evidence=(
                f"{behaviour.selector} {behaviour.signature or '?'}: writes a proxy "
                f"slot ({proxy_kind}) with no caller check seen"),
            question="Can any caller replace the implementation behind this proxy?",
            limit="the write may be guarded by a proxy-admin check the summary "
                  "cannot see across a DELEGATECALL boundary",
            **base))

    if _is_initializer(behaviour) and not behaviour.caller_seen \
            and behaviour.storage_writes:
        out.append(ReverseFinding(
            rule="unprotected-initializer", category=RULE_CATEGORIES[
                "unprotected-initializer"], severity_hint="high",
            offset=behaviour.entry, evidence=(
                f"{behaviour.selector} {behaviour.signature}: an initializer writes "
                f"state with no CALLER read"),
            question="Can anyone initialize this contract first and take its "
                     "privileged state?",
            limit="an `initializer` modifier compiles to a storage read that may "
                  "sit outside the summarised blocks",
            **base))
    return out


def _sibling_findings(
        functions: "Sequence[FunctionBehaviour]") -> list[ReverseFinding]:
    """One authority slot, one guarded writer, one unguarded sibling.

    The per-function rule fires only when a function never reads ``CALLER`` at
    all. A bypass is usually the other way round: the guarded writer establishes
    that a slot *is* an authority slot, and a sibling writes the same slot without
    the check. That shape is invisible to a per-function summary, and it is the
    one the source-level ``siblings`` rule finds -- here with no source at all.
    """
    writers: dict[int, list[FunctionBehaviour]] = {}
    for behaviour in functions:
        if behaviour.summary_unknown:
            continue
        for slot in behaviour.storage_writes:
            if slot is None:
                continue
            writers.setdefault(slot, []).append(behaviour)
    out: list[ReverseFinding] = []
    for slot in sorted(writers):
        group = writers[slot]
        guarded = [b for b in group if b.caller_checked]
        unguarded = [b for b in group if not b.caller_checked]
        if not guarded or not unguarded:
            continue
        guarded_names = ", ".join(sorted(b.signature or b.selector for b in guarded))
        for behaviour in unguarded:
            out.append(ReverseFinding(
                rule="unguarded-sibling-write", category=RULE_CATEGORIES[
                    "unguarded-sibling-write"], severity_hint="high",
                selector=behaviour.selector, signature=behaviour.signature,
                offset=behaviour.entry, evidence=(
                    f"{behaviour.selector} {behaviour.signature or '?'} writes slot "
                    f"{hex(slot)} with no caller check, while {guarded_names} "
                    f"writes the same slot behind one"),
                question="Can any caller take the authority this slot gates by "
                         "calling the sibling that skips the check?",
                limit="the slot's meaning is unmodelled: this proves one writer "
                      "checks CALLER and another does not, not that the slot gates "
                      "value or ownership"))
    return out


def reverse_report(code: str | bytes, *, with_cfg: bool = False,
                   resolve=None) -> ReverseReport:
    """Summarise a closed component and list the leads its bytecode supports.

    ``resolve`` maps a selector to a :class:`SignatureResolution`; the default is
    the built-in table. A caller may pass ``lookup_signature_openchain`` to name
    selectors the table does not know, which is explicit and opt-in because it
    needs the network.
    """
    resolve = resolve or resolve_signature
    raw = bytes(code) if isinstance(code, (bytes, bytearray)) else None
    cfg = build_cfg(code)
    proxy = detect_proxy(code)
    dispatch = analyse_selectors(code)
    functions = summarise(code, cfg=cfg, resolve=resolve)

    proxy_slots: set[int] = set()
    for slot in proxy.slots:
        try:
            proxy_slots.add(int(slot, 16))
        except ValueError:
            continue

    findings: list[ReverseFinding] = []
    for behaviour in functions:
        findings.extend(_findings_for(behaviour, proxy.kind, proxy_slots))
    findings.extend(_sibling_findings(functions))

    report = ReverseReport(
        code_size=cfg.code_size if raw is None else len(raw),
        proxy=proxy.to_dict(),
        functions=list(functions),
        findings=findings,
        unresolved_selectors=[f"0x{s.selector}" for s in dispatch.reachable
                              if resolve(s.selector).status != "KNOWN"],
        cfg=cfg if with_cfg else None,
    )
    if cfg.incomplete_reason:
        report.incomplete.append(cfg.incomplete_reason)
    if cfg.has_dynamic_jumps:
        report.incomplete.append(
            "a dynamic jump hides code; reachability is a lower bound")
    if cfg.return_jumps:
        report.limits.append(
            f"{cfg.return_jumps} function return jump(s) resolved to the call sites' "
            "continuation (an over-approximation, not a proof of reachability)")
    if cfg.invalid_targets:
        report.incomplete.append(
            "a constant jump target is not a block start at "
            + ", ".join(hex(t) for t in cfg.invalid_targets))
    if not dispatch.complete:
        report.incomplete.append(dispatch.incomplete_reason or
                                 "the dispatcher could not be fully resolved")
    if not functions:
        report.incomplete.append("no dispatch-reachable function was recovered")
    unknown = [f for f in functions if f.summary_unknown]
    if unknown:
        report.incomplete.append(
            f"{len(unknown)} of {len(functions)} function summaries cannot be "
            "attributed: their traversal reaches another selector's entry, so "
            "their reachable effects belong to more than one function")
    return report
